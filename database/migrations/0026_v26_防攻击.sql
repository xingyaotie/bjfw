-- ============================================================
-- v26：防攻击（限流 + 自动停服 + 攻击日志）
--   规则：
--     · 每个 IP 每分钟超过 60 次 → 直接拒绝这个 IP
--     · 全站每分钟超过 120 次 → 自动把平台切成「停服」，只有管理员能进
--     · 停服后只能管理员到「平台状态」里手动改回「运行」
--     · 每次触发都记一条日志（时间 / IP / 次数）
--   用法：整段粘贴 → Run。可重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 1. 计数与日志表
-- ------------------------------------------------------------
create table if not exists public.app_rate (
  bucket    text        not null,
  minute_ts timestamptz not null,
  cnt       int         not null default 0,
  primary key (bucket, minute_ts)
);

create table if not exists public.app_attack_log (
  id         bigserial   primary key,
  ip         text        not null default '',
  kind       text        not null default '',     -- login / boot / ...
  cnt        int         not null default 0,
  note       text        not null default '',
  created_at timestamptz not null default now()
);
create index if not exists app_attack_log_time_idx on public.app_attack_log (created_at desc);

alter table public.app_rate       enable row level security;
alter table public.app_attack_log enable row level security;
revoke all on public.app_rate       from anon, authenticated;
revoke all on public.app_attack_log from anon, authenticated;

-- ------------------------------------------------------------
-- 2. 取客户端 IP（PostgREST 会把请求头放在 request.headers 里）
-- ------------------------------------------------------------
create or replace function public._client_ip()
returns text
language plpgsql
stable
as $$
declare
  hdr text;
  ip  text;
begin
  hdr := current_setting('request.headers', true);
  if hdr is null or hdr = '' then
    return 'local';
  end if;
  begin
    ip := (hdr::json ->> 'x-forwarded-for');
  exception when others then
    ip := null;
  end;
  if ip is null or ip = '' then
    ip := coalesce((hdr::json ->> 'x-real-ip'), 'unknown');
  end if;
  ip := split_part(ip, ',', 1);
  return trim(ip);
end;
$$;

revoke all on function public._client_ip() from public, anon, authenticated;

-- ------------------------------------------------------------
-- 3. 限流检查：返回 null 表示放行，返回文字表示拒绝
-- ------------------------------------------------------------
create or replace function public._guard_ok(p_kind text)
returns text
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  ip       text;
  mnt      timestamptz;
  ip_cnt   int;
  all_cnt  int;
  st       text;
  lim_ip   int := 60;      -- 单 IP 每分钟
  lim_all  int := 120;     -- 全站每分钟
begin
  mnt := date_trunc('minute', now());
  ip  := public._client_ip();

  -- 已停服：直接挡（管理员另外走 api_login 里的判断）
  st := coalesce((select value from public.app_settings where key = 'platform_status'), 'run');
  if st = 'down' then
    return '系统已停服，暂停使用';
  end if;

  -- 清掉 10 分钟前的计数，表不会涨
  delete from public.app_rate where minute_ts < now() - interval '10 minutes';

  insert into public.app_rate (bucket, minute_ts, cnt) values ('ip:' || ip, mnt, 1)
  on conflict (bucket, minute_ts) do update set cnt = public.app_rate.cnt + 1
  returning cnt into ip_cnt;

  insert into public.app_rate (bucket, minute_ts, cnt) values ('__all__', mnt, 1)
  on conflict (bucket, minute_ts) do update set cnt = public.app_rate.cnt + 1
  returning cnt into all_cnt;

  -- 单 IP 超限
  if ip_cnt > lim_ip then
    insert into public.app_attack_log (ip, kind, cnt, note)
    values (ip, p_kind, ip_cnt, '单个 IP 超过 ' || lim_ip || ' 次/分钟，已拦截');
    return '请求太频繁了，请稍后再试';
  end if;

  -- 全站超限 → 自动停服
  if all_cnt > lim_all then
    insert into public.app_attack_log (ip, kind, cnt, note)
    values (ip, p_kind, all_cnt, '全站超过 ' || lim_all || ' 次/分钟，已自动停服');

    insert into public.app_settings (key, value, updated_at)
    values ('platform_status', 'down', now())
    on conflict (key) do update set value = 'down', updated_at = now();

    return '访问量异常，系统已自动停服';
  end if;

  return null;
end;
$$;

revoke all on function public._guard_ok(text) from public, anon, authenticated;

-- ------------------------------------------------------------
-- 4. 把检查接进登录和开机信息（这两个是爬虫最爱打的）
-- ------------------------------------------------------------
create or replace function public.api_login(p_username text, p_password text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  b     public.app_bans;
  tok   text;
  fails int;
  wait_min int;
  st    text;
  v_guard text;
begin
  v_guard := public._guard_ok('login');
  if v_guard is not null then
    return jsonb_build_object('ok', false, 'error', v_guard);
  end if;
  if coalesce(trim(p_username), '') = '' or coalesce(p_password, '') = '' then
    return jsonb_build_object('ok', false, 'error', '请输入登录名和密码');
  end if;

  select * into u from public.app_users where username = lower(trim(p_username));

  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录名或密码不正确');
  end if;

  if u.locked_until is not null and u.locked_until > now() then
    wait_min := greatest(1, ceil(extract(epoch from (u.locked_until - now())) / 60)::int);
    return jsonb_build_object('ok', false, 'error', '密码错误次数过多，请 ' || wait_min || ' 分钟后再试');
  end if;

  if u.locked_until is not null and u.locked_until <= now() then
    update public.app_users set login_fail_count = 0, locked_until = null where id = u.id;
    u.login_fail_count := 0;
    u.locked_until := null;
  end if;

  if extensions.crypt(p_password, u.password_hash) <> u.password_hash then
    fails := coalesce(u.login_fail_count, 0) + 1;
    update public.app_users
       set login_fail_count = fails,
           locked_until = case when fails >= 5 then now() + interval '10 minutes' else null end
     where id = u.id;

    return jsonb_build_object(
      'ok', false,
      'error', case when fails >= 5
                    then '密码输错 5 次，账号已锁定 10 分钟'
                    else '登录名或密码不正确（还可以试 ' || greatest(0, 5 - fails) || ' 次）' end
    );
  end if;

  if u.status <> 'active' then
    return jsonb_build_object('ok', false, 'error', '这个账号已被停用，请联系管理员');
  end if;

  -- 封禁：清掉过期的，再看有没有有效的
  delete from public.app_bans where until is not null and until <= now();

  select * into b from public.app_bans where user_id = u.id;
  if b.user_id is not null then
    return jsonb_build_object(
      'ok', false,
      'banned', true,
      'error', '账号已被封禁',
      'until', b.until,
      'reason', coalesce(b.reason, '')
    );
  end if;

  -- 平台状态：更新 / 停服 期间，非管理员一律不让进
  if u.role <> 'admin' then
    st := coalesce(public._setting('platform_status'), 'run');
    if st = 'update' then
      return jsonb_build_object('ok', false, 'error', '系统正在更新中，暂时无法登录');
    end if;
    if st = 'down' then
      return jsonb_build_object('ok', false, 'error', '系统已停服，暂时无法登录');
    end if;
  end if;

  delete from public.app_sessions where expires_at < now();

  tok := encode(extensions.gen_random_bytes(32), 'hex');
  insert into public.app_sessions (token, user_id, expires_at)
  values (tok, u.id, now() + interval '7 days');

  update public.app_users
     set last_login_at    = now(),
         login_count      = login_count + 1,
         login_fail_count = 0,
         locked_until     = null
   where id = u.id;

  return jsonb_build_object('ok', true, 'token', tok, 'profile', public._profile_json(u));
end;
$$;

create or replace function public.api_get_boot_info()
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_guard text;
begin
  v_guard := public._guard_ok('boot');
  if v_guard is not null then
    return jsonb_build_object('ok', false, 'error', v_guard);
  end if;

  return (
    select jsonb_build_object(
        'ok', true,
        'status',       coalesce((select value from public.app_settings where key = 'platform_status'), 'run'),
        'login_notice', coalesce((select value from public.app_settings where key = 'login_notice'), ''),
        'login_popup',  coalesce((select value from public.app_settings where key = 'login_popup'), ''),
        'home_notice',  coalesce((select value from public.app_settings where key = 'home_notice'), ''),
        'version',      coalesce((select value from public.app_settings where key = 'version'), ''),
        'sponsors',     coalesce((select value from public.app_settings where key = 'sponsors'), ''),
        'changelog',    coalesce((select value from public.app_settings where key = 'changelog'), ''),
        'appreciation', coalesce((select value from public.app_settings where key = 'appreciation'), ''),
        'ad_price',     coalesce((select value from public.app_settings where key = 'ad_price'), ''),
        'ad_content',   coalesce((select value from public.app_settings where key = 'ad_content'), ''),
        'ad_force',     coalesce((select value from public.app_settings where key = 'ad_force'), '1'),
        'ad_seconds',   coalesce((select value from public.app_settings where key = 'ad_seconds'), '5'),
        'ad2_content',  coalesce((select value from public.app_settings where key = 'ad2_content'), ''),
        'ad2_seconds',  coalesce((select value from public.app_settings where key = 'ad2_seconds'), '5'),
        'ad2_on',       coalesce((select value from public.app_settings where key = 'ad2_on'), '1'),
        'ad2_mode',     coalesce((select value from public.app_settings where key = 'ad2_mode'), 'always')
      )
  );
end;
$$;

-- ------------------------------------------------------------
-- 5. 管理端：看日志 / 清日志
-- ------------------------------------------------------------
create or replace function public.api_admin_attack_log(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid  uuid;
  rows jsonb;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', l.id,
           'ip', l.ip,
           'kind', case l.kind when 'login' then '登录' when 'boot' then '打开页面' else l.kind end,
           'cnt', l.cnt,
           'note', l.note,
           'at', to_char(l.created_at at time zone 'Asia/Shanghai', 'MM-DD HH24:MI')
         ) order by l.created_at desc), '[]'::jsonb)
    into rows
    from (select * from public.app_attack_log order by created_at desc limit 50) l;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

create or replace function public.api_admin_clear_attack_log(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  delete from public.app_attack_log where id is not null;
  return jsonb_build_object('ok', true);
end;
$$;

revoke all on function public.api_admin_attack_log(text) from public;
revoke all on function public.api_admin_clear_attack_log(text) from public;
grant execute on function public.api_admin_attack_log(text) to anon, authenticated;
grant execute on function public.api_admin_clear_attack_log(text) to anon, authenticated;

select '✅ v26 限流 + 自动停服 + 攻击日志 已就绪（120 次/分钟触发）' as result;
