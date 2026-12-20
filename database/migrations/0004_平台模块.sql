-- ============================================================
-- 公告 / 平台状态 / 版本 / 赞助商（v5 补丁）
-- 用法：Supabase 控制台 → SQL Editor → New query → 整段粘贴 → Run
-- 看到 ✅ 平台模块已就绪 就成了。可重复执行。
-- ============================================================

-- 1. 设置表（键值对）
create table if not exists public.app_settings (
  key        text        primary key,
  value      text        not null default '',
  updated_at timestamptz not null default now()
);

alter table public.app_settings enable row level security;
revoke all on public.app_settings from anon, authenticated;

-- 2. 内部取值函数（不对外）
create or replace function public._setting(p_key text)
returns text
language sql
security definer
set search_path = public, extensions
stable
as $$
  select value from public.app_settings where key = p_key;
$$;

revoke all on function public._setting(text) from public, anon, authenticated;

-- 3. 登录前就能拿的公开信息（没有敏感数据）
create or replace function public.api_get_boot_info()
returns jsonb
language sql
security definer
set search_path = public, extensions
stable
as $$
  select jsonb_build_object(
    'ok', true,
    'status',       coalesce((select value from public.app_settings where key = 'platform_status'), 'run'),
    'login_notice', coalesce((select value from public.app_settings where key = 'login_notice'), ''),
    'login_popup',  coalesce((select value from public.app_settings where key = 'login_popup'), ''),
    'home_notice',  coalesce((select value from public.app_settings where key = 'home_notice'), ''),
    'version',      coalesce((select value from public.app_settings where key = 'version'), ''),
    'sponsors',     coalesce((select value from public.app_settings where key = 'sponsors'), '')
  );
$$;

-- 4. 管理端保存设置
create or replace function public.api_admin_save_setting(p_token text, p_key text, p_value text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid    uuid;
  k      text;
  v      text;
  maxlen int;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  k := trim(coalesce(p_key, ''));
  v := coalesce(p_value, '');

  if k not in ('login_notice', 'login_popup', 'home_notice', 'platform_status', 'version', 'sponsors') then
    return jsonb_build_object('ok', false, 'error', '不认识的设置项：' || k);
  end if;

  if k = 'platform_status' then
    v := trim(v);
    if v not in ('run', 'update', 'down') then
      return jsonb_build_object('ok', false, 'error', '状态只能是 run / update / down');
    end if;
  end if;

  maxlen := case when k = 'sponsors' then 2000 else 500 end;

  if length(v) > maxlen then
    return jsonb_build_object('ok', false, 'error', '内容太长了');
  end if;

  insert into public.app_settings (key, value, updated_at)
  values (k, v, now())
  on conflict (key) do update set value = excluded.value, updated_at = now();

  return jsonb_build_object('ok', true);
end;
$$;

-- 5. 登录改造：更新 / 停服 时只有管理员能进
create or replace function public.api_login(p_username text, p_password text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  tok   text;
  fails int;
  wait_min int;
  st    text;
begin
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

-- 6. 权限
revoke all on function public.api_get_boot_info() from public;
revoke all on function public.api_admin_save_setting(text, text, text) from public;

grant execute on function public.api_get_boot_info() to anon, authenticated;
grant execute on function public.api_admin_save_setting(text, text, text) to anon, authenticated;
grant execute on function public.api_login(text, text) to anon, authenticated;

select '✅ 平台模块已就绪' as result;
