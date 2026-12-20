-- ============================================================
-- v43：短信验证码（Spug 推送）
-- ------------------------------------------------------------
-- 用途：账号安全页「绑定手机号」改成短信验证码验证。
--   1) 设置表 app_settings 里存两个键（沿用 v39 的设置表 / _setting 读取）：
--        · spug_sms_code  Spug 短信模板编码（不写死在 SQL 里，管理员配）
--        · sms_on         '1' / '0'，总开关，没填时默认开
--   2) 内部函数：
--        · _sms_template()      读模板编码，trim 后没有就是 null
--        · _sms_on()            有模板编码且没被 '0' 关掉才 true
--        · _pg_net_sig()        探测 pg_net 的 net.http_post 实际签名
--        · _pg_net_ok()         有 pg_net 就 true
--        · _sms_push(url,body)  真正调 net.http_post（多种签名都兼容）
--        · _sms_quota(uid,phone) 限频判定（60 秒防抖 + 3 小时 3 次）
--   3) 对外 RPC：
--        · api_sms_send(p_token,p_phone)           发验证码（登录后绑号用）
--        · api_sms_verify(p_token,p_phone,p_code)  校验并绑定
--        · api_sms_status(p_token)                 通道状态（账号安全页用）
--        · api_admin_set_sms_code(p_token,p_code)  管理端写模板编码
--        · api_admin_sms_info(p_token)             管理端看通道状态
--   4) 手机号验证码登录（未登录可用，anon 可调）：
--        · api_sms_login_send(p_phone)             给已绑定号码发登录验证码
--        · api_sms_login_verify(p_phone,p_code)    校验并建 7 天会话，返回 token/profile
--   5) api_admin_save_setting 白名单加 spug_sms_code / sms_on（其余照 v39）
-- ------------------------------------------------------------
-- 限频规则（2026-11 改版）：
--   · 同一手机号 60 秒内只能发 1 条（简单防抖）
--   · 同一账号 3 小时内最多发 3 条（主规则）
--   · 同一手机号 3 小时内最多发 3 条（防止换账号刷同一个号）
--   · 不同账号互不影响；被拒时返回 wait（还要等多少秒）
-- ------------------------------------------------------------
-- 全部可重复执行（create table if not exists / add column if not exists /
-- create or replace）；函数统一 security definer + 固定 search_path。
-- 验证码只存 md5(手机号:验证码)，任何接口都不返回明文。
-- ============================================================

-- ------------------------------------------------------------
-- 〇、数据表
-- ------------------------------------------------------------

-- 当前有效的验证码（每个手机号只有一条，重新发就覆盖）
create table if not exists public.app_sms_codes (
  phone      text        primary key,
  code_hash  text        not null,
  expires_at timestamptz not null,
  tries      int         not null default 0,
  sent_at    timestamptz not null default now()
);

-- 兼容老库（表已存在时补齐）
alter table public.app_sms_codes add column if not exists code_hash  text;
alter table public.app_sms_codes add column if not exists expires_at timestamptz;
alter table public.app_sms_codes add column if not exists tries      int not null default 0;
alter table public.app_sms_codes add column if not exists sent_at    timestamptz not null default now();

create index if not exists app_sms_codes_sent_idx on public.app_sms_codes (sent_at desc);

-- 发送历史（限频用：3 小时窗口按账号 / 手机号数条数）
create table if not exists public.app_sms_log (
  id      bigserial   primary key,
  user_id uuid,
  phone   text        not null,
  at      timestamptz not null default now()
);
create index if not exists app_sms_log_user_idx  on public.app_sms_log (user_id, at desc);
create index if not exists app_sms_log_phone_idx on public.app_sms_log (phone, at desc);

alter table public.app_sms_codes enable row level security;
alter table public.app_sms_log   enable row level security;
revoke all on public.app_sms_codes from anon, authenticated;
revoke all on public.app_sms_log   from anon, authenticated;

-- ------------------------------------------------------------
-- 一、设置读取 / 通道探测（内部函数，不对外）
-- ------------------------------------------------------------

-- Spug 模板编码：没有配置 / 空白都当没配
create or replace function public._sms_template()
returns text
language sql
stable
security definer
set search_path = public, extensions
as $$
  select nullif(trim(coalesce(public._setting('spug_sms_code'), '')), '');
$$;

revoke all on function public._sms_template() from public, anon, authenticated;

-- 短信总开关：sms_on 默认 '1'；没配模板编码时一律算关
create or replace function public._sms_on()
returns boolean
language sql
stable
security definer
set search_path = public, extensions
as $$
  select public._sms_template() is not null
     and coalesce(nullif(trim(public._setting('sms_on')), ''), '1') <> '0';
$$;

revoke all on function public._sms_on() from public, anon, authenticated;

-- pg_net 探测：不同版本 http_post 签名不一样，返回括号里的参数表
--   (text,jsonb,jsonb,jsonb,integer)  新版：url/body/params/headers/timeout
--   (text,jsonb,jsonb,jsonb)          0.6：url/body/params/headers
--   (text,jsonb,jsonb,integer)        少见：url/body/headers/timeout
--   (text,jsonb,jsonb)                老版：url/body/headers
-- to_regprocedure 找不到对象时返回 null（不会报错）；仍加异常兜底
create or replace function public._pg_net_sig()
returns text
language plpgsql
stable
security definer
set search_path = public, extensions
as $$
declare
  v_sig text;
  s     text;
begin
  foreach s in array array[
    'net.http_post(text,jsonb,jsonb,jsonb,integer)',
    'net.http_post(text,jsonb,jsonb,jsonb)',
    'net.http_post(text,jsonb,jsonb,integer)',
    'net.http_post(text,jsonb,jsonb)'
  ] loop
    begin
      if to_regprocedure(s) is not null then
        return substring(s from '\((.*)\)');
      end if;
    exception when others then
      v_sig := null;  -- 没装 net schema 时某些版本会抛，忽略继续试
    end;
  end loop;

  -- 兜底：只要 net.http_post 存在（哪怕签名还有别的）就算有 pg_net
  begin
    if exists (select 1
                 from pg_proc p
                 join pg_namespace n on n.oid = p.pronamespace
                where n.nspname = 'net'
                  and p.proname = 'http_post') then
      return 'text,jsonb,jsonb,jsonb,integer';
    end if;
  exception when others then
    return null;
  end;

  return null;
end;
$$;

revoke all on function public._pg_net_sig() from public, anon, authenticated;

create or replace function public._pg_net_ok()
returns boolean
language sql
stable
security definer
set search_path = public, extensions
as $$
  select public._pg_net_sig() is not null;
$$;

revoke all on function public._pg_net_ok() from public, anon, authenticated;

-- 真正发请求：按探测到的签名动态调用（都用命名参数，跨版本稳）
--   成功返回 pg_net 的 request id；失败抛异常，由上层决定怎么兜
create or replace function public._sms_push(p_url text, p_body jsonb)
returns bigint
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_sig text;
  v_id  bigint;
  v_hdr jsonb := '{"Content-Type":"application/json"}'::jsonb;
begin
  v_sig := public._pg_net_sig();

  if v_sig = 'text,jsonb,jsonb,jsonb,integer' then
    execute 'select net.http_post(url := $1, body := $2, headers := $3, timeout_milliseconds := $4)'
      into v_id using p_url, p_body, v_hdr, 8000;
  elsif v_sig = 'text,jsonb,jsonb,jsonb' then
    execute 'select net.http_post(url := $1, body := $2, headers := $3)'
      into v_id using p_url, p_body, v_hdr;
  elsif v_sig = 'text,jsonb,jsonb,integer' then
    execute 'select net.http_post(url := $1, body := $2, headers := $3, timeout_milliseconds := $4)'
      into v_id using p_url, p_body, v_hdr, 8000;
  elsif v_sig = 'text,jsonb,jsonb' then
    execute 'select net.http_post(url := $1, body := $2, headers := $3)'
      into v_id using p_url, p_body, v_hdr;
  else
    raise exception 'pg_net 不可用';
  end if;

  return v_id;
end;
$$;

revoke all on function public._sms_push(text, jsonb) from public, anon, authenticated;

-- ------------------------------------------------------------
-- 二、限频判定（内部函数，测试可直接调）
--   返回 {ok:true, left:n} 或 {ok:false, error:..., wait:秒, left:0}
--   顺序：60 秒防抖 → 同一账号 3 小时 3 次 → 同一手机号 3 小时 3 次
-- ------------------------------------------------------------
create or replace function public._sms_quota(p_uid uuid, p_phone text)
returns jsonb
language plpgsql
stable
security definer
set search_path = public, extensions
as $$
declare
  v_phone   text;
  v_last    timestamptz;
  v_wait    int;
  v_u_cnt   int;
  v_u_old   timestamptz;
  v_p_cnt   int;
  v_p_old   timestamptz;
  v_left    int;
begin
  v_phone := trim(coalesce(p_phone, ''));

  -- 1) 60 秒防抖：这个号码刚发过（不区分哪个账号）
  select c.sent_at into v_last
    from public.app_sms_codes c
   where c.phone = v_phone;

  if v_last is not null and v_last > now() - interval '60 seconds' then
    v_wait := greatest(1, ceil(extract(epoch from (v_last + interval '60 seconds' - now())))::int);
    return jsonb_build_object(
      'ok', false,
      'error', '验证码刚发过，请 60 秒后再试',
      'wait', v_wait,
      'left', 0
    );
  end if;

  -- 2) 同一账号最近 3 小时
  select count(*)::int, min(l.at)
    into v_u_cnt, v_u_old
    from public.app_sms_log l
   where l.user_id = p_uid
     and l.at > now() - interval '3 hours';

  if v_u_cnt >= 3 then
    v_wait := greatest(1, ceil(extract(epoch from (v_u_old + interval '3 hours' - now())))::int);
    return jsonb_build_object(
      'ok', false,
      'error', '3 小时内最多发 3 次，请约 ' || ceil(v_wait / 60.0)::int || ' 分钟后再试',
      'wait', v_wait,
      'left', 0
    );
  end if;

  -- 3) 同一手机号最近 3 小时（防止换账号刷同一个号）
  select count(*)::int, min(l.at)
    into v_p_cnt, v_p_old
    from public.app_sms_log l
   where l.phone = v_phone
     and l.at > now() - interval '3 hours';

  if v_p_cnt >= 3 then
    v_wait := greatest(1, ceil(extract(epoch from (v_p_old + interval '3 hours' - now())))::int);
    return jsonb_build_object(
      'ok', false,
      'error', '3 小时内最多发 3 次，请约 ' || ceil(v_wait / 60.0)::int || ' 分钟后再试',
      'wait', v_wait,
      'left', 0
    );
  end if;

  -- 还能发几次 = 账号余量 和 号码余量 取小
  v_left := least(3 - v_u_cnt, 3 - v_p_cnt);

  return jsonb_build_object('ok', true, 'left', greatest(0, v_left));
end;
$$;

revoke all on function public._sms_quota(uuid, text) from public, anon, authenticated;

-- ------------------------------------------------------------
-- 三、发验证码
-- ------------------------------------------------------------
-- 顺序很关键：
--   登录 → 号码格式 → 号码占用 → 限频 → 通道检查 → 生成并落库 → 推送
--   「先检查后生成」：通道没开的时候不写 app_sms_codes，避免白占 60 秒
create or replace function public.api_sms_send(p_token text, p_phone text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u       public.app_users;
  v_phone text;
  v_tpl   text;
  v_code  text;
  v_hash  text;
  v_q     jsonb;
  v_url   text;
  v_body  jsonb;
  v_left  int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v_phone := trim(coalesce(p_phone, ''));
  if v_phone !~ '^1[3-9][0-9]{9}$' then
    return jsonb_build_object('ok', false, 'error', '手机号格式不对，请输入 11 位手机号');
  end if;

  -- 号码已经被别人绑定：连验证码都不发
  if exists (select 1 from public.app_users x
              where x.phone = v_phone and x.id <> u.id) then
    return jsonb_build_object('ok', false, 'error', '这个手机号已经被其他账号绑定了');
  end if;

  -- 限频（60 秒防抖 + 3 小时 3 次）
  v_q := public._sms_quota(u.id, v_phone);
  if not (v_q ->> 'ok')::boolean then
    return v_q;
  end if;
  v_left := coalesce((v_q ->> 'left')::int, 0);

  -- 通道检查：没配模板 / 没开 pg_net / 被总开关关掉 → 不生成、不落库
  v_tpl := public._sms_template();
  if v_tpl is null then
    return jsonb_build_object(
      'ok', false,
      'error', '短信通道未启用（请管理员在 Supabase 开启 pg_net 并配置模板编码）'
    );
  end if;
  if not public._sms_on() then
    return jsonb_build_object('ok', false, 'error', '短信验证码已被管理员关闭');
  end if;
  if not public._pg_net_ok() then
    return jsonb_build_object(
      'ok', false,
      'error', '短信通道未启用（请管理员在 Supabase 开启 pg_net 并配置模板编码）'
    );
  end if;

  -- 6 位数字验证码（不返回给前端）
  v_code := lpad((floor(random() * 1000000))::int::text, 6, '0');
  -- 优先用内建 md5()（等价于 pgcrypto 的 digest(...,'md5')，且不需要扩展）
  v_hash := md5(v_phone || ':' || v_code);

  insert into public.app_sms_codes as c (phone, code_hash, expires_at, tries, sent_at)
  values (v_phone, v_hash, now() + interval '10 minutes', 0, now())
  on conflict (phone) do update
    set code_hash  = excluded.code_hash,
        expires_at = excluded.expires_at,
        tries      = 0,
        sent_at    = now();

  -- Spug：POST https://push.spug.cc/sms/<模板编码>
  -- body: {"to":"手机号","code":"验证码"}
  v_url  := 'https://push.spug.cc/sms/' || v_tpl;
  v_body := jsonb_build_object('to', v_phone, 'code', v_code);

  begin
    perform public._sms_push(v_url, v_body);
  exception when others then
    -- 推送都失败了就别留着这条码（否则 60 秒防抖会挡住重试）
    delete from public.app_sms_codes where phone = v_phone;
    return jsonb_build_object('ok', false, 'error', '短信发送失败，请稍后再试');
  end;

  -- 只有真正发出去才记历史，限频才算数
  insert into public.app_sms_log (user_id, phone) values (u.id, v_phone);

  return jsonb_build_object(
    'ok', true,
    'expires_in', 600,
    'left', greatest(0, v_left - 1)
  );
end;
$$;

-- ------------------------------------------------------------
-- 四、校验验证码并绑定手机号
-- ------------------------------------------------------------
create or replace function public.api_sms_verify(p_token text, p_phone text, p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u       public.app_users;
  v_phone text;
  v_code  text;
  c       public.app_sms_codes;
  v_tries int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v_phone := trim(coalesce(p_phone, ''));
  if v_phone !~ '^1[3-9][0-9]{9}$' then
    return jsonb_build_object('ok', false, 'error', '手机号格式不对，请输入 11 位手机号');
  end if;

  v_code := trim(coalesce(p_code, ''));
  if v_code !~ '^[0-9]{4,6}$' then
    return jsonb_build_object('ok', false, 'error', '验证码格式不对，请输入 4~6 位数字');
  end if;

  select * into c from public.app_sms_codes x where x.phone = v_phone;

  -- 没发过 / 已过期 / 错太多次
  if c.phone is null then
    return jsonb_build_object('ok', false, 'error', '验证码已过期，请重新获取');
  end if;
  if c.expires_at is null or c.expires_at <= now() or coalesce(c.tries, 0) >= 5 then
    delete from public.app_sms_codes where phone = v_phone;
    return jsonb_build_object('ok', false, 'error', '验证码已过期，请重新获取');
  end if;

  if c.code_hash is distinct from md5(v_phone || ':' || v_code) then
    update public.app_sms_codes
       set tries = coalesce(tries, 0) + 1
     where phone = v_phone
     returning tries into v_tries;

    if v_tries >= 5 then
      delete from public.app_sms_codes where phone = v_phone;
      return jsonb_build_object('ok', false, 'error', '验证码已过期，请重新获取');
    end if;

    return jsonb_build_object(
      'ok', false,
      'error', '验证码不对，还可以试 ' || (5 - v_tries) || ' 次',
      'tries_left', 5 - v_tries
    );
  end if;

  -- 通过验证前再查一次占用（这 10 分钟里可能被别人绑走）
  if exists (select 1 from public.app_users x
              where x.phone = v_phone and x.id <> u.id) then
    return jsonb_build_object('ok', false, 'error', '这个手机号已经被其他账号绑定了');
  end if;

  update public.app_users set phone = v_phone where id = u.id;
  delete from public.app_sms_codes where phone = v_phone;

  return jsonb_build_object('ok', true, 'phone', v_phone);
end;
$$;

-- ------------------------------------------------------------
-- 五、手机号验证码登录（无需登录，anon 可调）
--   防刷：同手机号 60 秒防抖 + 3 小时最多 3 次；错 5 次废掉验证码
-- ------------------------------------------------------------

-- 给已绑定的手机号发登录验证码
create or replace function public.api_sms_login_send(p_phone text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_phone text;
  u       public.app_users;
  v_tpl   text;
  v_code  text;
  v_hash  text;
  v_q     jsonb;
  v_left  int;
begin
  v_phone := trim(coalesce(p_phone, ''));
  if v_phone !~ '^1[3-9][0-9]{9}$' then
    return jsonb_build_object('ok', false, 'error', '手机号格式不对，请输入 11 位手机号');
  end if;

  select * into u from public.app_users x where x.phone = v_phone limit 1;
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '该手机号还没绑定账号');
  end if;
  if u.status <> 'active' then
    return jsonb_build_object('ok', false, 'error', '账号已被停用，请联系管理员');
  end if;

  -- 限频（60 秒防抖 + 3 小时 3 次）；user_id 用这个号码的主人
  v_q := public._sms_quota(u.id, v_phone);
  if not (v_q ->> 'ok')::boolean then
    return v_q;
  end if;
  v_left := coalesce((v_q ->> 'left')::int, 0);

  -- 通道检查（先检查后生成，没开通道不写码）
  v_tpl := public._sms_template();
  if v_tpl is null then
    return jsonb_build_object(
      'ok', false,
      'error', '短信通道未启用（请管理员在 Supabase 开启 pg_net 并配置模板编码）'
    );
  end if;
  if not public._sms_on() then
    return jsonb_build_object('ok', false, 'error', '短信验证码已被管理员关闭');
  end if;
  if not public._pg_net_ok() then
    return jsonb_build_object(
      'ok', false,
      'error', '短信通道未启用（请管理员在 Supabase 开启 pg_net 并配置模板编码）'
    );
  end if;

  v_code := lpad((floor(random() * 1000000))::int::text, 6, '0');
  v_hash := md5(v_phone || ':' || v_code);

  insert into public.app_sms_codes as c (phone, code_hash, expires_at, tries, sent_at)
  values (v_phone, v_hash, now() + interval '10 minutes', 0, now())
  on conflict (phone) do update
    set code_hash  = excluded.code_hash,
        expires_at = excluded.expires_at,
        tries      = 0,
        sent_at    = now();

  begin
    perform public._sms_push('https://push.spug.cc/sms/' || v_tpl,
                             jsonb_build_object('to', v_phone, 'code', v_code));
  exception when others then
    delete from public.app_sms_codes where phone = v_phone;
    return jsonb_build_object('ok', false, 'error', '短信发送失败，请稍后再试');
  end;

  insert into public.app_sms_log (user_id, phone) values (u.id, v_phone);

  return jsonb_build_object(
    'ok', true,
    'expires_in', 600,
    'left', greatest(0, v_left - 1)
  );
end;
$$;

-- 校验登录验证码：通过就发一个 7 天会话
create or replace function public.api_sms_login_verify(p_phone text, p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_phone text;
  v_code  text;
  c       public.app_sms_codes;
  u       public.app_users;
  v_tries int;
  v_tok   text;
begin
  v_phone := trim(coalesce(p_phone, ''));
  if v_phone !~ '^1[3-9][0-9]{9}$' then
    return jsonb_build_object('ok', false, 'error', '手机号格式不对，请输入 11 位手机号');
  end if;

  v_code := trim(coalesce(p_code, ''));
  if v_code !~ '^[0-9]{4,6}$' then
    return jsonb_build_object('ok', false, 'error', '验证码格式不对，请输入 4~6 位数字');
  end if;

  select * into c from public.app_sms_codes x where x.phone = v_phone;

  if c.phone is null then
    return jsonb_build_object('ok', false, 'error', '验证码已过期，请重新获取');
  end if;
  if c.expires_at is null or c.expires_at <= now() or coalesce(c.tries, 0) >= 5 then
    delete from public.app_sms_codes where phone = v_phone;
    return jsonb_build_object('ok', false, 'error', '验证码已过期，请重新获取');
  end if;

  if c.code_hash is distinct from md5(v_phone || ':' || v_code) then
    update public.app_sms_codes
       set tries = coalesce(tries, 0) + 1
     where phone = v_phone
     returning tries into v_tries;

    if v_tries >= 5 then
      delete from public.app_sms_codes where phone = v_phone;
      return jsonb_build_object('ok', false, 'error', '验证码已过期，请重新获取');
    end if;

    return jsonb_build_object(
      'ok', false,
      'error', '验证码不对，还可以试 ' || (5 - v_tries) || ' 次',
      'tries_left', 5 - v_tries
    );
  end if;

  -- 码对了再确认账号还在（可能刚被解绑 / 停用）
  select * into u from public.app_users x where x.phone = v_phone limit 1;
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '该手机号还没绑定账号');
  end if;
  if u.status <> 'active' then
    return jsonb_build_object('ok', false, 'error', '账号已被停用，请联系管理员');
  end if;

  delete from public.app_sms_codes where phone = v_phone;

  delete from public.app_sessions where expires_at < now();

  v_tok := encode(extensions.gen_random_bytes(32), 'hex');
  insert into public.app_sessions (token, user_id, expires_at)
  values (v_tok, u.id, now() + interval '7 days');

  update public.app_users
     set last_login_at    = now(),
         login_count      = login_count + 1,
         login_fail_count = 0,
         locked_until     = null
   where id = u.id;

  -- 会话建立后重新取一遍，保证 last_login_at 等字段是最新的
  select * into u from public.app_users x where x.id = u.id;

  return jsonb_build_object(
    'ok', true,
    'token', v_tok,
    'profile', public._profile_json(u)
  );
end;
$$;

-- ------------------------------------------------------------
-- 六、通道状态 / 管理端
-- ------------------------------------------------------------
create or replace function public.api_sms_status(p_token text)
returns jsonb
language plpgsql
stable
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  return jsonb_build_object(
    'ok', true,
    'on', public._sms_on(),
    'pg_net', public._pg_net_ok(),
    'template_set', public._sms_template() is not null
  );
end;
$$;

-- 管理端：写 / 清空 Spug 模板编码（空串 = 清除）
create or replace function public.api_admin_set_sms_code(p_token text, p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
  v   text;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v := trim(coalesce(p_code, ''));
  if length(v) > 64 then
    return jsonb_build_object('ok', false, 'error', '模板编码太长了，最多 64 个字符');
  end if;

  insert into public.app_settings (key, value, updated_at)
  values ('spug_sms_code', v, now())
  on conflict (key) do update
    set value = excluded.value,
        updated_at = now();

  return jsonb_build_object('ok', true, 'template_set', v <> '');
end;
$$;

-- 管理端：通道状态
create or replace function public.api_admin_sms_info(p_token text)
returns jsonb
language plpgsql
stable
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

  return jsonb_build_object(
    'ok', true,
    'on', public._sms_on(),
    'pg_net', public._pg_net_ok(),
    'template_set', public._sms_template() is not null
  );
end;
$$;

-- ------------------------------------------------------------
-- 七、管理端保存设置：在 v39 白名单上多认 spug_sms_code / sms_on
-- ------------------------------------------------------------
create or replace function public.api_admin_save_setting(p_token text, p_key text, p_value text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
  k   text;
  v   text;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  k := trim(coalesce(p_key, ''));
  v := coalesce(p_value, '');

  if k not in ('login_notice', 'login_popup', 'home_notice', 'platform_status',
               'version', 'sponsors', 'changelog', 'appreciation',
               'ad_price', 'ad_content', 'ad_force', 'ad_seconds',
               'ad2_content', 'ad2_seconds', 'ad2_on', 'ad2_mode',
               'status_search', 'status_class', 'status_forum', 'status_rank',
               'status_more', 'status_member', 'banned_words',
               'spug_sms_code', 'sms_on') then
    return jsonb_build_object('ok', false, 'error', '不认识的设置项：' || k);
  end if;

  if k = 'status_member' then
    if v not in ('run', 'down', 'hidden') then
      return jsonb_build_object('ok', false, 'error', '会员页状态只能是 run / down / hidden');
    end if;
  elsif k like 'status_%' or k = 'platform_status' then
    if v not in ('run', 'update', 'down') then
      return jsonb_build_object('ok', false, 'error', '状态只能是 run / update / down');
    end if;
  elsif k = 'banned_words' then
    -- 屏蔽词允许换行 / 逗号分隔，留足空间但别无限长
    if length(v) > 20000 then
      return jsonb_build_object('ok', false, 'error', '屏蔽词太长了，最多 20000 字');
    end if;
  elsif k = 'spug_sms_code' then
    v := trim(v);
    if length(v) > 64 then
      return jsonb_build_object('ok', false, 'error', '模板编码太长了，最多 64 个字符');
    end if;
  elsif k = 'sms_on' then
    if v not in ('1', '0') then
      return jsonb_build_object('ok', false, 'error', '短信开关只能是 1 或 0');
    end if;
  end if;

  insert into public.app_settings (key, value)
  values (k, v)
  on conflict (key) do update set value = excluded.value;

  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 八、权限（照旧：api_* 给 anon / authenticated，内部函数和表都不给）
-- ------------------------------------------------------------
do $$
declare
  f text;
begin
  foreach f in array array[
    'api_sms_send(text,text)',
    'api_sms_verify(text,text,text)',
    'api_sms_status(text)',
    'api_sms_login_send(text)',
    'api_sms_login_verify(text,text)',
    'api_admin_set_sms_code(text,text)',
    'api_admin_sms_info(text)',
    'api_admin_save_setting(text,text,text)'
  ] loop
    execute format('revoke all on function public.%s from public', f);
    execute format('grant execute on function public.%s to anon, authenticated', f);
  end loop;
end $$;

select '✅ v43 短信验证码 已就绪（Spug 模板编码走设置表 / 60 秒防抖 / 3 小时 3 次 / 不返回验证码明文）' as result;
