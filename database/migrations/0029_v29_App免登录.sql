-- ============================================================
-- v29：App 免登录（30 天滑动续期）
-- ------------------------------------------------------------
-- 做的事：
--   1) 把登录逻辑收进 _login_core(登录名, 密码, 有效天数)，只维护一份
--   2) api_login 保持 7 天（网页版行为不变）
--   3) api_login_keep 30 天（App 用）
--   4) api_resume 静默续期：校验 token，把有效期再推到 30 天后，返回 profile
-- 全部可以重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 1. 登录内核
-- ------------------------------------------------------------
create or replace function public._login_core(p_username text, p_password text, p_days int)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u        public.app_users;
  b        public.app_bans;
  tok      text;
  fails    int;
  wait_min int;
  st       text;
  v_guard  text;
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
  values (tok, u.id, now() + (greatest(coalesce(p_days, 7), 1) || ' days')::interval);

  update public.app_users
     set last_login_at    = now(),
         login_count      = login_count + 1,
         login_fail_count = 0,
         locked_until     = null
   where id = u.id;

  return jsonb_build_object('ok', true, 'token', tok, 'profile', public._profile_json(u));
end;
$$;

-- ------------------------------------------------------------
-- 2. 网页版登录：仍是 7 天
-- ------------------------------------------------------------
create or replace function public.api_login(p_username text, p_password text)
returns jsonb
language sql
security definer
set search_path = public, extensions
as $$
  select public._login_core(p_username, p_password, 7);
$$;

-- ------------------------------------------------------------
-- 3. App 登录：30 天
-- ------------------------------------------------------------
create or replace function public.api_login_keep(p_username text, p_password text)
returns jsonb
language sql
security definer
set search_path = public, extensions
as $$
  select public._login_core(p_username, p_password, 30);
$$;

-- ------------------------------------------------------------
-- 4. 静默续期：App 每次启动调用，有效期往后推 30 天
-- ------------------------------------------------------------
create or replace function public.api_resume(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  s  public.app_sessions;
  u  public.app_users;
  st text;
begin
  if coalesce(p_token, '') = '' then
    return jsonb_build_object('ok', false, 'error', '登录状态已失效');
  end if;

  select * into s from public.app_sessions
   where token = p_token and expires_at > now();

  if s.token is null then
    return jsonb_build_object('ok', false, 'error', '登录状态已失效');
  end if;

  select * into u from public.app_users where id = s.user_id;
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '这个账号已不存在');
  end if;

  if u.status <> 'active' then
    return jsonb_build_object('ok', false, 'error', '这个账号已被停用，请联系管理员');
  end if;

  delete from public.app_bans where until is not null and until <= now();
  if exists (select 1 from public.app_bans where user_id = u.id) then
    return jsonb_build_object('ok', false, 'banned', true, 'error', '账号已被封禁');
  end if;

  if u.role <> 'admin' then
    st := coalesce(public._setting('platform_status'), 'run');
    if st = 'update' then
      return jsonb_build_object('ok', false, 'error', '系统正在更新中，请稍后再试');
    end if;
    if st = 'down' then
      return jsonb_build_object('ok', false, 'error', '系统已停服，请稍后再试');
    end if;
  end if;

  -- 滑动续期：每次打开都往后推 30 天
  update public.app_sessions
     set expires_at = now() + interval '30 days'
   where token = p_token;

  return jsonb_build_object('ok', true, 'token', p_token, 'profile', public._profile_json(u));
end;
$$;

-- ------------------------------------------------------------
-- 5. 权限
-- ------------------------------------------------------------
revoke all on function public._login_core(text, text, int) from public, anon, authenticated;
revoke all on function public.api_login(text, text)         from public;
revoke all on function public.api_login_keep(text, text)    from public;
revoke all on function public.api_resume(text)              from public;

grant execute on function public.api_login(text, text)      to anon, authenticated;
grant execute on function public.api_login_keep(text, text) to anon, authenticated;
grant execute on function public.api_resume(text)           to anon, authenticated;
