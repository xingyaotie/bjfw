-- ============================================================
-- v74 · 邮箱验证码登录
-- ------------------------------------------------------------
-- 1) api_email_login_send(p_email)   生成登录验证码（前端用推送链接发邮件）
-- 2) api_email_login_verify(p_email, p_code)  校验并建 7 天会话
-- 用 app_email_codes 存码（和绑定邮箱共用，同一时间只保留一条）。
-- 可重复执行。
-- ============================================================

create or replace function public.api_email_login_send(p_email text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v    text;
  u    public.app_users;
  c    public.app_email_codes;
  vc   text;
  wait int;
begin
  v := lower(trim(coalesce(p_email, '')));
  if v = '' or length(v) > 120 or v !~ '^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$' then
    return jsonb_build_object('ok', false, 'error', '邮箱格式不对');
  end if;

  select * into u from public.app_users x
   where lower(coalesce(x.email, '')) = v
   limit 1;

  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '这个邮箱还没绑定账号');
  end if;
  if u.status <> 'active' then
    return jsonb_build_object('ok', false, 'error', '账号已被停用，请联系管理员');
  end if;

  select * into c from public.app_email_codes where user_id = u.id;
  if c.user_id is not null then
    wait := greatest(0, 60 - floor(extract(epoch from (now() - c.sent_at)))::int);
    if wait > 0 then
      return jsonb_build_object('ok', false, 'error', '发得太快了，' || wait || ' 秒后再试', 'wait', wait);
    end if;
  end if;

  vc := lpad((floor(random() * 1000000))::int::text, 6, '0');

  insert into public.app_email_codes as t (user_id, email, code, tries, expires_at, sent_at)
  values (u.id, v, vc, 0, now() + interval '15 minutes', now())
  on conflict (user_id) do update
    set email = excluded.email, code = excluded.code, tries = 0,
        expires_at = excluded.expires_at, sent_at = excluded.sent_at;

  return jsonb_build_object('ok', true, 'email', v, 'code', vc, 'minute', 15);
end
$$;
revoke all on function public.api_email_login_send(text) from public;
grant execute on function public.api_email_login_send(text) to anon, authenticated;

create or replace function public.api_email_login_verify(p_email text, p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v      text;
  k      text;
  u      public.app_users;
  c      public.app_email_codes;
  v_tok  text;
begin
  v := lower(trim(coalesce(p_email, '')));
  k := trim(coalesce(p_code, ''));

  if v = '' or v !~ '^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$' then
    return jsonb_build_object('ok', false, 'error', '邮箱格式不对');
  end if;
  if k !~ '^[0-9]{6}$' then
    return jsonb_build_object('ok', false, 'error', '请输入 6 位验证码');
  end if;

  select * into u from public.app_users x
   where lower(coalesce(x.email, '')) = v
   limit 1;
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '这个邮箱还没绑定账号');
  end if;
  if u.status <> 'active' then
    return jsonb_build_object('ok', false, 'error', '账号已被停用，请联系管理员');
  end if;

  select * into c from public.app_email_codes where user_id = u.id;
  if c.user_id is null then
    return jsonb_build_object('ok', false, 'error', '验证码已过期，请重新获取');
  end if;
  if lower(c.email) <> v then
    return jsonb_build_object('ok', false, 'error', '邮箱和收验证码的不一样，重新获取');
  end if;
  if c.expires_at <= now() or coalesce(c.tries, 0) >= 6 then
    delete from public.app_email_codes where user_id = u.id;
    return jsonb_build_object('ok', false, 'error', '验证码已过期，请重新获取');
  end if;

  if c.code <> k then
    update public.app_email_codes set tries = coalesce(tries, 0) + 1 where user_id = u.id;
    return jsonb_build_object(
      'ok', false,
      'error', '验证码不对，还可以试 ' || (5 - coalesce(c.tries, 0)) || ' 次',
      'tries_left', 5 - coalesce(c.tries, 0)
    );
  end if;

  delete from public.app_email_codes where user_id = u.id;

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

  select * into u from public.app_users x where x.id = u.id;

  return jsonb_build_object(
    'ok', true,
    'token', v_tok,
    'profile', public._profile_json(u)
  );
end
$$;
revoke all on function public.api_email_login_verify(text, text) from public;
grant execute on function public.api_email_login_verify(text, text) to anon, authenticated;

select '✅ v74 邮箱验证码登录 已就绪' as result;
