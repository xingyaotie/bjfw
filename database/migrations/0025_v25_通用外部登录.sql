-- ============================================================
-- v25：通用「外部平台登录」接口 api_ext_login
--   象棋、音乐这些加盟商平台都用它登录：
--   走班级平台同一套账号密码，但**不写** last_login_at / login_count，
--   管理端的「最后登录」不会被这些平台刷掉。
-- 用法：整段粘贴 → Run。可重复执行。（可选：不跑也能用，前端会自动退回 api_xq_login）
-- ============================================================

create or replace function public.api_ext_login(p_username text, p_password text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  b    public.app_bans;
  tok  text;
begin
  if coalesce(trim(p_username), '') = '' or coalesce(p_password, '') = '' then
    return jsonb_build_object('ok', false, 'error', '请输入登录名和密码');
  end if;

  select * into u from public.app_users where username = lower(trim(p_username));
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录名或密码不正确');
  end if;

  if u.locked_until is not null and u.locked_until > now() then
    return jsonb_build_object('ok', false, 'error', '密码错误次数过多，请稍后再试');
  end if;

  if extensions.crypt(p_password, u.password_hash) <> u.password_hash then
    return jsonb_build_object('ok', false, 'error', '登录名或密码不正确');
  end if;

  if u.status <> 'active' then
    return jsonb_build_object('ok', false, 'error', '这个账号已被停用，请联系管理员');
  end if;

  delete from public.app_bans where until is not null and until <= now();
  select * into b from public.app_bans where user_id = u.id;
  if b.user_id is not null then
    return jsonb_build_object('ok', false, 'banned', true, 'error', '账号已被封禁',
                              'until', b.until, 'reason', coalesce(b.reason, ''));
  end if;

  delete from public.app_sessions where expires_at < now();

  tok := encode(extensions.gen_random_bytes(32), 'hex');
  insert into public.app_sessions (token, user_id, expires_at)
  values (tok, u.id, now() + interval '12 hours');

  -- 注意：不更新 last_login_at / login_count
  return jsonb_build_object('ok', true, 'token', tok, 'profile', public._profile_json(u));
end;
$$;

revoke all on function public.api_ext_login(text, text) from public;
grant execute on function public.api_ext_login(text, text) to anon, authenticated;

select '✅ v25 通用外部登录已就绪（象棋 / 音乐等加盟商平台共用）' as result;
