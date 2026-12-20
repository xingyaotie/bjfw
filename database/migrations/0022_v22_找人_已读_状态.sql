-- ============================================================
-- v22：按用户名找人 + 已读名单可点 + 封禁/禁言状态显示
-- 用法：在 v21 之后整段粘贴 → Run。可重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 1. 按用户名精确找一个人（左下角搜索框用）
-- ------------------------------------------------------------
create or replace function public.api_find_user(p_token text, p_name text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  me  public.app_users;
  u   public.app_users;
  kw  text;
begin
  me := public._session_user(p_token);
  if me.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  kw := lower(trim(coalesce(p_name, '')));
  if kw = '' then
    return jsonb_build_object('ok', false, 'error', '请输入用户名');
  end if;

  select * into u from public.app_users where username = kw;
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '没有这个用户');
  end if;

  return jsonb_build_object('ok', true, 'user_id', u.id, 'name', coalesce(u.display_name, u.username));
end;
$$;

-- ------------------------------------------------------------
-- 2. 用户资料：补上封禁 / 禁言状态
-- ------------------------------------------------------------
create or replace function public.api_user_profile(p_token text, p_user_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  me   public.app_users;
  u    public.app_users;
  ban  public.app_bans;
  mu   timestamptz;
  mr   text;
  found boolean := false;
  muted boolean := false;
  muted_forever boolean := false;
begin
  me := public._session_user(p_token);
  if me.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into u from public.app_users where id = p_user_id;
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '这个人已经不存在了');
  end if;

  delete from public.app_bans where until is not null and until <= now();

  select * into ban from public.app_bans where user_id = u.id;

  select true, m.until, m.reason into found, mu, mr
    from public.app_mutes m where m.user_id = u.id;

  if coalesce(found, false) then
    if mu is null then            -- 永久禁言
      muted := true; muted_forever := true;
    elsif mu > now() then
      muted := true; muted_forever := false;
    end if;
  end if;

  return jsonb_build_object(
    'ok', true,
    'user', jsonb_build_object(
      'id', u.id,
      'name', coalesce(u.display_name, u.username),
      'username', u.username,
      'role', u.role,
      'is_vip', u.role = 'vip',
      'member_plan_name', (select p.name from public.app_member_plans p where p.id = u.member_plan_id),
      'gender', u.gender,
      'birth_year', u.birth_year,
      'birth_month', u.birth_month,
      'birth_day', u.birth_day,
      'bio', u.bio,
      'is_me', u.id = me.id,
      'banned', ban.user_id is not null,
      'banned_forever', ban.user_id is not null and ban.until is null,
      'muted', muted,
      'muted_forever', muted_forever
    ),
    'medals', public._medals_of(u.id)
  );
end;
$$;

-- ------------------------------------------------------------
-- 3. 论坛列表：作者状态 + 已读名单带 id
-- ------------------------------------------------------------
create or replace function public.api_forum_list(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  rows jsonb;
  lim  int;
  used int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  delete from public.app_bans where until is not null and until <= now();
  delete from public.app_mutes where until is not null and until <= now();

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', p.id,
           'body', p.body,
           'user_id', p.user_id,
           'author', coalesce(au.display_name, au.username),
           'author_role', au.role,
           'author_banned', (b.user_id is not null),
           'author_banned_forever', (b.user_id is not null and b.until is null),
           'author_muted', (mt.user_id is not null),
           'author_muted_forever', (mt.user_id is not null and mt.until is null),
           'is_mine', p.user_id = u.id,
           'created_at', to_char(p.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI'),
           'reply_count', (select count(*) from public.app_forum_replies r where r.post_id = p.id),
           'readers', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', ru.id,
                      'name', coalesce(ru.display_name, ru.username)
                    ) order by rd.created_at)
               from public.app_forum_reads rd
               join public.app_users ru on ru.id = rd.user_id
              where rd.post_id = p.id and ru.role <> 'admin'
           ), '[]'::jsonb)
         ) order by p.created_at desc), '[]'::jsonb)
    into rows
    from public.app_forum_posts p
    join public.app_users au on au.id = p.user_id
    left join public.app_bans b on b.user_id = p.user_id
    left join public.app_mutes mt on mt.user_id = p.user_id;

  lim := case when u.role = 'vip' then 5 else 3 end;
  select count(*) into used
    from public.app_forum_posts
   where user_id = u.id
     and (created_at at time zone 'Asia/Shanghai')::date
         = (now() at time zone 'Asia/Shanghai')::date;

  return jsonb_build_object(
    'ok', true,
    'items', rows,
    'my_today', used,
    'my_limit', lim,
    'muted', public._mute_msg(u.id)
  );
end;
$$;

-- ------------------------------------------------------------
-- 4. 跟评列表：作者状态 + id
-- ------------------------------------------------------------
create or replace function public.api_forum_replies(p_token text, p_post_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  rows jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  delete from public.app_bans where until is not null and until <= now();
  delete from public.app_mutes where until is not null and until <= now();

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', r.id,
           'body', r.body,
           'user_id', r.user_id,
           'author', coalesce(au.display_name, au.username),
           'author_role', au.role,
           'author_banned', (b.user_id is not null),
           'author_banned_forever', (b.user_id is not null and b.until is null),
           'author_muted', (mt.user_id is not null),
           'author_muted_forever', (mt.user_id is not null and mt.until is null),
           'is_mine', r.user_id = u.id,
           'created_at', to_char(r.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
         ) order by r.created_at), '[]'::jsonb)
    into rows
    from public.app_forum_replies r
    join public.app_users au on au.id = r.user_id
    left join public.app_bans b on b.user_id = r.user_id
    left join public.app_mutes mt on mt.user_id = r.user_id
   where r.post_id = p_post_id;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

revoke all on function public.api_find_user(text, text) from public;
revoke all on function public.api_user_profile(text, uuid) from public;
revoke all on function public.api_forum_list(text) from public;
revoke all on function public.api_forum_replies(text, uuid) from public;

grant execute on function public.api_find_user(text, text) to anon, authenticated;
grant execute on function public.api_user_profile(text, uuid) to anon, authenticated;
grant execute on function public.api_forum_list(text) to anon, authenticated;
grant execute on function public.api_forum_replies(text, uuid) to anon, authenticated;

select '✅ v22 找人 / 已读可点 / 状态显示 已就绪' as result;
