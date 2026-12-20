-- ============================================================
-- v15：论坛（发帖 + 跟评 3 条）+ 论坛禁言 + 反馈防刷空行
-- 用法：在 v14 之后整段粘贴 → Run。可重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 1. 表
-- ------------------------------------------------------------
create table if not exists public.app_forum_posts (
  id         uuid        primary key default gen_random_uuid(),
  user_id    uuid        not null references public.app_users(id) on delete cascade,
  body       text        not null,
  created_at timestamptz not null default now()
);
create index if not exists app_forum_posts_time_idx on public.app_forum_posts (created_at desc);

create table if not exists public.app_forum_replies (
  id         uuid        primary key default gen_random_uuid(),
  post_id    uuid        not null references public.app_forum_posts(id) on delete cascade,
  user_id    uuid        not null references public.app_users(id) on delete cascade,
  body       text        not null,
  created_at timestamptz not null default now()
);
create index if not exists app_forum_replies_post_idx on public.app_forum_replies (post_id, created_at);

-- 论坛禁言（一人一条；until 为空=永久）
create table if not exists public.app_mutes (
  user_id    uuid        primary key references public.app_users(id) on delete cascade,
  until      timestamptz,
  reason     text        not null default '',
  created_at timestamptz not null default now()
);

alter table public.app_forum_posts   enable row level security;
alter table public.app_forum_replies enable row level security;
alter table public.app_mutes         enable row level security;

revoke all on public.app_forum_posts   from anon, authenticated;
revoke all on public.app_forum_replies from anon, authenticated;
revoke all on public.app_mutes         from anon, authenticated;

-- ------------------------------------------------------------
-- 2. 内容检查：字数 + 连续空行（最多连续 2 行）
-- ------------------------------------------------------------
create or replace function public._forum_body_check(p_body text, p_max int, p_label text)
returns text
language plpgsql
immutable
as $$
declare
  b     text;
  lines text[];
  l     text;
  blank int := 0;
  mx    int := 0;
begin
  b := trim(coalesce(p_body, ''));
  if b = '' then
    return p_label || '内容不能为空';
  end if;
  if length(b) > p_max then
    return p_label || '最多 ' || p_max || ' 字';
  end if;

  lines := string_to_array(b, E'\n');
  foreach l in array lines loop
    if trim(l) = '' then
      blank := blank + 1;
      if blank > mx then mx := blank; end if;
    else
      blank := 0;
    end if;
  end loop;

  if mx >= 3 then
    return '空行太多了，最多连续空 2 行';
  end if;

  return null;
end;
$$;

-- 禁言检查：返回提示文字，没被禁言返回 null
create or replace function public._mute_msg(p_user uuid)
returns text
language plpgsql
security definer
set search_path = public, extensions
stable
as $$
declare
  m_until  timestamptz;
  m_reason text;
  found_row boolean;
  left_txt text;
begin
  select true, until, reason into found_row, m_until, m_reason
    from public.app_mutes where user_id = p_user;

  if not coalesce(found_row, false) then return null; end if;

  if m_until is null then
    left_txt := '永久';
  elsif m_until <= now() then
    delete from public.app_mutes where user_id = p_user and until is not null and until <= now();
    return null;
  else
    left_txt := ceil(extract(epoch from (m_until - now())) / 60)::int || ' 分钟';
  end if;

  return '你已被禁言（' || left_txt || '）' ||
         case when trim(coalesce(m_reason, '')) <> '' then '。系统提示：' || trim(m_reason) else '' end;
end;
$$;

revoke all on function public._forum_body_check(text, int, text) from public, anon, authenticated;
revoke all on function public._mute_msg(uuid) from public, anon, authenticated;

-- ------------------------------------------------------------
-- 3. 论坛（学生端）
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

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', p.id,
           'body', p.body,
           'author', coalesce(au.display_name, au.username),
           'author_role', au.role,
           'is_mine', p.user_id = u.id,
           'created_at', to_char(p.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI'),
           'reply_count', (select count(*) from public.app_forum_replies r where r.post_id = p.id)
         ) order by p.created_at desc), '[]'::jsonb)
    into rows
    from public.app_forum_posts p
    join public.app_users au on au.id = p.user_id;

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

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', r.id,
           'body', r.body,
           'author', coalesce(au.display_name, au.username),
           'author_role', au.role,
           'is_mine', r.user_id = u.id,
           'created_at', to_char(r.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
         ) order by r.created_at), '[]'::jsonb)
    into rows
    from public.app_forum_replies r
    join public.app_users au on au.id = r.user_id
   where r.post_id = p_post_id;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

create or replace function public.api_forum_post(p_token text, p_body text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  err   text;
  lim   int;
  used  int;
  muted text;
  newid uuid;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  muted := public._mute_msg(u.id);
  if muted is not null then
    return jsonb_build_object('ok', false, 'error', muted);
  end if;

  err := public._forum_body_check(p_body, 200, '帖子');
  if err is not null then
    return jsonb_build_object('ok', false, 'error', err);
  end if;

  lim := case when u.role = 'vip' then 5 else 3 end;
  select count(*) into used
    from public.app_forum_posts
   where user_id = u.id
     and (created_at at time zone 'Asia/Shanghai')::date
         = (now() at time zone 'Asia/Shanghai')::date;

  if used >= lim then
    return jsonb_build_object('ok', false, 'error', '今天已经发了 ' || lim || ' 条，明天再来吧');
  end if;

  insert into public.app_forum_posts (user_id, body)
  values (u.id, trim(p_body))
  returning id into newid;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

create or replace function public.api_forum_reply(p_token text, p_post_id uuid, p_body text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  err   text;
  used  int;
  muted text;
  newid uuid;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  muted := public._mute_msg(u.id);
  if muted is not null then
    return jsonb_build_object('ok', false, 'error', muted);
  end if;

  if not exists (select 1 from public.app_forum_posts where id = p_post_id) then
    return jsonb_build_object('ok', false, 'error', '这条帖子已经不存在了');
  end if;

  err := public._forum_body_check(p_body, 200, '跟评');
  if err is not null then
    return jsonb_build_object('ok', false, 'error', err);
  end if;

  select count(*) into used
    from public.app_forum_replies
   where post_id = p_post_id and user_id = u.id;

  if used >= 3 then
    return jsonb_build_object('ok', false, 'error', '这条帖子你最多跟评 3 条');
  end if;

  insert into public.app_forum_replies (post_id, user_id, body)
  values (p_post_id, u.id, trim(p_body))
  returning id into newid;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

-- ------------------------------------------------------------
-- 4. 管理端
-- ------------------------------------------------------------
create or replace function public.api_admin_forum_delete(p_token text, p_id uuid)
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
  delete from public.app_forum_posts where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

create or replace function public.api_admin_forum_reply_delete(p_token text, p_id uuid)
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
  delete from public.app_forum_replies where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

-- 禁言面板用：所有人 + 当前禁言状态
create or replace function public.api_admin_users_for_mute(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid  uuid;
  me   uuid;
  rows jsonb;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  me := aid;

  delete from public.app_mutes where until is not null and until <= now();

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', u.id,
           'username', u.username,
           'name', coalesce(u.display_name, u.username),
           'role', u.role,
           'muted_until', m.until,
           'mute_reason', m.reason,
           'muted', (m.user_id is not null),
           'is_me', u.id = me
         ) order by u.created_at), '[]'::jsonb)
    into rows
    from public.app_users u
    left join public.app_mutes m on m.user_id = u.id;

  return jsonb_build_object('ok', true, 'users', rows);
end;
$$;

create or replace function public.api_admin_mute_users(
  p_token    text,
  p_user_ids uuid[],
  p_minutes  int,
  p_reason   text default ''
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  ids   uuid[];
  uid   uuid;
  until_ts timestamptz;
  cnt   int := 0;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  ids := coalesce(p_user_ids, '{}')::uuid[];
  if array_length(ids, 1) is null then
    return jsonb_build_object('ok', false, 'error', '请先勾选要禁言的人');
  end if;
  if array[aid] <@ ids then
    return jsonb_build_object('ok', false, 'error', '不能禁言自己');
  end if;

  until_ts := case when p_minutes is null then null else now() + (p_minutes || ' minutes')::interval end;

  foreach uid in array ids loop
    insert into public.app_mutes (user_id, until, reason)
    values (uid, until_ts, left(coalesce(p_reason, ''), 500))
    on conflict (user_id) do update
      set until = excluded.until,
          reason = excluded.reason,
          created_at = now();
    cnt := cnt + 1;
  end loop;

  return jsonb_build_object('ok', true, 'count', cnt);
end;
$$;

create or replace function public.api_admin_unmute(
  p_token    text,
  p_user_ids uuid[]
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
  ids uuid[];
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  ids := coalesce(p_user_ids, '{}')::uuid[];
  if array_length(ids, 1) is null then
    return jsonb_build_object('ok', false, 'error', '请先勾选要解除的人');
  end if;

  delete from public.app_mutes where user_id = any(ids);
  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 5. 反馈：加防刷空行（字数和条数不变）
-- ------------------------------------------------------------
create or replace function public.api_feedback_add(p_token text, p_body text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  body  text;
  today int;
  err   text;
  rid   uuid;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  err := public._forum_body_check(p_body, 500, '反馈');
  if err is not null then
    return jsonb_build_object('ok', false, 'error', err);
  end if;
  body := trim(coalesce(p_body, ''));

  select count(*) into today
    from public.app_feedback
   where user_id = u.id
     and created_at >= (date_trunc('day', now() at time zone 'Asia/Shanghai') at time zone 'Asia/Shanghai');

  if today >= 3 then
    return jsonb_build_object('ok', false, 'error', '今天已经发了 3 条反馈，明天再来吧');
  end if;

  insert into public.app_feedback (user_id, body) values (u.id, body) returning id into rid;
  return jsonb_build_object('ok', true, 'id', rid);
end;
$$;

-- ------------------------------------------------------------
-- 6. 权限
-- ------------------------------------------------------------
do $$
declare
  f text;
begin
  foreach f in array array[
    'api_forum_list(text)', 'api_forum_replies(text,uuid)', 'api_forum_post(text,text)',
    'api_forum_reply(text,uuid,text)',
    'api_admin_forum_delete(text,uuid)', 'api_admin_forum_reply_delete(text,uuid)',
    'api_admin_users_for_mute(text)', 'api_admin_mute_users(text,uuid[],int,text)',
    'api_admin_unmute(text,uuid[])',
    'api_feedback_add(text,text)'
  ] loop
    execute format('revoke all on function public.%s from public', f);
    execute format('grant execute on function public.%s to anon, authenticated', f);
  end loop;
end $$;

select '✅ v15 论坛 / 禁言 / 反馈防刷 已就绪' as result;
