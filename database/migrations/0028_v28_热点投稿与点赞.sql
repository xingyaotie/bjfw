-- ============================================================
-- v28：公告小字 + 学生投稿热点 + 论坛点赞 + 免广告白名单
-- 用法：在 v27 之后整段粘贴 → Run。可重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 1. 公告加「小字」
-- ------------------------------------------------------------
alter table public.app_announcements add column if not exists sub text not null default '';

create or replace function public.api_list_announcements(p_token text)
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

  select coalesce(jsonb_agg(x), '[]'::jsonb) into rows
  from (
    select id, title, coalesce(sub, '') as sub, content, pinned, author, created_at, updated_at
      from public.app_announcements
     order by pinned desc, created_at desc
     limit 100
  ) x;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

drop function if exists public.api_admin_save_announcement(text, uuid, text, text, boolean);

create or replace function public.api_admin_save_announcement(
  p_token   text,
  p_id      uuid,
  p_title   text,
  p_content text,
  p_sub     text default '',
  p_pinned  boolean default false
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  me    public.app_users;
  newid uuid;
  sb    text;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if coalesce(trim(p_title), '') = '' or coalesce(trim(p_content), '') = '' then
    return jsonb_build_object('ok', false, 'error', '标题和正文都不能为空');
  end if;

  sb := trim(coalesce(p_sub, ''));
  if length(sb) > 40 then
    return jsonb_build_object('ok', false, 'error', '小字最多 40 个字');
  end if;

  select * into me from public.app_users where id = aid;

  if p_id is null then
    insert into public.app_announcements (title, sub, content, pinned, author)
    values (trim(p_title), sb, trim(p_content), coalesce(p_pinned, false), me.display_name)
    returning id into newid;
  else
    update public.app_announcements
       set title = trim(p_title),
           sub = sb,
           content = trim(p_content),
           pinned = coalesce(p_pinned, false),
           updated_at = now()
     where id = p_id
     returning id into newid;

    if newid is null then
      return jsonb_build_object('ok', false, 'error', '公告不存在');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

-- ------------------------------------------------------------
-- 2. 学生投稿热点（每周 3 次，需审核）
-- ------------------------------------------------------------
create table if not exists public.app_news_applies (
  id         uuid        primary key default gen_random_uuid(),
  user_id    uuid        not null references public.app_users(id) on delete cascade,
  title      text        not null,
  sub        text        not null default '',
  content    text        not null default '',
  status     text        not null default 'pending' check (status in ('pending', 'approved', 'rejected')),
  created_at timestamptz not null default now(),
  decided_at timestamptz
);
create index if not exists app_news_applies_idx on public.app_news_applies (status, created_at desc);

alter table public.app_news_applies enable row level security;
revoke all on public.app_news_applies from anon, authenticated;

create or replace function public.api_news_apply(
  p_token   text,
  p_title   text,
  p_sub     text,
  p_content text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  tt    text;
  sb    text;
  used  int;
  newid uuid;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  tt := trim(coalesce(p_title, ''));
  sb := trim(coalesce(p_sub, ''));

  if tt = '' then
    return jsonb_build_object('ok', false, 'error', '标题不能为空');
  end if;
  if length(tt) > 40 then
    return jsonb_build_object('ok', false, 'error', '标题最多 40 个字');
  end if;
  if length(sb) > 40 then
    return jsonb_build_object('ok', false, 'error', '小字最多 40 个字');
  end if;
  if length(coalesce(p_content, '')) > 2000 then
    return jsonb_build_object('ok', false, 'error', '正文最多 2000 字');
  end if;

  select count(*) into used from public.app_news_applies
   where user_id = u.id and created_at > now() - interval '7 days';
  if used >= 3 then
    return jsonb_build_object('ok', false, 'error', '7 天内最多投稿 3 次，下周再来吧');
  end if;

  insert into public.app_news_applies (user_id, title, sub, content)
  values (u.id, left(tt, 40), left(sb, 40), coalesce(p_content, ''))
  returning id into newid;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

create or replace function public.api_news_my_applies(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  rows jsonb;
  used int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', a.id, 'title', a.title, 'sub', a.sub, 'status', a.status,
           'at', to_char(a.created_at at time zone 'Asia/Shanghai', 'MM-DD HH24:MI')
         ) order by a.created_at desc), '[]'::jsonb)
    into rows
    from public.app_news_applies a where a.user_id = u.id;

  select count(*) into used from public.app_news_applies
   where user_id = u.id and created_at > now() - interval '7 days';

  return jsonb_build_object('ok', true, 'items', rows, 'used', used, 'limit', 3);
end;
$$;

create or replace function public.api_admin_news_applies(p_token text)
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
           'id', a.id, 'title', a.title, 'sub', a.sub, 'content', a.content, 'status', a.status,
           'who', coalesce(u.display_name, u.username), 'login', u.username,
           'at', to_char(a.created_at at time zone 'Asia/Shanghai', 'MM-DD HH24:MI')
         ) order by (a.status = 'pending') desc, a.created_at desc), '[]'::jsonb)
    into rows
    from public.app_news_applies a
    join public.app_users u on u.id = a.user_id;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

-- 同意 → 直接进班级热点；拒绝 → 保留记录
create or replace function public.api_admin_news_decide(p_token text, p_id uuid, p_approve boolean)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
  a   public.app_news_applies;
  who public.app_users;
  newid uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into a from public.app_news_applies where id = p_id;
  if a.id is null then
    return jsonb_build_object('ok', false, 'error', '这条投稿不存在了');
  end if;

  if p_approve then
    select * into who from public.app_users where id = a.user_id;

    insert into public.app_announcements (title, sub, content, pinned, author)
    values (a.title, a.sub,
            case when trim(a.content) = '' then a.title else a.content end,
            false, coalesce(who.display_name, who.username))
    returning id into newid;

    update public.app_news_applies
       set status = 'approved', decided_at = now()
     where id = p_id;
  else
    update public.app_news_applies
       set status = 'rejected', decided_at = now()
     where id = p_id;
  end if;

  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 3. 论坛点赞
-- ------------------------------------------------------------
create table if not exists public.app_forum_likes (
  post_id    uuid        not null references public.app_forum_posts(id) on delete cascade,
  user_id    uuid        not null references public.app_users(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (post_id, user_id)
);

alter table public.app_forum_likes enable row level security;
revoke all on public.app_forum_likes from anon, authenticated;

create or replace function public.api_forum_like(p_token text, p_post_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  liked boolean;
  cnt   int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if not exists (select 1 from public.app_forum_posts where id = p_post_id) then
    return jsonb_build_object('ok', false, 'error', '这条帖子已经不存在了');
  end if;

  if exists (select 1 from public.app_forum_likes where post_id = p_post_id and user_id = u.id) then
    delete from public.app_forum_likes where post_id = p_post_id and user_id = u.id;
    liked := false;
  else
    insert into public.app_forum_likes (post_id, user_id) values (p_post_id, u.id);
    liked := true;
  end if;

  select count(*) into cnt from public.app_forum_likes where post_id = p_post_id;
  return jsonb_build_object('ok', true, 'liked', liked, 'count', cnt);
end;
$$;

-- 谁赞了我的帖子（论坛右上角的消息）
create or replace function public.api_forum_my_likes(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  rows jsonb;
  cnt  int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'post_id', l.post_id,
           'post_body', left(p.body, 40),
           'from_id', l.user_id,
           'from_name', coalesce(fu.display_name, fu.username),
           'at', to_char(l.created_at at time zone 'Asia/Shanghai', 'MM-DD HH24:MI')
         ) order by l.created_at desc), '[]'::jsonb)
    into rows
    from public.app_forum_likes l
    join public.app_forum_posts p on p.id = l.post_id
    join public.app_users fu on fu.id = l.user_id
   where p.user_id = u.id;

  select count(*) into cnt
    from public.app_forum_likes l
    join public.app_forum_posts p on p.id = l.post_id
   where p.user_id = u.id;

  return jsonb_build_object('ok', true, 'items', rows, 'total', cnt);
end;
$$;

-- 帖子列表带点赞数 / 我是否赞过
create or replace function public.api_forum_list(p_token text, p_scope text default 'all')
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  rows  jsonb;
  lim   int;
  used  int;
  sc    text;
  cid   uuid;
  cat   public.app_forum_cats;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  sc := coalesce(nullif(trim(p_scope), ''), 'all');
  if sc not in ('all', 'public') then
    begin
      cid := sc::uuid;
    exception when others then
      cid := null;
      sc := 'all';
    end;
  end if;

  if sc not in ('all', 'public') and cid is not null then
    select * into cat from public.app_forum_cats where id = cid and status = 'approved';
    if cat.id is null then
      return jsonb_build_object('ok', false, 'error', '这个类别不存在了');
    end if;
  end if;

  delete from public.app_bans  where until is not null and until <= now();
  delete from public.app_mutes where until is not null and until <= now();

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', p.id,
           'body', p.body,
           'user_id', p.user_id,
           'cat_id', p.cat_id,
           'cat_name', ct.name,
           'author', coalesce(au.display_name, au.username),
           'author_role', au.role,
           'author_banned', (b.user_id is not null),
           'author_banned_forever', (b.user_id is not null and b.until is null),
           'author_muted', (mt.user_id is not null),
           'author_muted_forever', (mt.user_id is not null and mt.until is null),
           'is_mine', p.user_id = u.id,
           'created_at', to_char(p.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI'),
           'reply_count', (select count(*) from public.app_forum_replies r where r.post_id = p.id),
           'like_count', (select count(*) from public.app_forum_likes lk where lk.post_id = p.id),
           'liked', exists (select 1 from public.app_forum_likes lk where lk.post_id = p.id and lk.user_id = u.id),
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
    left join public.app_forum_cats ct on ct.id = p.cat_id
    left join public.app_bans b on b.user_id = p.user_id
    left join public.app_mutes mt on mt.user_id = p.user_id
   where (sc = 'all')
      or (sc = 'public' and p.cat_id is null)
      or (cid is not null and p.cat_id = cid);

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
    'muted', public._mute_msg(u.id),
    'scope', case when cid is not null then cid::text else sc end,
    'cat', case when cat.id is not null then jsonb_build_object(
             'id', cat.id, 'name', cat.name, 'sub', cat.sub,
             'official', cat.created_by is null,
             'creator', case when cat.created_by is null then '官方'
                             else (select coalesce(display_name, username) from public.app_users where id = cat.created_by) end
           ) else null end
  );
end;
$$;

-- ------------------------------------------------------------
-- 4. 免广告白名单
-- ------------------------------------------------------------
alter table public.app_users add column if not exists ad_free_login boolean not null default false;
alter table public.app_users add column if not exists ad_free_grid  boolean not null default false;

create or replace function public._profile_json(u public.app_users)
returns jsonb
language sql
stable
as $$
  select jsonb_build_object(
    'id',            u.id,
    'username',      u.username,
    'role',          u.role,
    'display_name',  u.display_name,
    'class_name',    u.class_name,
    'student_no',    u.student_no,
    'phone',         u.phone,
    'status',        u.status,
    'last_login_at', u.last_login_at,
    'theme',         u.theme,
    'snow_bg',       u.snow_bg,
    'member_plan_id',   u.member_plan_id,
    'member_plan_name', (select p.name from public.app_member_plans p where p.id = u.member_plan_id),
    'gender',        u.gender,
    'gender_set_at', u.gender_set_at,
    'birth_year',    u.birth_year,
    'birth_month',   u.birth_month,
    'birth_day',     u.birth_day,
    'birthday_set_at', u.birthday_set_at,
    'bio',           u.bio,
    'bio_set_at',    u.bio_set_at,
    'ad_free_login', u.ad_free_login,
    'ad_free_grid',  u.ad_free_grid
  );
$$;

create or replace function public.api_admin_ad_free_list(p_token text)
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
           'id', u.id,
           'name', coalesce(u.display_name, u.username),
           'username', u.username,
           'role', u.role,
           'login_free', u.ad_free_login,
           'grid_free', u.ad_free_grid
         ) order by u.created_at), '[]'::jsonb)
    into rows
    from public.app_users u;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

create or replace function public.api_admin_set_ad_free(
  p_token  text,
  p_user_id uuid,
  p_login  boolean,
  p_grid   boolean
)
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

  update public.app_users
     set ad_free_login = coalesce(p_login, false),
         ad_free_grid  = coalesce(p_grid, false)
   where id = p_user_id;

  if not found then
    return jsonb_build_object('ok', false, 'error', '这个账号不存在了');
  end if;

  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 5. 权限
-- ------------------------------------------------------------
do $$
declare
  f text;
begin
  foreach f in array array[
    'api_list_announcements(text)',
    'api_admin_save_announcement(text,uuid,text,text,text,boolean)',
    'api_news_apply(text,text,text,text)', 'api_news_my_applies(text)',
    'api_admin_news_applies(text)', 'api_admin_news_decide(text,uuid,boolean)',
    'api_forum_like(text,uuid)', 'api_forum_my_likes(text)',
    'api_forum_list(text,text)',
    'api_admin_ad_free_list(text)', 'api_admin_set_ad_free(text,uuid,boolean,boolean)'
  ] loop
    execute format('revoke all on function public.%s from public', f);
    execute format('grant execute on function public.%s to anon, authenticated', f);
  end loop;
end $$;

select '✅ v28 公告小字 + 投稿热点 + 点赞 + 免广告 已就绪' as result;
