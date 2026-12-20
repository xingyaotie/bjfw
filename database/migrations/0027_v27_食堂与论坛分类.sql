-- ============================================================
-- v27：本周食堂菜单 + 论坛分类（类贴吧）+ 类别申请
-- 用法：在 v26 之后整段粘贴 → Run。可重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 1. 食堂菜单（存 app_settings，支持图片）
-- ------------------------------------------------------------
create or replace function public.api_canteen_get(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  v text;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v := coalesce((select value from public.app_settings where key = 'canteen_menu'), '');
  return jsonb_build_object('ok', true, 'content', v);
end;
$$;

create or replace function public.api_admin_canteen_save(p_token text, p_content text)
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

  v := coalesce(p_content, '');
  if length(v) > 900000 then
    return jsonb_build_object('ok', false, 'error', '内容太大了，请少放几张图');
  end if;

  insert into public.app_settings (key, value, updated_at)
  values ('canteen_menu', v, now())
  on conflict (key) do update set value = excluded.value, updated_at = now();

  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 2. 论坛分类
--    status: approved 已通过 / pending 待审核 / rejected 已拒绝
--    created_by 为空 = 官方创建
-- ------------------------------------------------------------
create table if not exists public.app_forum_cats (
  id         uuid        primary key default gen_random_uuid(),
  name       text        not null,
  sub        text        not null default '',
  status     text        not null default 'approved'
             check (status in ('approved', 'pending', 'rejected')),
  created_by uuid        references public.app_users(id) on delete set null,
  created_at timestamptz not null default now(),
  decided_at timestamptz
);

alter table public.app_forum_cats enable row level security;
revoke all on public.app_forum_cats from anon, authenticated;

alter table public.app_forum_posts add column if not exists cat_id uuid
  references public.app_forum_cats(id) on delete set null;
create index if not exists app_forum_posts_cat_idx on public.app_forum_posts (cat_id);

-- 类别列表（已通过的，带帖子数）
create or replace function public.api_forum_cats(p_token text)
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
           'id', c.id,
           'name', c.name,
           'sub', c.sub,
           'official', c.created_by is null,
           'creator', case when c.created_by is null then '官方'
                           else coalesce(cu.display_name, cu.username) end,
           'post_count', (select count(*) from public.app_forum_posts p where p.cat_id = c.id)
         ) order by c.created_at), '[]'::jsonb)
    into rows
    from public.app_forum_cats c
    left join public.app_users cu on cu.id = c.created_by
   where c.status = 'approved';

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

-- 我的申请（含已拒绝）
create or replace function public.api_forum_my_cats(p_token text)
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
           'id', c.id, 'name', c.name, 'sub', c.sub, 'status', c.status,
           'at', to_char(c.created_at at time zone 'Asia/Shanghai', 'MM-DD HH24:MI')
         ) order by c.created_at desc), '[]'::jsonb)
    into rows
    from public.app_forum_cats c
   where c.created_by = u.id;

  select count(*) into used from public.app_forum_cats
   where created_by = u.id and created_at > now() - interval '7 days';

  return jsonb_build_object('ok', true, 'items', rows, 'used', used, 'limit', 2);
end;
$$;

-- 申请新增类别（7 天 2 个）
create or replace function public.api_forum_cat_apply(p_token text, p_name text, p_sub text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  nm    text;
  used  int;
  newid uuid;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  nm := trim(coalesce(p_name, ''));
  if nm = '' then
    return jsonb_build_object('ok', false, 'error', '请填写类别名称');
  end if;
  if length(nm) > 12 then
    return jsonb_build_object('ok', false, 'error', '类别名称最多 12 个字');
  end if;
  if length(coalesce(p_sub, '')) > 40 then
    return jsonb_build_object('ok', false, 'error', '小字最多 40 个字');
  end if;

  if exists (select 1 from public.app_forum_cats where name = nm) then
    return jsonb_build_object('ok', false, 'error', '已经有同名类别了');
  end if;

  select count(*) into used from public.app_forum_cats
   where created_by = u.id and created_at > now() - interval '7 days';
  if used >= 2 then
    return jsonb_build_object('ok', false, 'error', '7 天内最多申请 2 个类别，过几天再来吧');
  end if;

  insert into public.app_forum_cats (name, sub, status, created_by)
  values (left(nm, 12), coalesce(p_sub, ''), 'pending', u.id)
  returning id into newid;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

-- 管理端：所有类别（含待审核）
create or replace function public.api_admin_forum_cats(p_token text)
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
           'id', c.id,
           'name', c.name,
           'sub', c.sub,
           'status', c.status,
           'official', c.created_by is null,
           'creator', case when c.created_by is null then '官方'
                           else coalesce(cu.display_name, cu.username) end,
           'post_count', (select count(*) from public.app_forum_posts p where p.cat_id = c.id),
           'at', to_char(c.created_at at time zone 'Asia/Shanghai', 'MM-DD HH24:MI')
         ) order by (c.status = 'pending') desc, c.created_at desc), '[]'::jsonb)
    into rows
    from public.app_forum_cats c
    left join public.app_users cu on cu.id = c.created_by;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

-- 管理端：新建 / 修改（官方类别）
create or replace function public.api_admin_forum_cat_save(
  p_token text, p_id uuid, p_name text, p_sub text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid  uuid;
  nm   text;
  cid  uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  nm := trim(coalesce(p_name, ''));
  if nm = '' then
    return jsonb_build_object('ok', false, 'error', '请填写类别名称');
  end if;
  if length(nm) > 12 then
    return jsonb_build_object('ok', false, 'error', '类别名称最多 12 个字');
  end if;

  if exists (select 1 from public.app_forum_cats where name = nm and (p_id is null or id <> p_id)) then
    return jsonb_build_object('ok', false, 'error', '已经有同名类别了');
  end if;

  if p_id is null then
    insert into public.app_forum_cats (name, sub, status, created_by)
    values (left(nm, 12), coalesce(p_sub, ''), 'approved', null)
    returning id into cid;
  else
    update public.app_forum_cats
       set name = left(nm, 12), sub = coalesce(p_sub, ''), status = 'approved'
     where id = p_id
     returning id into cid;
    if cid is null then
      return jsonb_build_object('ok', false, 'error', '这个类别不存在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', cid);
end;
$$;

-- 管理端：同意 / 拒绝（拒绝保留，申请人能看到）
create or replace function public.api_admin_forum_cat_decide(p_token text, p_id uuid, p_approve boolean)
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

  update public.app_forum_cats
     set status = case when p_approve then 'approved' else 'rejected' end,
         decided_at = now()
   where id = p_id;

  if not found then
    return jsonb_build_object('ok', false, 'error', '这个类别不存在了');
  end if;

  return jsonb_build_object('ok', true, 'status', case when p_approve then 'approved' else 'rejected' end);
end;
$$;

create or replace function public.api_admin_forum_cat_delete(p_token text, p_id uuid)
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
  delete from public.app_forum_cats where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 3. 论坛列表：按类别筛选
--    p_scope: 'all' 全部 / 'public' 公共 / 类别 id
-- ------------------------------------------------------------
drop function if exists public.api_forum_list(text);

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

-- 发帖带类别
drop function if exists public.api_forum_post(text, text);

create or replace function public.api_forum_post(p_token text, p_body text, p_cat_id uuid default null)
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

  if p_cat_id is not null
     and not exists (select 1 from public.app_forum_cats where id = p_cat_id and status = 'approved') then
    return jsonb_build_object('ok', false, 'error', '这个类别不存在了');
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

  insert into public.app_forum_posts (user_id, body, cat_id)
  values (u.id, trim(p_body), p_cat_id)
  returning id into newid;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

-- ------------------------------------------------------------
-- 4. 权限
-- ------------------------------------------------------------
do $$
declare
  f text;
begin
  foreach f in array array[
    'api_canteen_get(text)', 'api_admin_canteen_save(text,text)',
    'api_forum_cats(text)', 'api_forum_my_cats(text)', 'api_forum_cat_apply(text,text,text)',
    'api_admin_forum_cats(text)', 'api_admin_forum_cat_save(text,uuid,text,text)',
    'api_admin_forum_cat_decide(text,uuid,boolean)', 'api_admin_forum_cat_delete(text,uuid)',
    'api_forum_list(text,text)', 'api_forum_post(text,text,uuid)'
  ] loop
    execute format('revoke all on function public.%s from public', f);
    execute format('grant execute on function public.%s to anon, authenticated', f);
  end loop;
end $$;

select '✅ v27 食堂菜单 + 论坛分类 已就绪' as result;
