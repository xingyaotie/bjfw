-- ============================================================
-- 会员权益 + 广告推销（v9 补丁）
-- 用法：SQL Editor → 整段粘贴 → Run，看到 ✅ 就成。可重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 1. 会员权益卡片
-- ------------------------------------------------------------
create table if not exists public.app_member_cards (
  id         uuid        primary key default gen_random_uuid(),
  title      text        not null,
  content    text        not null default '',
  created_at timestamptz not null default now()
);

alter table public.app_member_cards enable row level security;
revoke all on public.app_member_cards from anon, authenticated;

create or replace function public.api_member_list(p_token text)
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
           'id', c.id, 'title', c.title, 'content', c.content
         ) order by c.created_at), '[]'::jsonb)
    into rows
    from public.app_member_cards c;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

create or replace function public.api_admin_member_save(p_token text, p_id uuid, p_title text, p_content text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  tt    text;
  body  text;
  newid uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  tt := trim(coalesce(p_title, ''));
  body := coalesce(p_content, '');

  if tt = '' then
    return jsonb_build_object('ok', false, 'error', '标题不能为空');
  end if;
  if length(tt) > 60 then
    return jsonb_build_object('ok', false, 'error', '标题最多 60 个字');
  end if;
  if length(body) > 600000 then
    return jsonb_build_object('ok', false, 'error', '内容太大了，少放几张图');
  end if;

  if p_id is null then
    insert into public.app_member_cards (title, content) values (tt, body) returning id into newid;
  else
    update public.app_member_cards set title = tt, content = body where id = p_id returning id into newid;
    if newid is null then
      return jsonb_build_object('ok', false, 'error', '这条已经不在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

create or replace function public.api_admin_member_delete(p_token text, p_id uuid)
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
  delete from public.app_member_cards where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 2. 广告推销
-- ------------------------------------------------------------
create table if not exists public.app_ads (
  id         uuid        primary key default gen_random_uuid(),
  name       text        not null,
  created_at timestamptz not null default now()
);

create table if not exists public.app_ad_branches (
  id         uuid        primary key default gen_random_uuid(),
  ad_id      uuid        not null references public.app_ads(id) on delete cascade,
  name       text        not null,
  content    text        not null default '',
  paid       boolean     not null default false,
  tiers      jsonb       not null default '[]'::jsonb,
  active     boolean     not null default false,
  start_date date,
  end_date   date,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists app_ad_branches_idx on public.app_ad_branches (ad_id);

alter table public.app_ads         enable row level security;
alter table public.app_ad_branches enable row level security;
revoke all on public.app_ads         from anon, authenticated;
revoke all on public.app_ad_branches from anon, authenticated;

create or replace function public.api_ad_list(p_token text)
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

  select coalesce(jsonb_agg(x order by x.created_at desc), '[]'::jsonb) into rows
  from (
    select a.id, a.name, a.created_at,
           (select count(*) from public.app_ad_branches b where b.ad_id = a.id) as branch_count
      from public.app_ads a
     order by a.created_at desc
     limit 100
  ) x;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

create or replace function public.api_ad_detail(p_token text, p_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u      public.app_users;
  a      public.app_ads;
  branch jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into a from public.app_ads where id = p_id;
  if a.id is null then
    return jsonb_build_object('ok', false, 'error', '这个广告已经不在了');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', b.id, 'name', b.name, 'content', b.content,
           'paid', b.paid, 'tiers', b.tiers, 'active', b.active,
           'start_date', b.start_date, 'end_date', b.end_date
         ) order by b.created_at), '[]'::jsonb)
    into branch
    from public.app_ad_branches b
   where b.ad_id = a.id;

  return jsonb_build_object('ok', true,
    'project', jsonb_build_object('id', a.id, 'name', a.name),
    'branches', branch);
end;
$$;

-- 登录时播的那一条（全库只有一条 active）
create or replace function public.api_ad_current(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  b public.app_ad_branches;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into b from public.app_ad_branches where active order by updated_at desc limit 1;
  if b.id is null then
    return jsonb_build_object('ok', true, 'ad', null);
  end if;

  return jsonb_build_object('ok', true, 'ad', jsonb_build_object(
    'id', b.id, 'name', b.name, 'content', b.content
  ));
end;
$$;

create or replace function public.api_admin_ad_save(p_token text, p_id uuid, p_name text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  nm    text;
  newid uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  nm := trim(coalesce(p_name, ''));
  if nm = '' then
    return jsonb_build_object('ok', false, 'error', '名称不能为空');
  end if;
  if length(nm) > 40 then
    return jsonb_build_object('ok', false, 'error', '名称最多 40 个字');
  end if;

  if p_id is null then
    insert into public.app_ads (name) values (nm) returning id into newid;
  else
    update public.app_ads set name = nm where id = p_id returning id into newid;
    if newid is null then
      return jsonb_build_object('ok', false, 'error', '这个广告已经不在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

create or replace function public.api_admin_ad_delete(p_token text, p_id uuid)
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
  delete from public.app_ads where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

create or replace function public.api_admin_ad_branch_save(
  p_token    text,
  p_id       uuid,
  p_ad_id    uuid,
  p_name     text,
  p_content  text,
  p_paid     boolean default false,
  p_tiers    jsonb default '[]'::jsonb,
  p_active   boolean default false,
  p_start    date default null,
  p_end      date default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid     uuid;
  nm      text;
  body    text;
  v_tiers jsonb;
  newid   uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  nm := trim(coalesce(p_name, ''));
  body := coalesce(p_content, '');
  v_tiers := case when jsonb_typeof(coalesce(p_tiers, '[]'::jsonb)) = 'array'
                  then coalesce(p_tiers, '[]'::jsonb) else '[]'::jsonb end;

  if nm = '' then
    return jsonb_build_object('ok', false, 'error', '分支名称不能为空');
  end if;
  if length(nm) > 60 then
    return jsonb_build_object('ok', false, 'error', '分支名称最多 60 个字');
  end if;
  if length(body) > 600000 then
    return jsonb_build_object('ok', false, 'error', '内容太大了，少放几张图');
  end if;
  if jsonb_array_length(v_tiers) > 10 then
    return jsonb_build_object('ok', false, 'error', '价格最多填 10 个');
  end if;
  if p_start is not null and p_end is not null and p_end < p_start then
    return jsonb_build_object('ok', false, 'error', '结束日期不能早于开始日期');
  end if;

  -- 全库只留一条「正在播放」
  if coalesce(p_active, false) then
    update public.app_ad_branches set active = false where active = true;
  end if;

  if p_id is null then
    if p_ad_id is null or not exists (select 1 from public.app_ads where id = p_ad_id) then
      return jsonb_build_object('ok', false, 'error', '广告名称不存在');
    end if;

    insert into public.app_ad_branches (ad_id, name, content, paid, tiers, active, start_date, end_date)
    values (p_ad_id, nm, body, coalesce(p_paid, false), v_tiers, coalesce(p_active, false), p_start, p_end)
    returning id into newid;
  else
    update public.app_ad_branches
       set name = nm,
           content = body,
           paid = coalesce(p_paid, false),
           tiers = v_tiers,
           active = coalesce(p_active, false),
           start_date = p_start,
           end_date = p_end,
           updated_at = now()
     where id = p_id
     returning id into newid;

    if newid is null then
      return jsonb_build_object('ok', false, 'error', '这个分支已经不存在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

create or replace function public.api_admin_ad_branch_delete(p_token text, p_id uuid)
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
  delete from public.app_ad_branches where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 3. 付费申请：支持广告分支（去掉旧外键，加 source）
-- ------------------------------------------------------------
alter table public.app_pay_requests drop constraint if exists app_pay_requests_branch_id_fkey;
alter table public.app_pay_requests add column if not exists source text not null default 'debug';

create or replace function public.api_ad_pay_request_add(
  p_token     text,
  p_branch_id uuid,
  p_tier_name text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  b     public.app_ad_branches;
  a     public.app_ads;
  tier  jsonb;
  price numeric(10, 2);
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into b from public.app_ad_branches where id = p_branch_id;
  if b.id is null then
    return jsonb_build_object('ok', false, 'error', '这个广告分支已经不存在了');
  end if;
  if not b.paid then
    return jsonb_build_object('ok', false, 'error', '这个分支不需要付费');
  end if;

  select t into tier from jsonb_array_elements(b.tiers) t where t ->> 'name' = p_tier_name limit 1;
  if tier is null then
    return jsonb_build_object('ok', false, 'error', '这个价格选项已经没了，刷新看看');
  end if;

  price := coalesce((tier ->> 'price')::numeric, 0);

  select * into a from public.app_ads where id = b.ad_id;

  insert into public.app_pay_requests
    (user_id, branch_id, project_name, branch_name, tier_name, price, source)
  values
    (u.id, b.id, coalesce(a.name, ''), b.name, p_tier_name, price, 'ad');

  return jsonb_build_object('ok', true, 'price', price);
end;
$$;

-- 管理端列表带上 source，方便区分
create or replace function public.api_admin_pay_list(p_token text, p_status text default 'all')
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid  uuid;
  st   text;
  rows jsonb;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  st := coalesce(nullif(trim(p_status), ''), 'all');

  select coalesce(jsonb_agg(x order by x.created_at desc), '[]'::jsonb) into rows
  from (
    select r.id, r.project_name, r.branch_name, r.tier_name, r.price,
           r.status, r.note, r.allow_reply, r.created_at, r.handled_at, r.source,
           coalesce(u.display_name, u.username) as who,
           u.username as login
      from public.app_pay_requests r
      join public.app_users u on u.id = r.user_id
     where st = 'all' or r.status = st
     order by r.created_at desc
     limit 200
  ) x;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

-- ------------------------------------------------------------
-- 4. 权限
-- ------------------------------------------------------------
revoke all on function public.api_member_list(text) from public;
revoke all on function public.api_admin_member_save(text, uuid, text, text) from public;
revoke all on function public.api_admin_member_delete(text, uuid) from public;
revoke all on function public.api_ad_list(text) from public;
revoke all on function public.api_ad_detail(text, uuid) from public;
revoke all on function public.api_ad_current(text) from public;
revoke all on function public.api_admin_ad_save(text, uuid, text) from public;
revoke all on function public.api_admin_ad_delete(text, uuid) from public;
revoke all on function public.api_admin_ad_branch_save(text, uuid, uuid, text, text, boolean, jsonb, boolean, date, date) from public;
revoke all on function public.api_admin_ad_branch_delete(text, uuid) from public;
revoke all on function public.api_ad_pay_request_add(text, uuid, text) from public;

grant execute on function public.api_member_list(text) to anon, authenticated;
grant execute on function public.api_admin_member_save(text, uuid, text, text) to anon, authenticated;
grant execute on function public.api_admin_member_delete(text, uuid) to anon, authenticated;
grant execute on function public.api_ad_list(text) to anon, authenticated;
grant execute on function public.api_ad_detail(text, uuid) to anon, authenticated;
grant execute on function public.api_ad_current(text) to anon, authenticated;
grant execute on function public.api_admin_ad_save(text, uuid, text) to anon, authenticated;
grant execute on function public.api_admin_ad_delete(text, uuid) to anon, authenticated;
grant execute on function public.api_admin_ad_branch_save(text, uuid, uuid, text, text, boolean, jsonb, boolean, date, date) to anon, authenticated;
grant execute on function public.api_admin_ad_branch_delete(text, uuid) to anon, authenticated;
grant execute on function public.api_ad_pay_request_add(text, uuid, text) to anon, authenticated;

select '✅ 会员与广告模块已就绪' as result;
