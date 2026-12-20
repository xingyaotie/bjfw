-- ============================================================
-- v12：魔方类别 / 会员方案 / 主题与雪山 / 急救箱强制退出
-- 用法：在 课表模块.sql 之后整段粘贴 → Run。可重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 1. 魔方类别（可自定义，管理端能加能删）
--    原来 cube_type 只能取 6 个写死的值，这里改成一张表
-- ------------------------------------------------------------
create table if not exists public.app_cube_types (
  code       text        primary key,
  label      text        not null,
  sort       int         not null default 100,
  created_at timestamptz not null default now()
);

alter table public.app_cube_types enable row level security;
revoke all on public.app_cube_types from anon, authenticated;

insert into public.app_cube_types (code, label, sort) values
  ('2',        '二阶',        10),
  ('3',        '三阶',        20),
  ('4',        '四阶',        30),
  ('5',        '五阶',        40),
  ('high',     '高阶',        50),
  ('all',      '全阶',        60),
  ('pyramid',  '金字塔魔方',  70),
  ('mirror',   '镜面魔方',    80),
  ('megaminx', '五魔方',      90)
on conflict (code) do nothing;

-- 拆掉写死的 CHECK（往后类别由表决定）
alter table public.app_cube_tutorials
  drop constraint if exists app_cube_tutorials_cube_type_check;

-- 类别列表（学生筛选用，带每个类别的教程数）
create or replace function public.api_cube_types(p_token text)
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
           'code',  t.code,
           'label', t.label,
           'sort',  t.sort,
           'count', (select count(*) from public.app_cube_tutorials x where x.cube_type = t.code)
         ) order by t.sort, t.label), '[]'::jsonb)
    into rows
    from public.app_cube_types t;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

create or replace function public.api_admin_cube_type_add(p_token text, p_label text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  lb    text;
  cd    text;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  lb := trim(coalesce(p_label, ''));
  if lb = '' then
    return jsonb_build_object('ok', false, 'error', '请填写类别名称');
  end if;
  if length(lb) > 20 then
    return jsonb_build_object('ok', false, 'error', '类别名称最多 20 个字');
  end if;
  if exists (select 1 from public.app_cube_types where label = lb) then
    return jsonb_build_object('ok', false, 'error', '已经有同名类别了');
  end if;

  cd := 'c' || substr(replace(gen_random_uuid()::text, '-', ''), 1, 8);

  insert into public.app_cube_types (code, label, sort)
  values (cd, lb, coalesce((select max(sort) from public.app_cube_types), 0) + 10);

  return jsonb_build_object('ok', true, 'code', cd, 'label', lb);
end;
$$;

-- 删除类别：连同这个类别下的教程一起删（前端会二次确认）
create or replace function public.api_admin_cube_type_delete(p_token text, p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid     uuid;
  cd      text;
  cnt     int := 0;
  lefts   int;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  cd := trim(coalesce(p_code, ''));

  if not exists (select 1 from public.app_cube_types where code = cd) then
    return jsonb_build_object('ok', false, 'error', '这个类别已经不存在了');
  end if;

  select count(*) into lefts from public.app_cube_types;
  if lefts <= 1 then
    return jsonb_build_object('ok', false, 'error', '至少要留一个类别');
  end if;

  delete from public.app_cube_tutorials where cube_type = cd;
  get diagnostics cnt = row_count;

  delete from public.app_cube_types where code = cd;

  return jsonb_build_object('ok', true, 'deleted_tutorials', cnt);
end;
$$;

-- ------------------------------------------------------------
-- 2. 会员方案（两层：方案 → 权益条目）
-- ------------------------------------------------------------
create table if not exists public.app_member_plans (
  id         uuid        primary key default gen_random_uuid(),
  name       text        not null,
  sort       int         not null default 100,
  created_at timestamptz not null default now()
);

alter table public.app_member_plans enable row level security;
revoke all on public.app_member_plans from anon, authenticated;

alter table public.app_member_cards add column if not exists plan_id uuid;
alter table public.app_users      add column if not exists member_plan_id uuid;

-- 老数据：还没有方案时，建一个「默认方案」把现有权益收进去
do $$
declare pid uuid;
begin
  if not exists (select 1 from public.app_member_plans) then
    insert into public.app_member_plans (name, sort) values ('默认方案', 10) returning id into pid;
    update public.app_member_cards set plan_id = pid where plan_id is null;
  end if;
end $$;

-- 学生端/管理端共用：所有方案 + 各自的条目 + 自己被分到的方案
create or replace function public.api_member_page(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  rows  jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id',    p.id,
           'name',  p.name,
           'sort',  p.sort,
           'users', (select count(*) from public.app_users x where x.member_plan_id = p.id),
           'items', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', c.id, 'title', c.title, 'content', c.content
                    ) order by c.created_at)
               from public.app_member_cards c where c.plan_id = p.id
           ), '[]'::jsonb)
         ) order by p.sort, p.created_at), '[]'::jsonb)
    into rows
    from public.app_member_plans p;

  return jsonb_build_object('ok', true, 'plans', rows, 'my_plan_id', u.member_plan_id);
end;
$$;

create or replace function public.api_admin_member_plan_save(
  p_token text,
  p_id    uuid,
  p_name  text
)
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
    return jsonb_build_object('ok', false, 'error', '请填写方案名称');
  end if;
  if length(nm) > 30 then
    return jsonb_build_object('ok', false, 'error', '方案名称最多 30 个字');
  end if;

  if p_id is null then
    insert into public.app_member_plans (name, sort)
    values (nm, coalesce((select max(sort) from public.app_member_plans), 0) + 10)
    returning id into newid;
  else
    update public.app_member_plans set name = nm where id = p_id returning id into newid;
    if newid is null then
      return jsonb_build_object('ok', false, 'error', '这个方案已经不存在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

-- 删方案：条目一起删，原来挂在这个方案上的人变回没有方案
create or replace function public.api_admin_member_plan_delete(p_token text, p_id uuid)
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

  delete from public.app_member_cards   where plan_id = p_id;
  update public.app_users set member_plan_id = null where member_plan_id = p_id;
  delete from public.app_member_plans   where id = p_id;

  return jsonb_build_object('ok', true);
end;
$$;

create or replace function public.api_admin_member_item_save(
  p_token   text,
  p_id      uuid,
  p_plan_id uuid,
  p_title   text,
  p_content text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  tt    text;
  newid uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  tt := trim(coalesce(p_title, ''));
  if tt = '' then
    return jsonb_build_object('ok', false, 'error', '请填写权益标题');
  end if;
  if length(tt) > 60 then
    return jsonb_build_object('ok', false, 'error', '标题最多 60 个字');
  end if;
  if not exists (select 1 from public.app_member_plans where id = p_plan_id) then
    return jsonb_build_object('ok', false, 'error', '方案不存在，刷新一下再试');
  end if;

  if p_id is null then
    insert into public.app_member_cards (plan_id, title, content)
    values (p_plan_id, tt, coalesce(p_content, ''))
    returning id into newid;
  else
    update public.app_member_cards
       set plan_id = p_plan_id, title = tt, content = coalesce(p_content, '')
     where id = p_id
     returning id into newid;
    if newid is null then
      return jsonb_build_object('ok', false, 'error', '这条权益已经不存在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

create or replace function public.api_admin_member_item_delete(p_token text, p_id uuid)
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

-- 改身份：多一个「分到哪个会员方案」；不再是高级就自动清空方案
drop function if exists public.api_admin_set_role(text, uuid, text);

create or replace function public.api_admin_set_role(
  p_token   text,
  p_id      uuid,
  p_role    text,
  p_plan_id uuid default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
  rl  text;
  pl  uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if p_id = aid then
    return jsonb_build_object('ok', false, 'error', '不能改自己的身份');
  end if;

  rl := trim(coalesce(p_role, ''));
  if rl not in ('user', 'vip', 'admin') then
    return jsonb_build_object('ok', false, 'error', '身份只能是 user / vip / admin');
  end if;

  pl := p_plan_id;
  if rl <> 'vip' then
    pl := null;                                  -- 只有高级用户才有会员方案
  elsif pl is not null and not exists (select 1 from public.app_member_plans where id = pl) then
    return jsonb_build_object('ok', false, 'error', '这个会员方案已经不存在了');
  end if;

  update public.app_users
     set role = rl,
         member_plan_id = pl
   where id = p_id;

  if not found then
    return jsonb_build_object('ok', false, 'error', '这个账号已经不存在了');
  end if;

  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 3. 主题 / 雪山背景（跟着账号走，不存在本地）
--    theme: red 红 / wujin 乌金 / danxia 丹霞 / tianlan 天蓝 / hantan 寒潭
-- ------------------------------------------------------------
alter table public.app_users add column if not exists theme   text    not null default 'red';
alter table public.app_users add column if not exists snow_bg boolean not null default false;

do $$
begin
  if not exists (select 1 from pg_constraint where conname = 'app_users_theme_chk') then
    alter table public.app_users
      add constraint app_users_theme_chk
      check (theme in ('red', 'wujin', 'danxia', 'tianlan', 'hantan'));
  end if;
end $$;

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
    'member_plan_name', (select p.name from public.app_member_plans p where p.id = u.member_plan_id)
  );
$$;

-- 存自己的配色 / 雪山开关
create or replace function public.api_set_prefs(
  p_token text,
  p_theme text,
  p_snow  boolean default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  th text;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  -- 配色和雪山只给高级用户 / 管理员
  if u.role not in ('vip', 'admin') then
    return jsonb_build_object('ok', false, 'error', '专属配色只有高级用户能用');
  end if;

  th := trim(coalesce(p_theme, 'red'));
  if th not in ('red', 'wujin', 'danxia', 'tianlan', 'hantan') then
    return jsonb_build_object('ok', false, 'error', '不认识的配色');
  end if;

  update public.app_users
     set theme   = th,
         snow_bg = coalesce(p_snow, snow_bg)
   where id = u.id;

  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 4. 急救箱：强制退出所有人（管理员自己也会掉线）
-- ------------------------------------------------------------
create or replace function public.api_admin_force_logout_all(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid  uuid;
  cnt  int;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select count(*) into cnt from public.app_sessions;
  delete from public.app_sessions where token is not null;

  return jsonb_build_object('ok', true, 'kicked', cnt);
end;
$$;

-- ------------------------------------------------------------
-- 5. 权限
-- ------------------------------------------------------------
revoke all on function public.api_cube_types(text) from public;
revoke all on function public.api_admin_cube_type_add(text, text) from public;
revoke all on function public.api_admin_cube_type_delete(text, text) from public;
revoke all on function public.api_member_page(text) from public;
revoke all on function public.api_admin_member_plan_save(text, uuid, text) from public;
revoke all on function public.api_admin_member_plan_delete(text, uuid) from public;
revoke all on function public.api_admin_member_item_save(text, uuid, uuid, text, text) from public;
revoke all on function public.api_admin_member_item_delete(text, uuid) from public;
revoke all on function public.api_admin_set_role(text, uuid, text, uuid) from public;
revoke all on function public.api_set_prefs(text, text, boolean) from public;
revoke all on function public.api_admin_force_logout_all(text) from public;

grant execute on function public.api_cube_types(text) to anon, authenticated;
grant execute on function public.api_admin_cube_type_add(text, text) to anon, authenticated;
grant execute on function public.api_admin_cube_type_delete(text, text) to anon, authenticated;
grant execute on function public.api_member_page(text) to anon, authenticated;
grant execute on function public.api_admin_member_plan_save(text, uuid, text) to anon, authenticated;
grant execute on function public.api_admin_member_plan_delete(text, uuid) to anon, authenticated;
grant execute on function public.api_admin_member_item_save(text, uuid, uuid, text, text) to anon, authenticated;
grant execute on function public.api_admin_member_item_delete(text, uuid) to anon, authenticated;
grant execute on function public.api_admin_set_role(text, uuid, text, uuid) to anon, authenticated;
grant execute on function public.api_set_prefs(text, text, boolean) to anon, authenticated;
grant execute on function public.api_admin_force_logout_all(text) to anon, authenticated;

select '✅ v12 类别 / 会员方案 / 配色 / 急救箱 已就绪' as result;
