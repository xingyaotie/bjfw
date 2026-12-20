-- ============================================================
-- v33：作业模块 + 会员方案新开关 + 会员页状态
-- ------------------------------------------------------------
-- 1) 会员方案加两列：
--      can_view_homework  勾了才能看「更多 → 作业」
--      black_orange       勾了才出现「黑橙」主题
-- 2) 建/改方案可以带这两个开关；会员页、登录资料都带回前端
-- 3) 作业：总名称 → 分支（名字 + 文字/图片），跟魔方调试一个路子，
--    但没有收费档，权限只看会员方案上的「查看作业」
-- 4) 平台状态多一个「会员」：运行 / 停运 / 隐藏
-- 5) 配色白名单加 heicheng（黑橙）
-- 全部可重复执行，旧数据不受影响（新列默认 false）。
-- ============================================================

-- ------------------------------------------------------------
-- 0. 会员方案加列
-- ------------------------------------------------------------
alter table public.app_member_plans
  add column if not exists can_view_homework boolean not null default false;
alter table public.app_member_plans
  add column if not exists black_orange boolean not null default false;

-- ------------------------------------------------------------
-- 1. 建 / 改方案（多两个开关，先删旧的 4 参数版本）
-- ------------------------------------------------------------
drop function if exists public.api_admin_member_plan_save(text, uuid, text, boolean);

create or replace function public.api_admin_member_plan_save(
  p_token        text,
  p_id           uuid,
  p_name         text,
  p_glass        boolean default false,
  p_homework     boolean default false,
  p_black_orange boolean default false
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
    insert into public.app_member_plans (name, sort, glass_nav, can_view_homework, black_orange)
    values (nm,
            coalesce((select max(sort) from public.app_member_plans), 0) + 10,
            coalesce(p_glass, false),
            coalesce(p_homework, false),
            coalesce(p_black_orange, false))
    returning id into newid;
  else
    update public.app_member_plans
       set name              = nm,
           glass_nav         = coalesce(p_glass, false),
           can_view_homework = coalesce(p_homework, false),
           black_orange      = coalesce(p_black_orange, false)
     where id = p_id
     returning id into newid;
    if newid is null then
      return jsonb_build_object('ok', false, 'error', '这个方案已经不存在了');
    end if;
  end if;

  return jsonb_build_object(
    'ok', true,
    'id', newid,
    'glass_nav', coalesce(p_glass, false),
    'can_view_homework', coalesce(p_homework, false),
    'black_orange', coalesce(p_black_orange, false)
  );
end;
$$;

revoke all on function public.api_admin_member_plan_save(text, uuid, text, boolean, boolean, boolean) from public;
grant execute on function public.api_admin_member_plan_save(text, uuid, text, boolean, boolean, boolean) to anon, authenticated;

-- ------------------------------------------------------------
-- 2. 会员页：方案带回两个开关；我的方案是否带
-- ------------------------------------------------------------
create or replace function public.api_member_page(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u      public.app_users;
  rows   jsonb;
  myg    boolean;
  myhw   boolean;
  mybo   boolean;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id',    p.id,
           'name',  p.name,
           'sort',  p.sort,
           'glass_nav', coalesce(p.glass_nav, false),
           'can_view_homework', coalesce(p.can_view_homework, false),
           'black_orange', coalesce(p.black_orange, false),
           'users', (select count(*) from public.app_users x where x.member_plan_id = p.id),
           'members', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', x.id,
                      'name', coalesce(x.display_name, x.username),
                      'username', x.username
                    ) order by coalesce(x.display_name, x.username))
               from public.app_users x where x.member_plan_id = p.id
           ), '[]'::jsonb),
           'items', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', c.id, 'title', c.title, 'content', c.content
                    ) order by c.created_at)
               from public.app_member_cards c where c.plan_id = p.id
           ), '[]'::jsonb)
         ) order by p.sort, p.created_at), '[]'::jsonb)
    into rows
    from public.app_member_plans p;

  select coalesce(p.glass_nav, false),
         coalesce(p.can_view_homework, false),
         coalesce(p.black_orange, false)
    into myg, myhw, mybo
    from public.app_member_plans p where p.id = u.member_plan_id;

  return jsonb_build_object(
    'ok', true,
    'plans', rows,
    'my_plan_id', u.member_plan_id,
    'my_glass', coalesce(myg, false),
    'my_homework', coalesce(myhw, false),
    'my_black_orange', coalesce(mybo, false)
  );
end;
$$;

revoke all on function public.api_member_page(text) from public;
grant execute on function public.api_member_page(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 3. 登录资料：带上两个开关（登录 / 免登录续期都立刻生效）
-- ------------------------------------------------------------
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
    'glass_nav',        coalesce((select p.glass_nav from public.app_member_plans p where p.id = u.member_plan_id), false),
    'can_view_homework', coalesce((select p.can_view_homework from public.app_member_plans p where p.id = u.member_plan_id), false),
    'black_orange',      coalesce((select p.black_orange from public.app_member_plans p where p.id = u.member_plan_id), false),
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

-- ------------------------------------------------------------
-- 4. 配色白名单加 heicheng（黑橙）
-- ------------------------------------------------------------
alter table public.app_users drop constraint if exists app_users_theme_chk;
alter table public.app_users
  add constraint app_users_theme_chk
  check (theme in ('red', 'wujin', 'danxia', 'tianlan', 'hantan', 'heicheng'));

create or replace function public.api_set_prefs(
  p_token text,
  p_theme text,
  p_snow  text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u  public.app_users;
  th text;
  sn text;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if u.role not in ('vip', 'admin') then
    return jsonb_build_object('ok', false, 'error', '专属配色只有高级用户能用');
  end if;

  th := trim(coalesce(p_theme, 'red'));
  if th not in ('red', 'wujin', 'danxia', 'tianlan', 'hantan', 'heicheng') then
    return jsonb_build_object('ok', false, 'error', '不认识的配色');
  end if;

  sn := u.snow_bg;
  if p_snow is not null then
    if trim(p_snow) not in ('', '1', '2') then
      return jsonb_build_object('ok', false, 'error', '雪山图只能选 1 或 2');
    end if;
    sn := trim(p_snow);
  end if;

  update public.app_users
     set theme = th, snow_bg = sn
   where id = u.id;

  return jsonb_build_object('ok', true);
end;
$$;

revoke all on function public.api_set_prefs(text, text, text) from public;
grant execute on function public.api_set_prefs(text, text, text) to anon, authenticated;

-- ------------------------------------------------------------
-- 5. 作业：总名称 → 分支
-- ------------------------------------------------------------
create table if not exists public.app_hw_projects (
  id         uuid primary key default gen_random_uuid(),
  name       text not null,
  sort       int  not null default 0,
  created_at timestamptz not null default now()
);

create table if not exists public.app_hw_branches (
  id         uuid primary key default gen_random_uuid(),
  project_id uuid not null references public.app_hw_projects(id) on delete cascade,
  name       text not null,
  content    text not null default '',
  sort       int  not null default 0,
  created_at timestamptz not null default now()
);

create index if not exists app_hw_branches_pid_idx on public.app_hw_branches (project_id);

alter table public.app_hw_projects enable row level security;
alter table public.app_hw_branches enable row level security;
revoke all on public.app_hw_projects  from anon, authenticated;
revoke all on public.app_hw_branches  from anon, authenticated;

-- 谁能看作业：管理员，或者会员方案里勾了「查看作业」
create or replace function public._hw_allowed(u public.app_users)
returns boolean
language sql
stable
as $$
  select coalesce(u.role = 'admin', false)
      or coalesce((
           select p.can_view_homework
             from public.app_member_plans p
            where p.id = u.member_plan_id
         ), false);
$$;

-- 用户端：作业列表
create or replace function public.api_hw_list(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  okv  boolean;
  rows jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  okv := coalesce(public._hw_allowed(u), false);
  if not okv then
    return jsonb_build_object('ok', true, 'allowed', false, 'items', '[]'::jsonb);
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', p.id,
           'name', p.name,
           'branch_count', (select count(*) from public.app_hw_branches b where b.project_id = p.id)
         ) order by p.sort, p.created_at), '[]'::jsonb)
    into rows
    from public.app_hw_projects p;

  return jsonb_build_object('ok', true, 'allowed', true, 'items', rows);
end;
$$;

revoke all on function public.api_hw_list(text) from public;
grant execute on function public.api_hw_list(text) to anon, authenticated;

-- 用户端：某个作业下面有哪些分支
create or replace function public.api_hw_detail(p_token text, p_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  p    public.app_hw_projects;
  rows jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if not coalesce(public._hw_allowed(u), false) then
    return jsonb_build_object('ok', false, 'error', '你还不能看作业，请联系管理员开通');
  end if;

  select * into p from public.app_hw_projects where id = p_id;
  if p.id is null then
    return jsonb_build_object('ok', false, 'error', '这份作业已经删掉了');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', b.id, 'name', b.name, 'content', b.content
         ) order by b.sort, b.created_at), '[]'::jsonb)
    into rows
    from public.app_hw_branches b where b.project_id = p.id;

  return jsonb_build_object(
    'ok', true,
    'project', jsonb_build_object('id', p.id, 'name', p.name),
    'branches', rows
  );
end;
$$;

revoke all on function public.api_hw_detail(text, uuid) from public;
grant execute on function public.api_hw_detail(text, uuid) to anon, authenticated;

-- 管理端：全部（总名称 + 分支）
create or replace function public.api_admin_hw_overview(p_token text)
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
           'id', p.id,
           'name', p.name,
           'branches', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', b.id, 'name', b.name, 'content', b.content
                    ) order by b.sort, b.created_at)
               from public.app_hw_branches b where b.project_id = p.id
           ), '[]'::jsonb)
         ) order by p.sort, p.created_at), '[]'::jsonb)
    into rows
    from public.app_hw_projects p;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

revoke all on function public.api_admin_hw_overview(text) from public;
grant execute on function public.api_admin_hw_overview(text) to anon, authenticated;

-- 管理端：建 / 改总名称
create or replace function public.api_admin_hw_save_project(p_token text, p_id uuid, p_name text)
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
    return jsonb_build_object('ok', false, 'error', '请填作业名称');
  end if;
  if length(nm) > 40 then
    return jsonb_build_object('ok', false, 'error', '名称最多 40 个字');
  end if;

  if p_id is null then
    insert into public.app_hw_projects (name, sort)
    values (nm, coalesce((select max(sort) from public.app_hw_projects), 0) + 10)
    returning id into newid;
  else
    update public.app_hw_projects set name = nm where id = p_id returning id into newid;
    if newid is null then
      return jsonb_build_object('ok', false, 'error', '这份作业已经不存在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

revoke all on function public.api_admin_hw_save_project(text, uuid, text) from public;
grant execute on function public.api_admin_hw_save_project(text, uuid, text) to anon, authenticated;

-- 管理端：删总名称（分支一起删）
create or replace function public.api_admin_hw_delete_project(p_token text, p_id uuid)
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

  delete from public.app_hw_projects where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

revoke all on function public.api_admin_hw_delete_project(text, uuid) from public;
grant execute on function public.api_admin_hw_delete_project(text, uuid) to anon, authenticated;

-- 管理端：建 / 改分支
create or replace function public.api_admin_hw_save_branch(
  p_token      text,
  p_id         uuid,
  p_project_id uuid,
  p_name       text,
  p_content    text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid    uuid;
  nm     text;
  newid  uuid;
  pid    uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  nm := trim(coalesce(p_name, ''));
  if nm = '' then
    return jsonb_build_object('ok', false, 'error', '请填分支名称');
  end if;
  if length(nm) > 40 then
    return jsonb_build_object('ok', false, 'error', '分支名称最多 40 个字');
  end if;

  if p_id is null then
    if p_project_id is null then
      return jsonb_build_object('ok', false, 'error', '不知道该放到哪份作业下面');
    end if;
    insert into public.app_hw_branches (project_id, name, content, sort)
    values (p_project_id, nm, coalesce(p_content, ''),
            coalesce((select max(sort) from public.app_hw_branches where project_id = p_project_id), 0) + 10)
    returning id into newid;
  else
    update public.app_hw_branches
       set name = nm,
           content = coalesce(p_content, '')
     where id = p_id
     returning id, project_id into newid, pid;
    if newid is null then
      return jsonb_build_object('ok', false, 'error', '这个分支已经不存在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

revoke all on function public.api_admin_hw_save_branch(text, uuid, uuid, text, text) from public;
grant execute on function public.api_admin_hw_save_branch(text, uuid, uuid, text, text) to anon, authenticated;

-- 管理端：删分支
create or replace function public.api_admin_hw_delete_branch(p_token text, p_id uuid)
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

  delete from public.app_hw_branches where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

revoke all on function public.api_admin_hw_delete_branch(text, uuid) from public;
grant execute on function public.api_admin_hw_delete_branch(text, uuid) to anon, authenticated;

-- ------------------------------------------------------------
-- 6. 保存设置：多认一个 status_member，且它允许 hidden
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
               'status_more', 'status_member') then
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
  end if;

  insert into public.app_settings (key, value)
  values (k, v)
  on conflict (key) do update set value = excluded.value;

  return jsonb_build_object('ok', true);
end;
$$;

revoke all on function public.api_admin_save_setting(text, text, text) from public;
grant execute on function public.api_admin_save_setting(text, text, text) to anon, authenticated;

-- ------------------------------------------------------------
-- 7. 启动信息带 status_member
-- ------------------------------------------------------------
create or replace function public.api_get_boot_info()
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_guard text;
begin
  v_guard := public._guard_ok('boot');
  if v_guard is not null then
    return jsonb_build_object('ok', false, 'error', v_guard);
  end if;

  return (
    select jsonb_build_object(
        'ok', true,
        'status',       coalesce((select value from public.app_settings where key = 'platform_status'), 'run'),
        'status_search', coalesce((select value from public.app_settings where key = 'status_search'), 'run'),
        'status_class',  coalesce((select value from public.app_settings where key = 'status_class'), 'run'),
        'status_forum',  coalesce((select value from public.app_settings where key = 'status_forum'), 'run'),
        'status_rank',   coalesce((select value from public.app_settings where key = 'status_rank'), 'run'),
        'status_more',   coalesce((select value from public.app_settings where key = 'status_more'), 'run'),
        'status_member', coalesce((select value from public.app_settings where key = 'status_member'), 'run'),
        'login_notice', coalesce((select value from public.app_settings where key = 'login_notice'), ''),
        'login_popup',  coalesce((select value from public.app_settings where key = 'login_popup'), ''),
        'home_notice',  coalesce((select value from public.app_settings where key = 'home_notice'), ''),
        'version',      coalesce((select value from public.app_settings where key = 'version'), ''),
        'sponsors',     coalesce((select value from public.app_settings where key = 'sponsors'), ''),
        'changelog',    coalesce((select value from public.app_settings where key = 'changelog'), ''),
        'appreciation', coalesce((select value from public.app_settings where key = 'appreciation'), ''),
        'ad_price',     coalesce((select value from public.app_settings where key = 'ad_price'), ''),
        'ad_content',   coalesce((select value from public.app_settings where key = 'ad_content'), ''),
        'ad_force',     coalesce((select value from public.app_settings where key = 'ad_force'), '1'),
        'ad_seconds',   coalesce((select value from public.app_settings where key = 'ad_seconds'), '5'),
        'ad2_content',  coalesce((select value from public.app_settings where key = 'ad2_content'), ''),
        'ad2_seconds',  coalesce((select value from public.app_settings where key = 'ad2_seconds'), '5'),
        'ad2_on',       coalesce((select value from public.app_settings where key = 'ad2_on'), '1'),
        'ad2_mode',     coalesce((select value from public.app_settings where key = 'ad2_mode'), 'always')
      )
  );
end;
$$;

revoke all on function public.api_get_boot_info() from public;
grant execute on function public.api_get_boot_info() to anon, authenticated;

-- ------------------------------------------------------------
-- 8. 站内信已读：已读的就不再出现（登录弹窗也只算未读）
-- ------------------------------------------------------------
create table if not exists public.app_mail_reads (
  mail_id uuid not null references public.app_mails(id) on delete cascade,
  user_id uuid not null references public.app_users(id) on delete cascade,
  read_at timestamptz not null default now(),
  primary key (mail_id, user_id)
);
alter table public.app_mail_reads enable row level security;
revoke all on public.app_mail_reads from anon, authenticated;

drop function if exists public.api_list_mails(text);

create or replace function public.api_list_mails(p_token text, p_unread_only boolean default false)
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
    select m.id, m.subject, m.body, m.allow_reply, m.created_by, m.created_at,
           (select count(*) from public.app_mail_replies r where r.mail_id = m.id) as reply_count,
           exists (select 1 from public.app_mail_reads rr
                    where rr.mail_id = m.id and rr.user_id = u.id) as is_read
      from public.app_mails m
     where (m.to_all
            or exists (select 1 from public.app_mail_targets t where t.mail_id = m.id and t.user_id = u.id))
       and not exists (select 1 from public.app_mail_deletes d where d.mail_id = m.id and d.user_id = u.id)
       and (not coalesce(p_unread_only, false)
            or not exists (select 1 from public.app_mail_reads rr
                            where rr.mail_id = m.id and rr.user_id = u.id))
     order by m.created_at desc
     limit 100
  ) x;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

revoke all on function public.api_list_mails(text, boolean) from public;
grant execute on function public.api_list_mails(text, boolean) to anon, authenticated;

create or replace function public.api_mail_detail(p_token text, p_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  m    public.app_mails;
  reps jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into m from public.app_mails where id = p_id;
  if m.id is null then
    return jsonb_build_object('ok', false, 'error', '这封信不存在');
  end if;

  if not m.to_all
     and not exists (select 1 from public.app_mail_targets t where t.mail_id = m.id and t.user_id = u.id)
     and u.role <> 'admin' then
    return jsonb_build_object('ok', false, 'error', '这封信不是发给你的');
  end if;

  /* 打开就算已读：之后信箱和登录弹窗都不再出现它 */
  insert into public.app_mail_reads (mail_id, user_id)
  values (m.id, u.id)
  on conflict (mail_id, user_id) do nothing;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', r.id,
           'body', r.body,
           'created_at', r.created_at,
           'name', coalesce(au.display_name, au.username)
         ) order by r.created_at), '[]'::jsonb)
    into reps
    from public.app_mail_replies r
    join public.app_users au on au.id = r.user_id
   where r.mail_id = m.id;

  return jsonb_build_object(
    'ok', true,
    'mail', jsonb_build_object(
      'id', m.id, 'subject', m.subject, 'body', m.body,
      'allow_reply', m.allow_reply, 'created_by', m.created_by, 'created_at', m.created_at
    ),
    'replies', reps
  );
end;
$$;

revoke all on function public.api_mail_detail(text, uuid) from public;
grant execute on function public.api_mail_detail(text, uuid) to anon, authenticated;
