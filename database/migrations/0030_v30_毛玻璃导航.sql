-- ============================================================
-- v30：会员方案可勾选「毛玻璃悬空导航」
-- ------------------------------------------------------------
-- 用途：不是所有会员都有毛玻璃悬空底栏，而是方案里勾了才给。
--   1) 方案表加一列 glass_nav
--   2) 建/改方案时可以带上这个开关
--   3) 会员页接口返回 glass_nav，前端据此决定底栏样式
--   4) 登录资料里带上 glass_nav，登录后立刻生效
-- 可重复执行。
-- ============================================================

alter table public.app_member_plans
  add column if not exists glass_nav boolean not null default false;

-- ------------------------------------------------------------
-- 1. 建 / 改方案（签名多了一个 p_glass，所以先删旧的）
-- ------------------------------------------------------------
drop function if exists public.api_admin_member_plan_save(text, uuid, text);

create or replace function public.api_admin_member_plan_save(
  p_token text,
  p_id    uuid,
  p_name  text,
  p_glass boolean default false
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
    insert into public.app_member_plans (name, sort, glass_nav)
    values (nm, coalesce((select max(sort) from public.app_member_plans), 0) + 10,
            coalesce(p_glass, false))
    returning id into newid;
  else
    update public.app_member_plans
       set name = nm, glass_nav = coalesce(p_glass, false)
     where id = p_id
     returning id into newid;
    if newid is null then
      return jsonb_build_object('ok', false, 'error', '这个方案已经不存在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', newid, 'glass_nav', coalesce(p_glass, false));
end;
$$;

revoke all on function public.api_admin_member_plan_save(text, uuid, text, boolean) from public;
grant execute on function public.api_admin_member_plan_save(text, uuid, text, boolean) to anon, authenticated;

-- ------------------------------------------------------------
-- 2. 会员页：方案带回 glass_nav，另给我的方案是否带玻璃
-- ------------------------------------------------------------
create or replace function public.api_member_page(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  rows  jsonb;
  myg   boolean;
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

  select coalesce(p.glass_nav, false) into myg
    from public.app_member_plans p where p.id = u.member_plan_id;

  return jsonb_build_object(
    'ok', true,
    'plans', rows,
    'my_plan_id', u.member_plan_id,
    'my_glass', coalesce(myg, false)
  );
end;
$$;

revoke all on function public.api_member_page(text) from public;
grant execute on function public.api_member_page(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 3. 登录资料里带上 glass_nav（登录 / 免登录续期都立刻生效）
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
