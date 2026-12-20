-- ============================================================
-- v31：新用户资料提示
-- ------------------------------------------------------------
-- 用途：性别 / 生日 / 个性签名三项都没填的账号，进站时弹一次「完善资料」。
--   点了右上角 X 之后，记一个标记，这个账号以后不再弹。
--   只要填了任意一项，就不弹。
-- 可重复执行。
-- ============================================================

alter table public.app_users
  add column if not exists profile_prompted boolean not null default false;

-- ------------------------------------------------------------
-- 1. 记下「已经提示过了，不再弹」
-- ------------------------------------------------------------
create or replace function public.api_profile_prompted(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  update public.app_users
     set profile_prompted = true
   where id = u.id;

  return jsonb_build_object('ok', true);
end;
$$;

revoke all on function public.api_profile_prompted(text) from public;
grant execute on function public.api_profile_prompted(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 2. 登录资料里带上 profile_prompted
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
    'profile_prompted', coalesce(u.profile_prompted, false),
    'ad_free_login', u.ad_free_login,
    'ad_free_grid',  u.ad_free_grid
  );
$$;
