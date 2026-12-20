-- ============================================================
-- v36：VIP 兑换券 + 会员到期 + 管理端删邮件
-- ------------------------------------------------------------
-- 1) app_users 加 vip_until：兑换券按天数叠加到期时间
-- 2) 新表 app_vip_coupons：名称 / 编号 / 方案 / 天数 / 谁建的 / 谁用的
-- 3) 接口：
--      api_admin_coupon_save / list / delete      （管理端）
--      api_coupon_preview / api_coupon_redeem     （用户端，扫码后）
-- 4) 管理端也能删站内信：api_admin_delete_mail
-- 5) 过期的会员按普通用户算（资料 / 作业权限都跟着失效）
-- 可重复执行。
-- ============================================================

alter table public.app_users add column if not exists vip_until timestamptz;

create table if not exists public.app_vip_coupons (
  id          uuid        primary key default gen_random_uuid(),
  name        text        not null,
  code        text        not null unique,
  plan_id     uuid        not null references public.app_member_plans(id) on delete restrict,
  days        int         not null check (days between 1 and 3650),
  created_by  uuid        references public.app_users(id) on delete set null,
  created_at  timestamptz not null default now(),
  redeemed_by uuid        references public.app_users(id) on delete set null,
  redeemed_at timestamptz
);
create index if not exists app_vip_coupons_code_idx on public.app_vip_coupons (code);

alter table public.app_vip_coupons enable row level security;
revoke all on public.app_vip_coupons from anon, authenticated;

-- ------------------------------------------------------------
-- 1. 管理端：建券 / 列表 / 删除
-- ------------------------------------------------------------
create or replace function public.api_admin_coupon_save(
  p_token   text,
  p_name    text,
  p_code    text,
  p_plan_id uuid,
  p_days    int
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  nm    text;
  cd    text;
  newid uuid;
  pl    public.app_member_plans;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  nm := trim(coalesce(p_name, ''));
  if nm = '' then return jsonb_build_object('ok', false, 'error', '请填兑换券名称'); end if;
  if length(nm) > 40 then return jsonb_build_object('ok', false, 'error', '名称最多 40 个字'); end if;

  cd := upper(trim(coalesce(p_code, '')));
  if cd !~ '^[A-Z0-9_-]{4,40}$' then
    return jsonb_build_object('ok', false, 'error', '编号只能是 4-40 位字母、数字、- 或 _');
  end if;

  if p_days is null or p_days < 1 or p_days > 3650 then
    return jsonb_build_object('ok', false, 'error', '天数要在 1-3650 之间');
  end if;

  select * into pl from public.app_member_plans where id = p_plan_id;
  if pl.id is null then
    return jsonb_build_object('ok', false, 'error', '请选择一个会员方案');
  end if;

  if exists (select 1 from public.app_vip_coupons where code = cd) then
    return jsonb_build_object('ok', false, 'error', '这个编号已经用过了，换一个');
  end if;

  insert into public.app_vip_coupons (name, code, plan_id, days, created_by)
  values (nm, cd, p_plan_id, p_days, aid)
  returning id into newid;

  return jsonb_build_object('ok', true, 'id', newid, 'code', cd);
end;
$$;

create or replace function public.api_admin_coupon_list(p_token text)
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
           'code', c.code,
           'days', c.days,
           'plan_id', c.plan_id,
           'plan_name', p.name,
           'used', (c.redeemed_at is not null),
           'used_by', case when c.redeemed_by is null then ''
                           else coalesce((select coalesce(u.display_name, u.username)
                                            from public.app_users u where u.id = c.redeemed_by), '') end,
           'used_at', case when c.redeemed_at is null then ''
                           else to_char(c.redeemed_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI') end,
           'created_at', to_char(c.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
         ) order by c.created_at desc), '[]'::jsonb)
    into rows
    from public.app_vip_coupons c
    join public.app_member_plans p on p.id = c.plan_id;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

create or replace function public.api_admin_coupon_delete(p_token text, p_id uuid)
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

  delete from public.app_vip_coupons where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

revoke all on function public.api_admin_coupon_save(text, text, text, uuid, int) from public;
revoke all on function public.api_admin_coupon_list(text) from public;
revoke all on function public.api_admin_coupon_delete(text, uuid) from public;
grant execute on function public.api_admin_coupon_save(text, text, text, uuid, int) to anon, authenticated;
grant execute on function public.api_admin_coupon_list(text) to anon, authenticated;
grant execute on function public.api_admin_coupon_delete(text, uuid) to anon, authenticated;

-- ------------------------------------------------------------
-- 2. 用户端：预览 / 兑换
-- ------------------------------------------------------------
create or replace function public.api_coupon_preview(p_token text, p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u  public.app_users;
  cd text;
  c  public.app_vip_coupons;
  pl public.app_member_plans;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  cd := upper(trim(coalesce(p_code, '')));
  if cd !~ '^[A-Z0-9_-]{4,40}$' then
    return jsonb_build_object('ok', false, 'error', '这不是有效的兑换券编号');
  end if;

  select * into c from public.app_vip_coupons where code = cd;
  if c.id is null then
    return jsonb_build_object('ok', false, 'error', '没有这张兑换券，请核对编号');
  end if;

  if c.redeemed_at is not null then
    return jsonb_build_object('ok', false, 'error', '这张兑换券已经被用过了');
  end if;

  select * into pl from public.app_member_plans where id = c.plan_id;

  return jsonb_build_object(
    'ok', true,
    'code', c.code,
    'name', c.name,
    'days', c.days,
    'plan_name', coalesce(pl.name, '会员'),
    'plan_id', c.plan_id
  );
end;
$$;

create or replace function public.api_coupon_redeem(p_token text, p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  cd    text;
  c     public.app_vip_coupons;
  pl    public.app_member_plans;
  guard text;
  base  timestamptz;
  until_new timestamptz;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if u.role not in ('user', 'vip') then
    return jsonb_build_object('ok', false, 'error', '这个账号不能兑换');
  end if;

  guard := public._guard_ok('coupon');
  if guard is not null then
    return jsonb_build_object('ok', false, 'error', guard);
  end if;

  cd := upper(trim(coalesce(p_code, '')));
  if cd !~ '^[A-Z0-9_-]{4,40}$' then
    return jsonb_build_object('ok', false, 'error', '这不是有效的兑换券编号');
  end if;

  /* 锁住这一行：两个手机同时点，只有一个能兑换成功 */
  select * into c from public.app_vip_coupons where code = cd for update;
  if c.id is null then
    return jsonb_build_object('ok', false, 'error', '没有这张兑换券，请核对编号');
  end if;
  if c.redeemed_at is not null then
    return jsonb_build_object('ok', false, 'error', '这张兑换券已经被用过了');
  end if;

  select * into pl from public.app_member_plans where id = c.plan_id;

  base := greatest(coalesce(u.vip_until, now()), now());
  until_new := base + (c.days || ' days')::interval;

  update public.app_users
     set role = 'vip',
         member_plan_id = c.plan_id,
         vip_until = until_new
   where id = u.id;

  update public.app_vip_coupons
     set redeemed_by = u.id,
         redeemed_at = now()
   where id = c.id;

  return jsonb_build_object(
    'ok', true,
    'code', c.code,
    'name', c.name,
    'days', c.days,
    'plan_name', coalesce(pl.name, '会员'),
    'vip_until', to_char(until_new at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
  );
end;
$$;

revoke all on function public.api_coupon_preview(text, text) from public;
revoke all on function public.api_coupon_redeem(text, text) from public;
grant execute on function public.api_coupon_preview(text, text) to anon, authenticated;
grant execute on function public.api_coupon_redeem(text, text) to anon, authenticated;

-- ------------------------------------------------------------
-- 3. 登录资料：带 vip_until；过期就当普通用户
-- ------------------------------------------------------------
create or replace function public._profile_json(u public.app_users)
returns jsonb
language sql
stable
as $$
  select jsonb_build_object(
    'id',            u.id,
    'username',      u.username,
    'role',          case when u.role = 'vip'
                            and u.vip_until is not null
                            and u.vip_until <= now() then 'user' else u.role end,
    'display_name',  u.display_name,
    'class_name',    u.class_name,
    'student_no',    u.student_no,
    'phone',         u.phone,
    'status',        u.status,
    'last_login_at', u.last_login_at,
    'theme',         u.theme,
    'snow_bg',       u.snow_bg,
    'vip_until',     case when u.vip_until is null then null
                          else to_char(u.vip_until at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI') end,
    'member_plan_id',   case when u.role = 'vip'
                              and (u.vip_until is null or u.vip_until > now())
                             then u.member_plan_id else null end,
    'member_plan_name', case when u.role = 'vip'
                              and (u.vip_until is null or u.vip_until > now())
                             then (select p.name from public.app_member_plans p where p.id = u.member_plan_id)
                             else null end,
    'glass_nav',        case when u.role = 'vip'
                              and (u.vip_until is null or u.vip_until > now())
                             then coalesce((select p.glass_nav from public.app_member_plans p where p.id = u.member_plan_id), false)
                             else false end,
    'can_view_homework', case when u.role = 'vip'
                               and (u.vip_until is null or u.vip_until > now())
                              then coalesce((select p.can_view_homework from public.app_member_plans p where p.id = u.member_plan_id), false)
                              else false end,
    'black_orange',      case when u.role = 'vip'
                               and (u.vip_until is null or u.vip_until > now())
                              then coalesce((select p.black_orange from public.app_member_plans p where p.id = u.member_plan_id), false)
                              else false end,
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

-- 作业权限也要跟着到期失效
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
              and u.role = 'vip'
              and (u.vip_until is null or u.vip_until > now())
         ), false);
$$;

-- ------------------------------------------------------------
-- 4. 管理端删站内信
-- ------------------------------------------------------------
create or replace function public.api_admin_delete_mail(p_token text, p_id uuid)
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

  delete from public.app_mails where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

revoke all on function public.api_admin_delete_mail(text, uuid) from public;
grant execute on function public.api_admin_delete_mail(text, uuid) to anon, authenticated;
