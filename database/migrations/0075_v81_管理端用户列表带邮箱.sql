-- ============================================================
-- v81：管理端用户列表带上绑定的邮箱（在 v52 基础上追加一个字段）
-- 用法：在 v80 之后整段粘贴 → Run。可重复执行。
--
-- 只改一个函数：public.api_admin_list_users(p_token, p_search)
--   在 v52 的字段后面追加：
--     email              text   绑定的邮箱（没绑是空串）
--   · 依赖 v72 给 app_users 加的 email 列；没跑过 v72 的话先跑 v72
--   · 排序、搜索、总数、返回结构（ok / total / users）完全不变
-- ============================================================

-- ============================================================
-- v52：管理端用户列表带上手机号和会员剩余天数
-- 用法：在 v51 之后整段粘贴 → Run。可重复执行。
--
-- 只改一个函数：public.api_admin_list_users(p_token, p_search)
--   在原有字段（id / display_name / username / role / status / last_login_at / created_at）后面追加：
--     phone              text   绑定的手机号（没绑是空串）
--     vip_until          text   会员到期时间（Asia/Shanghai，YYYY-MM-DD HH24:MI），没开是 null
--     vip_days_left      int    还剩几天（向上取整；没开或已过期是 0）
--     member_plan_name   text   会员方案名（没有是空串）
--   · 用户端「我的」用的 api_resume / api_me 早就带 vip_until，这里只是让管理端也看得到
--   · 排序、搜索、总数、返回结构（ok / total / users）完全不变
-- ============================================================

create or replace function public.api_admin_list_users(
  p_token  text,
  p_search text default ''
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  kw    text;
  rows  jsonb;
  total int;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  kw := lower(coalesce(trim(p_search), ''));

  select count(*) into total
    from public.app_users
   where kw = ''
      or username like '%' || kw || '%'
      or lower(coalesce(display_name, '')) like '%' || kw || '%';

  select coalesce(jsonb_agg(x order by x.created_at desc), '[]'::jsonb) into rows
  from (
    select u.id,
           u.display_name,
           u.username,
           u.role,
           u.status,
           u.last_login_at,
           u.created_at,
           coalesce(u.phone, '') as phone,
           coalesce(u.email, '') as email,
           case when u.vip_until is null then null
                else to_char(u.vip_until at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI') end as vip_until,
           case when u.vip_until is null or u.vip_until <= now() then 0
                else ceil(extract(epoch from (u.vip_until - now())) / 86400.0)::int end as vip_days_left,
           coalesce(mp.name, '') as member_plan_name
      from public.app_users u
      left join public.app_member_plans mp on mp.id = u.member_plan_id
     where kw = ''
        or u.username like '%' || kw || '%'
        or lower(coalesce(u.display_name, '')) like '%' || kw || '%'
     order by u.created_at desc
     limit 500
  ) x;

  return jsonb_build_object('ok', true, 'total', total, 'users', rows);
end;
$$;

revoke all on function public.api_admin_list_users(text, text) from public;
grant execute on function public.api_admin_list_users(text, text) to anon, authenticated;

select '✅ v81 管理端用户列表：已带绑定邮箱' as result;
