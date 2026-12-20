-- ============================================================
-- v37（1.1.8 紧急补丁）：我的兑换记录
-- ------------------------------------------------------------
-- 用户端「扫码兑换」页下面能看到自己兑换过的券。
-- 可重复执行。
-- ============================================================

create or replace function public.api_my_coupons(p_token text)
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
           'code', c.code,
           'days', c.days,
           'plan_name', p.name,
           'used_at', to_char(c.redeemed_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
         ) order by c.redeemed_at desc), '[]'::jsonb)
    into rows
    from public.app_vip_coupons c
    join public.app_member_plans p on p.id = c.plan_id
   where c.redeemed_by = u.id;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

revoke all on function public.api_my_coupons(text) from public;
grant execute on function public.api_my_coupons(text) to anon, authenticated;
