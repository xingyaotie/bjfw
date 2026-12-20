-- v67 修复应用下单报错（订单号类型）+ 价格小数确保两位
create or replace function public.api_app_order(p_token text, p_variant_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  v    public.app_app_variants;
  a    public.app_apps;
  oid  text;
  pend int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into v from public.app_app_variants where id = p_variant_id;
  if v.id is null then
    return jsonb_build_object('ok', false, 'error', '这个类型不在了');
  end if;

  select * into a from public.app_apps where id = v.app_id;
  if a.id is null or not a.on_sale then
    return jsonb_build_object('ok', false, 'error', '这个应用已经下架了');
  end if;

  if exists (select 1 from public.app_app_orders o
              where o.variant_id = v.id and o.user_id = u.id and o.status = 'paid') then
    return jsonb_build_object('ok', false, 'error', '你已经买过这个了');
  end if;

  select count(*) into pend from public.app_app_orders
   where variant_id = v.id and user_id = u.id and status = 'pending';
  if pend > 0 then
    return jsonb_build_object('ok', false, 'error', '已经下过单了，等管理员确认收款');
  end if;

  insert into public.app_app_orders (user_id, app_id, variant_id, price, status)
  values (u.id, v.app_id, v.id, round(greatest(0, coalesce(v.price, 0)), 2), 'pending')
  returning id::text into oid;

  return jsonb_build_object('ok', true, 'order_id', oid,
    'price', round(greatest(0, coalesce(v.price, 0)), 2), 'name', a.name, 'kind', v.kind);
end
$$;

revoke all on function public.api_app_order(text, uuid) from public;
grant execute on function public.api_app_order(text, uuid) to anon, authenticated;

select '✅ v67 应用下单修复 已就绪' as result;
