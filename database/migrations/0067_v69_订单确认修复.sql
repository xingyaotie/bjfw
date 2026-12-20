-- v69 修复：应用/商城 现金订单确认报错（订单号是 bigint，函数参数却是 uuid）
create or replace function public.api_admin_app_order_decide(p_token text, p_id text, p_ok boolean)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  o public.app_app_orders;
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期'); end if;
  if u.role not in ('admin', 'staff') then return jsonb_build_object('ok', false, 'error', '没有权限'); end if;

  select * into o from public.app_app_orders where id = p_id::bigint for update;
  if o.id is null then return jsonb_build_object('ok', false, 'error', '这个订单不在了'); end if;
  if o.status <> 'pending' then return jsonb_build_object('ok', false, 'error', '这单已经处理过了'); end if;

  update public.app_app_orders
     set status = case when coalesce(p_ok, false) then 'paid' else 'cancel' end,
         decided_at = now(), decided_by = u.id
   where id = o.id;

  return jsonb_build_object('ok', true, 'status', case when coalesce(p_ok, false) then 'paid' else 'cancel' end);
end
$$;

drop function if exists public.api_admin_app_order_decide(text, uuid, boolean);
revoke all on function public.api_admin_app_order_decide(text, text, boolean) from public;
grant execute on function public.api_admin_app_order_decide(text, text, boolean) to anon, authenticated;

-- 商城现金订单同样的问题
create or replace function public.api_admin_shop_order_decide(p_token text, p_id text, p_ok boolean)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  o public.app_shop_orders;
  it public.app_shop_items;
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期'); end if;
  if u.role not in ('admin', 'staff') then return jsonb_build_object('ok', false, 'error', '没有权限'); end if;

  select * into o from public.app_shop_orders where id = p_id::bigint for update;
  if o.id is null then return jsonb_build_object('ok', false, 'error', '这个订单不在了'); end if;
  if o.status <> 'pending' then return jsonb_build_object('ok', false, 'error', '这单已经处理过了'); end if;

  if not coalesce(p_ok, false) then
    update public.app_shop_orders
       set status = 'cancel', decided_at = now(), decided_by = u.id
     where id = o.id;
    return jsonb_build_object('ok', true, 'status', 'cancel');
  end if;

  select * into it from public.app_shop_items where id = o.item_id;

  update public.app_shop_orders
     set status = 'paid', decided_at = now(), decided_by = u.id
   where id = o.id;

  insert into public.app_shop_buys (user_id, item_id, plan_id, price)
  values (o.user_id, o.item_id, coalesce(it.plan_id, null), o.price);

  if it.id is not null and it.effect = 'protect' then
    update public.app_users set protect_owned = coalesce(protect_owned, 0) + 1 where id = o.user_id;
  end if;

  return jsonb_build_object('ok', true, 'status', 'paid');
end
$$;

drop function if exists public.api_admin_shop_order_decide(text, uuid, boolean);
revoke all on function public.api_admin_shop_order_decide(text, text, boolean) from public;
grant execute on function public.api_admin_shop_order_decide(text, text, boolean) to anon, authenticated;

select '✅ v69 订单确认修复 已就绪' as result;
