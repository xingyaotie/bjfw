-- v64 免费档商品任何人都能用宝石买（会员档仍只给最高档用宝石）
create or replace function public.api_shop_buy_item(p_token text, p_item_id uuid)
returns jsonb language plpgsql security definer set search_path = public, extensions
as $$
declare u public.app_users; it public.app_shop_items; my_idx int; item_idx int;
  quota int := 0; used_n int := 0; price int := 0; newgems int; sale boolean;
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录'); end if;

  select * into it from public.app_shop_items where id = p_item_id;
  if it.id is null then return jsonb_build_object('ok', false, 'error', '这个商品已经不在了'); end if;
  if not it.on_sale then return jsonb_build_object('ok', false, 'error', '这个商品已经下架了'); end if;

  select t.idx into my_idx from (select p.id, (row_number() over (order by p.sort, p.created_at) - 1) as idx
    from public.app_member_plans p) t where t.id = u.member_plan_id;
  my_idx := coalesce(my_idx, -1);

  /* 会员档商品：只有最高档能用宝石；免费档商品谁都能用宝石 */
  if it.plan_id is not null and my_idx <> 0 then
    return jsonb_build_object('ok', false, 'error', '这个档位只能用现金买，宝石支付只对最高档会员开放');
  end if;

  select * into u from public.app_users where id = u.id for update;

  if it.plan_id is not null then
    select t.idx, coalesce(t.shop_quota, 0) into item_idx, quota
      from (select p.*, (row_number() over (order by p.sort, p.created_at) - 1) as idx
              from public.app_member_plans p) t where t.id = it.plan_id;
    item_idx := coalesce(item_idx, -1);
    if item_idx > my_idx then return jsonb_build_object('ok', false, 'error', '这个商品只有更高档的会员才能买'); end if;
    if quota > 0 then
      select count(*) into used_n from public.app_shop_buys where user_id = u.id and plan_id = it.plan_id;
      if used_n >= quota then return jsonb_build_object('ok', false, 'error', '这个方案的名额用完了，找管理员重置'); end if;
    end if;
  end if;

  sale := coalesce(public._shop_sale_on(), false);
  price := case when sale then coalesce(it.price, 0)
                else coalesce(nullif(it.price_old, 0), it.price, 0) end;
  price := greatest(0, price);
  if coalesce(u.gems, 0) < price then
    return jsonb_build_object('ok', false, 'error', '宝石不够，还差 ' || (price - coalesce(u.gems, 0)) || ' 颗');
  end if;
  newgems := coalesce(u.gems, 0) - price;
  update public.app_users set gems = newgems where id = u.id;
  insert into public.app_shop_buys (user_id, item_id, plan_id, price) values (u.id, it.id, it.plan_id, price);
  if it.effect = 'protect' then
    update public.app_users set protect_owned = coalesce(protect_owned, 0) + 1 where id = u.id;
  end if;
  select count(*) into used_n from public.app_shop_buys where user_id = u.id and item_id = it.id;
  return jsonb_build_object('ok', true, 'gems', newgems, 'price', price, 'sale', sale,
    'owned', used_n, 'effect', it.effect,
    'used', (select count(*) from public.app_shop_buys where user_id = u.id and plan_id is not distinct from it.plan_id),
    'quota', quota);
end $$;
revoke all on function public.api_shop_buy_item(text, uuid) from public;
grant execute on function public.api_shop_buy_item(text, uuid) to anon, authenticated;

select '✅ v64 免费档商品全员可宝石买 已就绪' as result;
