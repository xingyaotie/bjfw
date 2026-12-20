-- v63 现金价支持小数（两位）
alter table public.app_shop_items
  alter column cash_price type numeric(10,2) using coalesce(cash_price, 0)::numeric(10,2);
alter table public.app_shop_items
  alter column cash_old type numeric(10,2) using coalesce(cash_old, 0)::numeric(10,2);
alter table public.app_shop_orders
  alter column price type numeric(10,2) using coalesce(price, 0)::numeric(10,2);

drop function if exists public.api_admin_shop_item_save(text, uuid, uuid, text, text, int, int, text, text, boolean, int, boolean, int, int, text);

create or replace function public.api_admin_shop_item_save(
  p_token    text, p_id uuid, p_plan_id uuid, p_name text, p_image text,
  p_price int, p_old int, p_note text, p_effect text, p_on_sale boolean, p_sort int,
  p_cash_on boolean default false, p_cash numeric default 0, p_cash_old numeric default 0,
  p_detail text default ''
)
returns jsonb language plpgsql security definer set search_path = public, extensions
as $$
declare u public.app_users; nm text; newid uuid;
  con boolean := coalesce(p_cash_on, false);
  cpr numeric := round(greatest(0, coalesce(p_cash, 0)), 2);
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期'); end if;
  if u.role not in ('admin', 'staff') then return jsonb_build_object('ok', false, 'error', '没有权限'); end if;
  nm := left(trim(coalesce(p_name, '')), 40);
  if nm = '' then return jsonb_build_object('ok', false, 'error', '商品名字要填'); end if;
  if con and cpr <= 0 then return jsonb_build_object('ok', false, 'error', '开了现金支付，现金现价要大于 0'); end if;

  if p_id is null then
    insert into public.app_shop_items
      (plan_id, name, image_url, price, price_old, note, effect, on_sale, sort,
       cash_on, cash_price, cash_old, detail)
    values (p_plan_id, nm, coalesce(p_image, ''), greatest(0, coalesce(p_price, 0)),
       greatest(0, coalesce(p_old, 0)), left(coalesce(p_note, ''), 120),
       coalesce(nullif(trim(coalesce(p_effect, '')), ''), ''),
       coalesce(p_on_sale, true), coalesce(p_sort, 100),
       con, cpr, round(greatest(0, coalesce(p_cash_old, 0)), 2),
       left(coalesce(p_detail, ''), 1000))
    returning id into newid;
  else
    newid := p_id;
    update public.app_shop_items set plan_id = p_plan_id, name = nm,
      image_url = coalesce(p_image, image_url),
      price = greatest(0, coalesce(p_price, price)),
      price_old = greatest(0, coalesce(p_old, price_old)),
      note = left(coalesce(p_note, ''), 120),
      effect = coalesce(nullif(trim(coalesce(p_effect, '')), ''), ''),
      on_sale = coalesce(p_on_sale, true), sort = coalesce(p_sort, sort),
      cash_on = con, cash_price = cpr,
      cash_old = round(greatest(0, coalesce(p_cash_old, 0)), 2),
      detail = left(coalesce(p_detail, ''), 1000)
     where id = p_id;
    if not found then return jsonb_build_object('ok', false, 'error', '这个商品已经不在了'); end if;
  end if;
  return jsonb_build_object('ok', true, 'id', newid);
end $$;
revoke all on function public.api_admin_shop_item_save(text, uuid, uuid, text, text, int, int, text, text, boolean, int, boolean, numeric, numeric, text) from public;
grant execute on function public.api_admin_shop_item_save(text, uuid, uuid, text, text, int, int, text, text, boolean, int, boolean, numeric, numeric, text) to anon, authenticated;

create or replace function public.api_shop_cash_order(p_token text, p_item_id uuid)
returns jsonb language plpgsql security definer set search_path = public, extensions
as $$
declare u public.app_users; it public.app_shop_items; my_idx int; item_idx int;
  quota int := 0; used_n int := 0; oid uuid; pend int; sale boolean; cprice numeric;
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期'); end if;
  select * into it from public.app_shop_items where id = p_item_id;
  if it.id is null or not it.on_sale then return jsonb_build_object('ok', false, 'error', '这个商品已经下架了'); end if;
  if not it.cash_on or coalesce(it.cash_price, 0) <= 0 then
    return jsonb_build_object('ok', false, 'error', '这个商品不支持现金支付');
  end if;
  select count(*) into pend from public.app_shop_orders
   where user_id = u.id and item_id = it.id and status = 'pending';
  if pend > 0 then return jsonb_build_object('ok', false, 'error', '已经下过单了，等管理员确认收款'); end if;
  select t.idx into my_idx from (select p.id, (row_number() over (order by p.sort, p.created_at) - 1) as idx
    from public.app_member_plans p) t where t.id = u.member_plan_id;
  my_idx := coalesce(my_idx, -1);
  if it.plan_id is not null then
    select t.idx, coalesce(t.shop_quota, 0) into item_idx, quota
      from (select p.*, (row_number() over (order by p.sort, p.created_at) - 1) as idx
              from public.app_member_plans p) t where t.id = it.plan_id;
    item_idx := coalesce(item_idx, -1);
    if item_idx > my_idx then return jsonb_build_object('ok', false, 'error', '这个商品只有更高档的会员才能买'); end if;
    if quota > 0 then
      select count(*) into used_n from public.app_shop_buys where user_id = u.id and plan_id = it.plan_id;
      if used_n >= quota then return jsonb_build_object('ok', false, 'error', '这个方案的名额用完了'); end if;
    end if;
  end if;
  sale := coalesce(public._shop_sale_on(), false);
  cprice := case when sale then coalesce(it.cash_price, 0)
                 else coalesce(nullif(it.cash_old, 0), it.cash_price, 0) end;
  cprice := round(greatest(0, cprice), 2);
  insert into public.app_shop_orders (user_id, item_id, price, status)
  values (u.id, it.id, cprice, 'pending') returning id::text into oid;
  return jsonb_build_object('ok', true, 'order_id', oid, 'price', cprice, 'name', it.name, 'sale', sale);
end $$;
revoke all on function public.api_shop_cash_order(text, uuid) from public;
grant execute on function public.api_shop_cash_order(text, uuid) to anon, authenticated;

select '✅ v63 现金价支持小数 已就绪' as result;
