-- v61 商城整店打折开关（不按折扣算：商品建好时已经填了原价和现价）
-- 活动开着 → 显示并收取「现价」；关着 → 显示并收取「原价」
create table if not exists public.app_shop_campaign (
  id int primary key default 1,
  name text not null default '',
  start_at timestamptz,
  end_at timestamptz,
  enabled boolean not null default false
);
alter table public.app_shop_campaign drop column if exists rate;
alter table public.app_shop_campaign enable row level security;
revoke all on public.app_shop_campaign from anon, authenticated;
insert into public.app_shop_campaign (id) values (1) on conflict (id) do nothing;

create or replace function public._shop_sale_on()
returns boolean language sql stable as $$
  select (c.enabled
          and (c.start_at is null or now() >= c.start_at)
          and (c.end_at is null or now() <= c.end_at))
    from public.app_shop_campaign c where c.id = 1
$$;

create or replace function public.api_shop_campaign()
returns jsonb language plpgsql security definer set search_path = public, extensions
as $$
declare c public.app_shop_campaign; on_ boolean;
begin
  select * into c from public.app_shop_campaign where id = 1;
  on_ := coalesce(public._shop_sale_on(), false);
  return jsonb_build_object('ok', true, 'on', on_, 'name', coalesce(c.name, ''),
    'start_at', c.start_at, 'end_at', c.end_at);
end $$;
revoke all on function public.api_shop_campaign() from public;
grant execute on function public.api_shop_campaign() to anon, authenticated;

create or replace function public.api_admin_shop_campaign(p_token text)
returns jsonb language plpgsql security definer set search_path = public, extensions
as $$
declare u public.app_users; c public.app_shop_campaign;
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期'); end if;
  if u.role not in ('admin', 'staff') then return jsonb_build_object('ok', false, 'error', '没有权限'); end if;
  select * into c from public.app_shop_campaign where id = 1;
  return jsonb_build_object('ok', true, 'name', coalesce(c.name, ''),
    'start_at', c.start_at, 'end_at', c.end_at, 'enabled', coalesce(c.enabled, false),
    'on', coalesce(public._shop_sale_on(), false));
end $$;
revoke all on function public.api_admin_shop_campaign(text) from public;
grant execute on function public.api_admin_shop_campaign(text) to anon, authenticated;

create or replace function public.api_admin_shop_campaign_save(
  p_token text, p_name text, p_start timestamptz, p_end timestamptz, p_on boolean)
returns jsonb language plpgsql security definer set search_path = public, extensions
as $$
declare u public.app_users; n text;
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期'); end if;
  if u.role not in ('admin', 'staff') then return jsonb_build_object('ok', false, 'error', '没有权限'); end if;
  n := left(trim(coalesce(p_name, '')), 20);
  if coalesce(p_on, false) and n = '' then
    return jsonb_build_object('ok', false, 'error', '打折名称要填，比如「双十二」');
  end if;
  update public.app_shop_campaign set name = n,
    start_at = p_start, end_at = p_end, enabled = coalesce(p_on, false) where id = 1;
  return jsonb_build_object('ok', true);
end $$;
revoke all on function public.api_admin_shop_campaign_save(text, text, timestamptz, timestamptz, boolean) from public;
grant execute on function public.api_admin_shop_campaign_save(text, text, timestamptz, timestamptz, boolean) to anon, authenticated;

-- 宝石买：活动开 → 现价；关 → 原价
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
  select * into u from public.app_users where id = u.id for update;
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
      if used_n >= quota then
        return jsonb_build_object('ok', false, 'error', '这个方案的名额用完了，找管理员重置');
      end if;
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

-- 现金下单：活动开 → 现金现价；关 → 现金原价
create or replace function public.api_shop_cash_order(p_token text, p_item_id uuid)
returns jsonb language plpgsql security definer set search_path = public, extensions
as $$
declare u public.app_users; it public.app_shop_items; my_idx int; item_idx int;
  quota int := 0; used_n int := 0; oid uuid; pend int; sale boolean; cprice int;
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录'); end if;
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
      if used_n >= quota then return jsonb_build_object('ok', false, 'error', '这个方案的名额已经用完了'); end if;
    end if;
  end if;
  sale := coalesce(public._shop_sale_on(), false);
  cprice := case when sale then coalesce(it.cash_price, 0)
                 else coalesce(nullif(it.cash_old, 0), it.cash_price, 0) end;
  cprice := greatest(0, cprice);
  insert into public.app_shop_orders (user_id, item_id, price, status)
  values (u.id, it.id, cprice, 'pending') returning id::text into oid;
  return jsonb_build_object('ok', true, 'order_id', oid, 'price', cprice, 'name', it.name, 'sale', sale);
end $$;
revoke all on function public.api_shop_cash_order(text, uuid) from public;
grant execute on function public.api_shop_cash_order(text, uuid) to anon, authenticated;

select '✅ v61 商城打折开关 已就绪' as result;
