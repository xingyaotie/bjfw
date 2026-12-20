-- ============================================================
-- v60 · 商品详细说明（列表只看名字，点进去才看说明）
-- ------------------------------------------------------------
-- 1) app_shop_items.detail：长说明
-- 2) api_shop_detail：点进商品时取详情 + 能不能买
-- 3) 重写保存函数，加 p_detail
-- 可重复执行。
-- ============================================================

alter table public.app_shop_items
  add column if not exists detail text not null default '';

create or replace function public.api_shop_detail(p_token text, p_item_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u        public.app_users;
  it       public.app_shop_items;
  my_idx   int;
  item_idx int;
  quota    int := 0;
  used_n   int := 0;
  pend     int := 0;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into it from public.app_shop_items where id = p_item_id;
  if it.id is null then
    return jsonb_build_object('ok', false, 'error', '这个商品已经不在了');
  end if;

  select t.idx into my_idx
    from (select p.id,
                 (row_number() over (order by p.sort, p.created_at) - 1) as idx
            from public.app_member_plans p) t
   where t.id = u.member_plan_id;
  my_idx := coalesce(my_idx, -1);

  if it.plan_id is not null then
    select t.idx, coalesce(t.shop_quota, 0)
      into item_idx, quota
      from (select p.*,
                   (row_number() over (order by p.sort, p.created_at) - 1) as idx
              from public.app_member_plans p) t
     where t.id = it.plan_id;
    item_idx := coalesce(item_idx, -1);
    select count(*) into used_n
      from public.app_shop_buys
     where user_id = u.id and plan_id = it.plan_id;
  end if;

  select count(*) into pend
    from public.app_shop_orders
   where user_id = u.id and item_id = it.id and status = 'pending';

  return jsonb_build_object(
    'ok', true,
    'item', jsonb_build_object(
      'id', it.id,
      'name', it.name,
      'detail', it.detail,
      'note', it.note,
      'image_url', it.image_url,
      'price', it.price,
      'price_old', it.price_old,
      'cash_on', it.cash_on,
      'cash_price', it.cash_price,
      'cash_old', it.cash_old,
      'effect', it.effect,
      'on_sale', it.on_sale
    ),
    'gems', coalesce(u.gems, 0),
    'locked', (coalesce(item_idx, -1) > my_idx),
    'soldout', (quota > 0 and used_n >= quota),
    'pending', (pend > 0),
    'quota', quota,
    'used', used_n,
    'owned', (select count(*) from public.app_shop_buys b where b.user_id = u.id and b.item_id = it.id)
  );
end
$$;

revoke all on function public.api_shop_detail(text, uuid) from public;
grant execute on function public.api_shop_detail(text, uuid) to anon, authenticated;

drop function if exists public.api_admin_shop_item_save(text, uuid, uuid, text, text, int, int, text, text, boolean, int, boolean, int, int);

create or replace function public.api_admin_shop_item_save(
  p_token    text,
  p_id       uuid,
  p_plan_id  uuid,
  p_name     text,
  p_image    text,
  p_price    int,
  p_old      int,
  p_note     text,
  p_effect   text,
  p_on_sale  boolean,
  p_sort     int,
  p_cash_on  boolean default false,
  p_cash     int default 0,
  p_cash_old int default 0,
  p_detail   text default ''
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  nm    text;
  newid uuid;
  con   boolean := coalesce(p_cash_on, false);
  cpr   int := greatest(0, coalesce(p_cash, 0));
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if u.role not in ('admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;

  nm := left(trim(coalesce(p_name, '')), 40);
  if nm = '' then
    return jsonb_build_object('ok', false, 'error', '商品名字要填');
  end if;
  if con and cpr <= 0 then
    return jsonb_build_object('ok', false, 'error', '开了现金支付，现金现价要大于 0');
  end if;

  if p_id is null then
    insert into public.app_shop_items
      (plan_id, name, image_url, price, price_old, note, effect, on_sale, sort,
       cash_on, cash_price, cash_old, detail)
    values
      (p_plan_id, nm, coalesce(p_image, ''), greatest(0, coalesce(p_price, 0)),
       greatest(0, coalesce(p_old, 0)), left(coalesce(p_note, ''), 120),
       coalesce(nullif(trim(coalesce(p_effect, '')), ''), ''),
       coalesce(p_on_sale, true), coalesce(p_sort, 100),
       con, cpr, greatest(0, coalesce(p_cash_old, 0)),
       left(coalesce(p_detail, ''), 1000))
    returning id into newid;
  else
    newid := p_id;
    update public.app_shop_items
       set plan_id    = p_plan_id,
           name       = nm,
           image_url  = coalesce(p_image, image_url),
           price      = greatest(0, coalesce(p_price, price)),
           price_old  = greatest(0, coalesce(p_old, price_old)),
           note       = left(coalesce(p_note, ''), 120),
           effect     = coalesce(nullif(trim(coalesce(p_effect, '')), ''), ''),
           on_sale    = coalesce(p_on_sale, true),
           sort       = coalesce(p_sort, sort),
           cash_on    = con,
           cash_price = cpr,
           cash_old   = greatest(0, coalesce(p_cash_old, 0)),
           detail     = left(coalesce(p_detail, ''), 1000)
     where id = p_id;
    if not found then
      return jsonb_build_object('ok', false, 'error', '这个商品已经不在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', newid);
end
$$;

revoke all on function public.api_admin_shop_item_save(text, uuid, uuid, text, text, int, int, text, text, boolean, int, boolean, int, int, text) from public;
grant execute on function public.api_admin_shop_item_save(text, uuid, uuid, text, text, int, int, text, text, boolean, int, boolean, int, int, text) to anon, authenticated;

create or replace function public.api_admin_shop_cash(p_token text)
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
  if u.role not in ('admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;
  return jsonb_build_object('ok', true, 'items', coalesce((
    select jsonb_agg(jsonb_build_object(
             'id', s.id, 'cash_on', s.cash_on,
             'cash_price', s.cash_price, 'cash_old', s.cash_old,
             'detail', s.detail))
      from public.app_shop_items s
  ), '[]'::jsonb));
end
$$;

revoke all on function public.api_admin_shop_cash(text) from public;
grant execute on function public.api_admin_shop_cash(text) to anon, authenticated;

select '✅ v60 商品详细说明 已就绪' as result;
