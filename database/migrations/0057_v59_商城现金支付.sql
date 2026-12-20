-- ============================================================
-- v59 · 商城现金支付（线下收款，管理员确认）
-- ------------------------------------------------------------
-- 1) app_shop_items 加现金价：cash_price / cash_old / cash_on
-- 2) app_shop_orders：现金订单（待确认 / 已确认 / 已取消）
-- 3) 用户：api_shop_cash_items / api_shop_cash_order
-- 4) 管理端：api_admin_shop_orders / api_admin_shop_order_decide
--    · 功能价还是宝石价那套；现金走线下，管理员点确认才算买成
--    · 现金订单确认后同样记一条购买记录（占该方案额度、忘签到保护照样加）
-- 可重复执行。
-- ============================================================

alter table public.app_shop_items
  add column if not exists cash_price int not null default 0;
alter table public.app_shop_items
  add column if not exists cash_old int not null default 0;
alter table public.app_shop_items
  add column if not exists cash_on boolean not null default false;

create table if not exists public.app_shop_orders (
  id         bigserial   primary key,
  user_id    uuid        not null,
  item_id    uuid,
  price      int         not null default 0,
  status     text        not null default 'pending',   -- pending | paid | cancel
  note       text        not null default '',
  at         timestamptz not null default now(),
  decided_at timestamptz,
  decided_by uuid
);
create index if not exists app_shop_orders_status_idx on public.app_shop_orders (status, at desc);
create index if not exists app_shop_orders_user_idx on public.app_shop_orders (user_id, at desc);
alter table public.app_shop_orders enable row level security;
revoke all on public.app_shop_orders from anon, authenticated;

-- ------------------------------------------------------------
-- 一、用户端：能现金买的商品（带档位和待确认状态）
-- ------------------------------------------------------------
create or replace function public.api_shop_cash_items(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u      public.app_users;
  my_idx int;
  items  jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select t.idx into my_idx
    from (select p.id,
                 (row_number() over (order by p.sort, p.created_at) - 1) as idx
            from public.app_member_plans p) t
   where t.id = u.member_plan_id;
  my_idx := coalesce(my_idx, -1);

  select coalesce(jsonb_agg(jsonb_build_object(
           'id',         i.id,
           'cash_price', i.cash_price,
           'cash_old',   i.cash_old,
           'plan_idx',   coalesce(i.plan_idx, -1),
           'locked',     (coalesce(i.plan_idx, -1) > my_idx),
           'pending',    exists (select 1 from public.app_shop_orders o
                                  where o.item_id = i.id and o.user_id = u.id
                                    and o.status = 'pending'),
           'paid',       exists (select 1 from public.app_shop_orders o
                                  where o.item_id = i.id and o.user_id = u.id
                                    and o.status = 'paid'),
           'soldout',    (coalesce(i.quota, 0) > 0 and coalesce(pu.n, 0) >= i.quota)
         ) order by coalesce(i.plan_idx, -1), i.sort, i.created_at), '[]'::jsonb)
    into items
    from (
      select s.*,
             p.idx as plan_idx,
             p.shop_quota as quota
        from public.app_shop_items s
        left join (select pp.*,
                          (row_number() over (order by pp.sort, pp.created_at) - 1) as idx
                     from public.app_member_plans pp) p on p.id = s.plan_id
       where s.on_sale and s.cash_on and s.cash_price > 0
    ) i
    left join (
      select b.plan_id, count(*) as n
        from public.app_shop_buys b
       where b.user_id = u.id and b.plan_id is not null
       group by b.plan_id
    ) pu on pu.plan_id = i.plan_id;

  return jsonb_build_object('ok', true, 'items', items);
end
$$;

revoke all on function public.api_shop_cash_items(text) from public;
grant execute on function public.api_shop_cash_items(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 二、用户端：下现金单
-- ------------------------------------------------------------
create or replace function public.api_shop_cash_order(p_token text, p_item_id uuid)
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
  oid      uuid;
  pend     int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into it from public.app_shop_items where id = p_item_id;
  if it.id is null or not it.on_sale then
    return jsonb_build_object('ok', false, 'error', '这个商品已经下架了');
  end if;
  if not it.cash_on or coalesce(it.cash_price, 0) <= 0 then
    return jsonb_build_object('ok', false, 'error', '这个商品不支持现金支付');
  end if;

  select count(*) into pend
    from public.app_shop_orders
   where user_id = u.id and item_id = it.id and status = 'pending';
  if pend > 0 then
    return jsonb_build_object('ok', false, 'error', '已经下过单了，等管理员确认收款');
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
    if item_idx > my_idx then
      return jsonb_build_object('ok', false, 'error', '这个商品只有更高档的会员才能买');
    end if;
    if quota > 0 then
      select count(*) into used_n
        from public.app_shop_buys
       where user_id = u.id and plan_id = it.plan_id;
      if used_n >= quota then
        return jsonb_build_object('ok', false, 'error', '这个方案的名额已经用完了，找管理员重置');
      end if;
    end if;
  end if;

  insert into public.app_shop_orders (user_id, item_id, price, status)
  values (u.id, it.id, greatest(0, coalesce(it.cash_price, 0)), 'pending')
  returning id::text into oid;

  return jsonb_build_object(
    'ok', true,
    'order_id', oid,
    'price', it.cash_price,
    'name', it.name
  );
end
$$;

revoke all on function public.api_shop_cash_order(text, uuid) from public;
grant execute on function public.api_shop_cash_order(text, uuid) to anon, authenticated;

-- ------------------------------------------------------------
-- 三、管理端：现金订单列表
-- ------------------------------------------------------------
create or replace function public.api_admin_shop_orders(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  items jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if u.role not in ('admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id',       o.id::text,
           'name',     coalesce(si.name, '商品已删除'),
           'who',      coalesce(au.display_name, au.username, '同学'),
           'username', coalesce(au.username, ''),
           'price',    o.price,
           'status',   o.status,
           'at',       to_char(o.at, 'MM-DD HH24:MI')
         ) order by o.at desc), '[]'::jsonb)
    into items
    from public.app_shop_orders o
    left join public.app_shop_items si on si.id = o.item_id
    left join public.app_users au on au.id = o.user_id
   where o.status = 'pending';
  return jsonb_build_object('ok', true, 'items', items);
end
$$;

revoke all on function public.api_admin_shop_orders(text) from public;
grant execute on function public.api_admin_shop_orders(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 四、管理端：确认收款 / 取消
-- ------------------------------------------------------------
create or replace function public.api_admin_shop_order_decide(
  p_token text,
  p_id    uuid,
  p_ok    boolean
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u   public.app_users;
  o   public.app_shop_orders;
  it  public.app_shop_items;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if u.role not in ('admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;

  select * into o from public.app_shop_orders where id = p_id for update;
  if o.id is null then
    return jsonb_build_object('ok', false, 'error', '这个订单不在了');
  end if;
  if o.status <> 'pending' then
    return jsonb_build_object('ok', false, 'error', '这单已经处理过了');
  end if;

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
    update public.app_users
       set protect_owned = coalesce(protect_owned, 0) + 1
     where id = o.user_id;
  end if;

  return jsonb_build_object('ok', true, 'status', 'paid');
end
$$;

revoke all on function public.api_admin_shop_order_decide(text, uuid, boolean) from public;
grant execute on function public.api_admin_shop_order_decide(text, uuid, boolean) to anon, authenticated;

-- ------------------------------------------------------------
-- 五、管理端：商品的现金价（列表单独取，省得重写 v58 的大函数）
-- ------------------------------------------------------------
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
             'cash_price', s.cash_price, 'cash_old', s.cash_old))
      from public.app_shop_items s
  ), '[]'::jsonb));
end
$$;

revoke all on function public.api_admin_shop_cash(text) from public;
grant execute on function public.api_admin_shop_cash(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 六、管理端：保存商品（加现金价三件套）
-- ------------------------------------------------------------
drop function if exists public.api_admin_shop_item_save(text, uuid, uuid, text, text, int, int, text, text, boolean, int);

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
  p_cash_old int default 0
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
       cash_on, cash_price, cash_old)
    values
      (p_plan_id, nm, coalesce(p_image, ''), greatest(0, coalesce(p_price, 0)),
       greatest(0, coalesce(p_old, 0)), left(coalesce(p_note, ''), 120),
       coalesce(nullif(trim(coalesce(p_effect, '')), ''), ''),
       coalesce(p_on_sale, true), coalesce(p_sort, 100),
       con, cpr, greatest(0, coalesce(p_cash_old, 0)))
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
           cash_old   = greatest(0, coalesce(p_cash_old, 0))
     where id = p_id;
    if not found then
      return jsonb_build_object('ok', false, 'error', '这个商品已经不在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', newid);
end
$$;

revoke all on function public.api_admin_shop_item_save(text, uuid, uuid, text, text, int, int, text, text, boolean, int, boolean, int, int) from public;
grant execute on function public.api_admin_shop_item_save(text, uuid, uuid, text, text, int, int, text, text, boolean, int, boolean, int, int) to anon, authenticated;

select '✅ v59 商城现金支付 已就绪' as result;
