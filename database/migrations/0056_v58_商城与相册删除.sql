-- ============================================================
-- v58 · 商城（按会员方案分档 + 购买额度 + 管理端配置）
-- ------------------------------------------------------------
-- 1) 表：app_shop_items（商品）、app_shop_buys（购买记录）
--    app_member_plans 加 shop_quota：每个方案最多买几件（0 = 不限）
-- 2) 用户端：api_shop_page / api_shop_buy
-- 3) 管理端：api_admin_shop_page / item_save / item_delete /
--            shop_quota / shop_reset
-- 4) 管理端删相册照片：api_admin_album_delete
-- 规则：只能买「自己这一档」和更低档的商品（免费档人人可买），
--       不能向上越级；每个方案按人计额度，买满后该方案商品全灰，
--       管理员点「重置额度」把这个人该方案的已购记录清掉。
-- 可重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 一、表
-- ------------------------------------------------------------
alter table public.app_member_plans
  add column if not exists shop_quota int not null default 0;

create table if not exists public.app_shop_items (
  id         uuid        primary key default gen_random_uuid(),
  plan_id    uuid        references public.app_member_plans(id) on delete set null,
  name       text        not null,
  image_url  text        not null default '',
  price      int         not null default 0,   -- 现价（宝石）
  price_old  int         not null default 0,   -- 原价（宝石，0 = 不显示划线）
  note       text        not null default '',
  effect     text        not null default '',  -- '' | 'protect'（忘签到保护）
  on_sale    boolean     not null default true,
  sort       int         not null default 100,
  created_at timestamptz not null default now()
);
create index if not exists app_shop_items_plan_idx on public.app_shop_items (plan_id, sort);
alter table public.app_shop_items enable row level security;
revoke all on public.app_shop_items from anon, authenticated;

create table if not exists public.app_shop_buys (
  id      bigserial   primary key,
  user_id uuid        not null,
  item_id uuid,
  plan_id uuid,
  price   int         not null default 0,
  at      timestamptz not null default now()
);
create index if not exists app_shop_buys_user_idx on public.app_shop_buys (user_id, plan_id);
alter table public.app_shop_buys enable row level security;
revoke all on public.app_shop_buys from anon, authenticated;

-- ------------------------------------------------------------
-- 二、用户端：商城页
--     每个人拿到的 items 里已经算好 locked / used / left，前端只渲染
-- ------------------------------------------------------------
create or replace function public.api_shop_page(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u      public.app_users;
  my_idx int;
  plans  jsonb;
  items  jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  /* 方案顺序跟「会员」页一致：sort、created_at 升序，越靠前越高档 */
  select t.idx into my_idx
    from (select p.id,
                 (row_number() over (order by p.sort, p.created_at) - 1) as idx
            from public.app_member_plans p) t
   where t.id = u.member_plan_id;
  my_idx := coalesce(my_idx, -1);

  select coalesce(jsonb_agg(jsonb_build_object(
           'id',    p.id,
           'name',  p.name,
           'sort',  p.sort,
           'idx',   p.idx,
           'quota', coalesce(p.shop_quota, 0)
         ) order by p.idx), '[]'::jsonb)
    into plans
    from (select pp.*,
                 (row_number() over (order by pp.sort, pp.created_at) - 1) as idx
            from public.app_member_plans pp) p;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id',        i.id,
           'name',      i.name,
           'image_url', i.image_url,
           'price',     i.price,
           'price_old', i.price_old,
           'note',      i.note,
           'effect',    i.effect,
           'plan_id',   i.plan_id,
           'plan_name', coalesce(i.plan_name, '免费'),
           'plan_idx',  coalesce(i.plan_idx, -1),
           'locked',    (coalesce(i.plan_idx, -1) > my_idx),
           'owned',     coalesce(used.owned, 0),
           'used',      coalesce(pu.n, 0),
           'quota',     coalesce(i.quota, 0),
           'left',      case when coalesce(i.quota, 0) > 0
                             then greatest(0, i.quota - coalesce(pu.n, 0))
                             else -1 end,
           'soldout',   (coalesce(i.quota, 0) > 0 and coalesce(pu.n, 0) >= i.quota)
         ) order by coalesce(i.plan_idx, -1), i.sort, i.created_at), '[]'::jsonb)
    into items
    from (
      select s.*,
             p.name as plan_name,
             p.idx  as plan_idx,
             p.shop_quota as quota
        from public.app_shop_items s
        left join (select pp.*,
                          (row_number() over (order by pp.sort, pp.created_at) - 1) as idx
                     from public.app_member_plans pp) p on p.id = s.plan_id
       where s.on_sale
    ) i
    left join (
      select b.item_id, count(*) as owned
        from public.app_shop_buys b
       where b.user_id = u.id
       group by b.item_id
    ) used on used.item_id = i.id
    left join (
      select b.plan_id, count(*) as n
        from public.app_shop_buys b
       where b.user_id = u.id and b.plan_id is not null
       group by b.plan_id
    ) pu on pu.plan_id = i.plan_id;

  return jsonb_build_object(
    'ok', true,
    'gems', coalesce(u.gems, 0),
    'my_plan_id', u.member_plan_id,
    'my_idx', my_idx,
    'plans', plans,
    'items', items
  );
end
$$;

revoke all on function public.api_shop_page(text) from public;
grant execute on function public.api_shop_page(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 三、用户端：买
-- ------------------------------------------------------------
create or replace function public.api_shop_buy_item(p_token text, p_item_id uuid)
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
  price    int := 0;
  newgems  int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into it from public.app_shop_items where id = p_item_id;
  if it.id is null then
    return jsonb_build_object('ok', false, 'error', '这个商品已经不在了');
  end if;
  if not it.on_sale then
    return jsonb_build_object('ok', false, 'error', '这个商品已经下架了');
  end if;

  select * into u from public.app_users where id = u.id for update;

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
        return jsonb_build_object(
          'ok', false,
          'error', '这个方案的名额已经用完了（' || used_n || '/' || quota || '），找管理员重置',
          'used', used_n, 'quota', quota, 'soldout', true
        );
      end if;
    end if;
  end if;

  price := greatest(0, coalesce(it.price, 0));
  if coalesce(u.gems, 0) < price then
    return jsonb_build_object(
      'ok', false,
      'error', '宝石不够，还差 ' || (price - coalesce(u.gems, 0)) || ' 颗',
      'gems', coalesce(u.gems, 0), 'price', price
    );
  end if;

  newgems := coalesce(u.gems, 0) - price;
  update public.app_users set gems = newgems where id = u.id;

  insert into public.app_shop_buys (user_id, item_id, plan_id, price)
  values (u.id, it.id, it.plan_id, price);

  if it.effect = 'protect' then
    update public.app_users
       set protect_owned = coalesce(protect_owned, 0) + 1
     where id = u.id;
  end if;

  select count(*) into used_n
    from public.app_shop_buys
   where user_id = u.id and item_id = it.id;

  return jsonb_build_object(
    'ok', true,
    'gems', newgems,
    'price', price,
    'owned', used_n,
    'effect', it.effect,
    'used', (select count(*) from public.app_shop_buys where user_id = u.id and plan_id is not distinct from it.plan_id),
    'quota', quota
  );
end
$$;

revoke all on function public.api_shop_buy_item(text, uuid) from public;
grant execute on function public.api_shop_buy_item(text, uuid) to anon, authenticated;

-- ------------------------------------------------------------
-- 四、管理端：商城页（商品 + 每个方案额度）
-- ------------------------------------------------------------
create or replace function public.api_admin_shop_page(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  plans jsonb;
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
           'id', p.id, 'name', p.name, 'idx', p.idx,
           'quota', coalesce(p.shop_quota, 0)
         ) order by p.idx), '[]'::jsonb)
    into plans
    from (select pp.*,
                 (row_number() over (order by pp.sort, pp.created_at) - 1) as idx
            from public.app_member_plans pp) p;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', i.id, 'name', i.name, 'image_url', i.image_url,
           'price', i.price, 'price_old', i.price_old, 'note', i.note,
           'effect', i.effect, 'on_sale', i.on_sale, 'sort', i.sort,
           'plan_id', i.plan_id, 'plan_name', coalesce(i.plan_name, '免费'),
           'plan_idx', coalesce(i.plan_idx, -1),
           'sold', (select count(*) from public.app_shop_buys b where b.item_id = i.id)
         ) order by coalesce(i.plan_idx, -1), i.sort, i.created_at), '[]'::jsonb)
    into items
    from (
      select s.*, p.name as plan_name, p.idx as plan_idx
        from public.app_shop_items s
        left join (select pp.*,
                          (row_number() over (order by pp.sort, pp.created_at) - 1) as idx
                     from public.app_member_plans pp) p on p.id = s.plan_id
    ) i;

  return jsonb_build_object('ok', true, 'plans', plans, 'items', items);
end
$$;

revoke all on function public.api_admin_shop_page(text) from public;
grant execute on function public.api_admin_shop_page(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 五、管理端：商品增改 / 删除
-- ------------------------------------------------------------
create or replace function public.api_admin_shop_item_save(
  p_token   text,
  p_id      uuid,
  p_plan_id uuid,
  p_name    text,
  p_image   text,
  p_price   int,
  p_old     int,
  p_note    text,
  p_effect  text,
  p_on_sale boolean,
  p_sort    int
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  nm   text;
  newid uuid;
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

  if p_id is null then
    insert into public.app_shop_items
      (plan_id, name, image_url, price, price_old, note, effect, on_sale, sort)
    values
      (p_plan_id, nm, coalesce(p_image, ''), greatest(0, coalesce(p_price, 0)),
       greatest(0, coalesce(p_old, 0)), left(coalesce(p_note, ''), 120),
       coalesce(nullif(trim(coalesce(p_effect, '')), ''), ''),
       coalesce(p_on_sale, true), coalesce(p_sort, 100))
    returning id into newid;
  else
    newid := p_id;
    update public.app_shop_items
       set plan_id   = p_plan_id,
           name      = nm,
           image_url = coalesce(p_image, image_url),
           price     = greatest(0, coalesce(p_price, price)),
           price_old = greatest(0, coalesce(p_old, price_old)),
           note      = left(coalesce(p_note, ''), 120),
           effect    = coalesce(nullif(trim(coalesce(p_effect, '')), ''), ''),
           on_sale   = coalesce(p_on_sale, true),
           sort      = coalesce(p_sort, sort)
     where id = p_id;
    if not found then
      return jsonb_build_object('ok', false, 'error', '这个商品已经不在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', newid);
end
$$;

revoke all on function public.api_admin_shop_item_save(text, uuid, uuid, text, text, int, int, text, text, boolean, int) from public;
grant execute on function public.api_admin_shop_item_save(text, uuid, uuid, text, text, int, int, text, text, boolean, int) to anon, authenticated;

create or replace function public.api_admin_shop_item_delete(p_token text, p_id uuid)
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

  delete from public.app_shop_items where id = p_id;
  return jsonb_build_object('ok', true);
end
$$;

revoke all on function public.api_admin_shop_item_delete(text, uuid) from public;
grant execute on function public.api_admin_shop_item_delete(text, uuid) to anon, authenticated;

-- ------------------------------------------------------------
-- 六、管理端：每个方案最多买几件（0 = 不限）
-- ------------------------------------------------------------
create or replace function public.api_admin_shop_quota(
  p_token   text,
  p_plan_id uuid,
  p_quota   int
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  n int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if u.role not in ('admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;

  n := greatest(0, least(coalesce(p_quota, 0), 999));

  if p_plan_id is null then
    return jsonb_build_object('ok', false, 'error', '免费档不用设额度');
  end if;

  update public.app_member_plans set shop_quota = n where id = p_plan_id;
  if not found then
    return jsonb_build_object('ok', false, 'error', '没有这个方案');
  end if;

  return jsonb_build_object('ok', true, 'quota', n);
end
$$;

revoke all on function public.api_admin_shop_quota(text, uuid, int) from public;
grant execute on function public.api_admin_shop_quota(text, uuid, int) to anon, authenticated;

-- ------------------------------------------------------------
-- 七、管理端：重置某个人某个方案的已购额度
-- ------------------------------------------------------------
create or replace function public.api_admin_shop_reset(
  p_token    text,
  p_user_id  uuid,
  p_plan_id  uuid
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  n int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if u.role not in ('admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;

  if p_user_id is null then
    return jsonb_build_object('ok', false, 'error', '先选一个人');
  end if;

  with d as (
    delete from public.app_shop_buys
     where user_id = p_user_id
       and (p_plan_id is null or plan_id is not distinct from p_plan_id)
    returning 1
  )
  select count(*) into n from d;

  return jsonb_build_object('ok', true, 'cleared', n);
end
$$;

revoke all on function public.api_admin_shop_reset(text, uuid, uuid) from public;
grant execute on function public.api_admin_shop_reset(text, uuid, uuid) to anon, authenticated;

-- ------------------------------------------------------------
-- 八、管理端删班级相册的照片
-- ------------------------------------------------------------
create or replace function public.api_admin_album_delete(p_token text, p_id bigint)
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

  delete from public.app_album where id = p_id;
  return jsonb_build_object('ok', true);
end
$$;

revoke all on function public.api_admin_album_delete(text, bigint) from public;
grant execute on function public.api_admin_album_delete(text, bigint) to anon, authenticated;

select '✅ v58 商城 / 额度 / 相册删除 已就绪' as result;
