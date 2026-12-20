-- ============================================================
-- v66 · 其他 xkyctp 软件（应用市场）
-- ------------------------------------------------------------
-- 1) app_apps：应用（名称 + 介绍）
-- 2) app_app_variants：每个应用下的类型（安卓/苹果/鸿蒙/Mac/Windows），
--    每种类型单独价格、小字、安装包（直传地址或外链）
-- 3) app_app_orders：下单记录（线下收款，管理员确认）
-- 4) 用户端：api_apps_list / api_app_order
-- 5) 管理端：api_admin_apps / api_admin_app_save / api_admin_app_delete /
--            api_admin_app_orders / api_admin_app_order_decide
-- 确认收款后才返回安装包地址。
-- 可重复执行。
-- ============================================================

create table if not exists public.app_apps (
  id         uuid        primary key default gen_random_uuid(),
  name       text        not null,
  intro      text        not null default '',
  cover_url  text        not null default '',
  on_sale    boolean     not null default true,
  sort       int         not null default 100,
  created_at timestamptz not null default now()
);
alter table public.app_apps enable row level security;
revoke all on public.app_apps from anon, authenticated;

create table if not exists public.app_app_variants (
  id        uuid        primary key default gen_random_uuid(),
  app_id    uuid        not null references public.app_apps(id) on delete cascade,
  kind      text        not null,              -- apk | ios | harmony | mac | win
  price     numeric(10,2) not null default 0,
  note      text        not null default '',
  pkg_url   text        not null default '',   -- 直传地址或外链
  is_link   boolean     not null default false,
  sort      int         not null default 100
);
create index if not exists app_app_variants_app_idx on public.app_app_variants (app_id, sort);
alter table public.app_app_variants enable row level security;
revoke all on public.app_app_variants from anon, authenticated;

create table if not exists public.app_app_orders (
  id         bigserial   primary key,
  user_id    uuid        not null,
  app_id     uuid,
  variant_id uuid,
  price      numeric(10,2) not null default 0,
  status     text        not null default 'pending',   -- pending | paid | cancel
  at         timestamptz not null default now(),
  decided_at timestamptz,
  decided_by uuid
);
create index if not exists app_app_orders_user_idx on public.app_app_orders (user_id, at desc);
create index if not exists app_app_orders_status_idx on public.app_app_orders (status, at desc);
alter table public.app_app_orders enable row level security;
revoke all on public.app_app_orders from anon, authenticated;

-- ------------------------------------------------------------
-- 用户端：应用列表（含各类型、价格、我的订单状态）
-- ------------------------------------------------------------
create or replace function public.api_apps_list(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  apps  jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', a.id,
           'name', a.name,
           'intro', a.intro,
           'cover_url', a.cover_url,
           'variants', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', v.id,
                      'kind', v.kind,
                      'price', v.price,
                      'note', v.note,
                      'pkg_url', case when paid.id is not null then v.pkg_url else '' end,
                      'is_link', v.is_link,
                      'pending', exists (select 1 from public.app_app_orders o
                                          where o.variant_id = v.id and o.user_id = u.id and o.status = 'pending'),
                      'paid', (paid.id is not null)
                    ) order by v.sort, v.id)
               from public.app_app_variants v
               left join lateral (
                 select o.id from public.app_app_orders o
                  where o.variant_id = v.id and o.user_id = u.id and o.status = 'paid'
                  limit 1
               ) paid on true
              where v.app_id = a.id
           ), '[]'::jsonb)
         ) order by a.sort, a.created_at), '[]'::jsonb)
    into apps
    from public.app_apps a
   where a.on_sale;

  return jsonb_build_object('ok', true, 'items', apps);
end
$$;

revoke all on function public.api_apps_list(text) from public;
grant execute on function public.api_apps_list(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 用户端：下单（线下收款）
-- ------------------------------------------------------------
create or replace function public.api_app_order(p_token text, p_variant_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u   public.app_users;
  v   public.app_app_variants;
  a   public.app_apps;
  oid uuid;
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
  values (u.id, v.app_id, v.id, coalesce(v.price, 0), 'pending')
  returning id::text into oid;

  return jsonb_build_object('ok', true, 'order_id', oid,
    'price', v.price, 'name', a.name, 'kind', v.kind);
end
$$;

revoke all on function public.api_app_order(text, uuid) from public;
grant execute on function public.api_app_order(text, uuid) to anon, authenticated;

-- ------------------------------------------------------------
-- 管理端：列表（含下架、所有类型、已卖数量）
-- ------------------------------------------------------------
create or replace function public.api_admin_apps(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  apps jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if u.role not in ('admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', a.id, 'name', a.name, 'intro', a.intro,
           'cover_url', a.cover_url, 'on_sale', a.on_sale, 'sort', a.sort,
           'variants', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', v.id, 'kind', v.kind, 'price', v.price, 'note', v.note,
                      'pkg_url', v.pkg_url, 'is_link', v.is_link,
                      'sold', (select count(*) from public.app_app_orders o
                                where o.variant_id = v.id and o.status = 'paid')
                    ) order by v.sort, v.id)
               from public.app_app_variants v where v.app_id = a.id
           ), '[]'::jsonb)
         ) order by a.sort, a.created_at), '[]'::jsonb)
    into apps
    from public.app_apps a;

  return jsonb_build_object('ok', true, 'items', apps);
end
$$;

revoke all on function public.api_admin_apps(text) from public;
grant execute on function public.api_admin_apps(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 管理端：新建 / 编辑（类型整组覆盖）
-- ------------------------------------------------------------
create or replace function public.api_admin_app_save(
  p_token  text,
  p_id     uuid,
  p_name   text,
  p_intro  text,
  p_cover  text,
  p_on_sale boolean,
  p_sort   int,
  p_variants jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  nm    text;
  aid   uuid;
  it    jsonb;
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
    return jsonb_build_object('ok', false, 'error', '应用名字要填');
  end if;

  if p_id is null then
    insert into public.app_apps (name, intro, cover_url, on_sale, sort)
    values (nm, left(coalesce(p_intro, ''), 4000), coalesce(p_cover, ''),
            coalesce(p_on_sale, true), coalesce(p_sort, 100))
    returning id into aid;
  else
    aid := p_id;
    update public.app_apps
       set name = nm,
           intro = left(coalesce(p_intro, ''), 4000),
           cover_url = coalesce(p_cover, cover_url),
           on_sale = coalesce(p_on_sale, true),
           sort = coalesce(p_sort, sort)
     where id = p_id;
    if not found then
      return jsonb_build_object('ok', false, 'error', '这个应用不在了');
    end if;
    delete from public.app_app_variants where app_id = p_id;
  end if;

  if p_variants is not null and jsonb_typeof(p_variants) = 'array' then
    for it in select * from jsonb_array_elements(p_variants) loop
      insert into public.app_app_variants (app_id, kind, price, note, pkg_url, is_link, sort)
      values (
        aid,
        left(coalesce(it->>'kind', ''), 20),
        greatest(0, coalesce((it->>'price')::numeric, 0)),
        left(coalesce(it->>'note', ''), 60),
        coalesce(it->>'pkg_url', ''),
        coalesce((it->>'is_link')::boolean, false),
        coalesce((it->>'sort')::int, 100)
      );
    end loop;
  end if;

  return jsonb_build_object('ok', true, 'id', aid);
end
$$;

revoke all on function public.api_admin_app_save(text, uuid, text, text, text, boolean, int, jsonb) from public;
grant execute on function public.api_admin_app_save(text, uuid, text, text, text, boolean, int, jsonb) to anon, authenticated;

create or replace function public.api_admin_app_delete(p_token text, p_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare u public.app_users;
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期'); end if;
  if u.role not in ('admin', 'staff') then return jsonb_build_object('ok', false, 'error', '没有权限'); end if;
  delete from public.app_apps where id = p_id;
  return jsonb_build_object('ok', true);
end
$$;
revoke all on function public.api_admin_app_delete(text, uuid) from public;
grant execute on function public.api_admin_app_delete(text, uuid) to anon, authenticated;

-- ------------------------------------------------------------
-- 管理端：待确认订单
-- ------------------------------------------------------------
create or replace function public.api_admin_app_orders(p_token text)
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
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期'); end if;
  if u.role not in ('admin', 'staff') then return jsonb_build_object('ok', false, 'error', '没有权限'); end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', o.id::text,
           'app', coalesce(a.name, '应用已删'),
           'kind', coalesce(v.kind, ''),
           'who', coalesce(au.display_name, au.username, '同学'),
           'username', coalesce(au.username, ''),
           'price', o.price,
           'at', to_char(o.at, 'MM-DD HH24:MI')
         ) order by o.at desc), '[]'::jsonb)
    into items
    from public.app_app_orders o
    left join public.app_apps a on a.id = o.app_id
    left join public.app_app_variants v on v.id = o.variant_id
    left join public.app_users au on au.id = o.user_id
   where o.status = 'pending';

  return jsonb_build_object('ok', true, 'items', items);
end
$$;
revoke all on function public.api_admin_app_orders(text) from public;
grant execute on function public.api_admin_app_orders(text) to anon, authenticated;

create or replace function public.api_admin_app_order_decide(p_token text, p_id uuid, p_ok boolean)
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

  select * into o from public.app_app_orders where id = p_id for update;
  if o.id is null then return jsonb_build_object('ok', false, 'error', '这个订单不在了'); end if;
  if o.status <> 'pending' then return jsonb_build_object('ok', false, 'error', '这单已经处理过了'); end if;

  update public.app_app_orders
     set status = case when coalesce(p_ok, false) then 'paid' else 'cancel' end,
         decided_at = now(), decided_by = u.id
   where id = o.id;

  return jsonb_build_object('ok', true, 'status', case when coalesce(p_ok, false) then 'paid' else 'cancel' end);
end
$$;
revoke all on function public.api_admin_app_order_decide(text, uuid, boolean) from public;
grant execute on function public.api_admin_app_order_decide(text, uuid, boolean) to anon, authenticated;

select '✅ v66 其他 xkyctp 软件 已就绪' as result;
