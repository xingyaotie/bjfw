-- ============================================================
-- v73 · 免费软件直接领取
-- ------------------------------------------------------------
-- 1) api_app_claim(p_token, p_variant_id)：免费类型点「领取」直接入库，
--    不生成待确认订单，管理端收不到。
-- 2) api_app_order：付费类型专用；免费的被拦住，提示去点「领取」。
-- 领取记录仍然是 app_app_orders 里一条 status='paid'、price=0 的记录，
-- 这样 api_apps_list 的 paid / pkg_url 逻辑不用改。
-- 可重复执行。
-- ============================================================

-- ---------- 免费领取 ----------
create or replace function public.api_app_claim(p_token text, p_variant_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u   public.app_users;
  v   public.app_app_variants;
  a   public.app_apps;
  oid bigint;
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

  if coalesce(v.price, 0) > 0 then
    return jsonb_build_object('ok', false, 'error', '这个是付费的，点「购买」下单');
  end if;

  if exists (select 1 from public.app_app_orders o
              where o.variant_id = v.id and o.user_id = u.id and o.status = 'paid') then
    return jsonb_build_object('ok', false, 'error', '这个已经在你的软件库里了');
  end if;

  insert into public.app_app_orders (user_id, app_id, variant_id, price, status, decided_at)
  values (u.id, v.app_id, v.id, 0, 'paid', now())
  returning id into oid;

  return jsonb_build_object(
    'ok', true,
    'name', a.name,
    'kind', v.kind,
    'pkg_url', v.pkg_url,
    'is_link', coalesce(v.is_link, false)
  );
end
$$;

revoke all on function public.api_app_claim(text, uuid) from public;
grant execute on function public.api_app_claim(text, uuid) to anon, authenticated;

-- ---------- 下单：只接受付费类型 ----------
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
  oid text;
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

  if coalesce(v.price, 0) <= 0 then
    return jsonb_build_object('ok', false, 'error', '免费软件直接点「领取」就行');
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

select '✅ v73 免费软件领取 已就绪' as result;
