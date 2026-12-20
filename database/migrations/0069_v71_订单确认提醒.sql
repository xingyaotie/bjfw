-- ============================================================
-- v71 · 订单确认后给买家发站内信
-- ------------------------------------------------------------
-- 1) api_admin_app_order_decide：确认收款后，给买家发一封「软件已开通」
-- 2) api_admin_shop_order_decide：确认收款后，给买家发一封「商品已到账」
-- 站内信是「只发给这一个人」的那种（to_all = false + app_mail_targets）。
-- 可重复执行。
-- ============================================================

-- ---------- 应用订单 ----------
create or replace function public.api_admin_app_order_decide(p_token text, p_id text, p_ok boolean)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  o    public.app_app_orders;
  a    public.app_apps;
  v    public.app_app_variants;
  mid  uuid;
  body text;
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

  if coalesce(p_ok, false) then
    select * into a from public.app_apps where id = o.app_id;
    select * into v from public.app_app_variants where id = o.variant_id;

    body := '你买的「' || coalesce(a.name, '软件') || '」' ||
            case v.kind
              when 'apk' then '（安卓）'
              when 'ios' then '（苹果）'
              when 'harmony' then '（鸿蒙）'
              when 'mac' then '（Mac）'
              when 'win' then '（Windows）'
              when 'linux' then '（Linux）'
              else ''
            end ||
            ' 管理员已经确认收款。' || E'\n\n' ||
            '现在可以下载了：打开「更多 → 其他 xkyctp 软件」，点开这个应用，' ||
            '在对应类型那一行点「下载」就行。';

    insert into public.app_mails (subject, body, allow_reply, to_all, created_by)
    values ('软件已开通：' || coalesce(a.name, '软件'), body, false, false, '系统')
    returning id into mid;

    insert into public.app_mail_targets (mail_id, user_id) values (mid, o.user_id);
  end if;

  return jsonb_build_object('ok', true, 'status', case when coalesce(p_ok, false) then 'paid' else 'cancel' end);
end
$$;

drop function if exists public.api_admin_app_order_decide(text, uuid, boolean);
revoke all on function public.api_admin_app_order_decide(text, text, boolean) from public;
grant execute on function public.api_admin_app_order_decide(text, text, boolean) to anon, authenticated;

-- ---------- 商城现金订单 ----------
create or replace function public.api_admin_shop_order_decide(p_token text, p_id text, p_ok boolean)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  o    public.app_shop_orders;
  it   public.app_shop_items;
  mid  uuid;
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

  insert into public.app_mails (subject, body, allow_reply, to_all, created_by)
  values ('商品已到账：' || coalesce(it.name, '商品'),
          '你现金购买的「' || coalesce(it.name, '商品') || '」管理员已经确认收款，已经记到你的账号里了。' ||
          E'\n\n' || '可以在「商城」里看到「已拥有」。',
          false, false, '系统')
  returning id into mid;

  insert into public.app_mail_targets (mail_id, user_id) values (mid, o.user_id);

  return jsonb_build_object('ok', true, 'status', 'paid');
end
$$;

drop function if exists public.api_admin_shop_order_decide(text, uuid, boolean);
revoke all on function public.api_admin_shop_order_decide(text, text, boolean) from public;
grant execute on function public.api_admin_shop_order_decide(text, text, boolean) to anon, authenticated;

select '✅ v71 订单确认发站内信 已就绪' as result;
