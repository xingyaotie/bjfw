-- ============================================================
-- v70 · 管理端调整商品 / 应用顺序
-- ------------------------------------------------------------
-- 1) api_admin_shop_sort(p_token, p_ids)：按数组顺序重写商品 sort
-- 2) api_admin_app_sort(p_token, p_ids)：按数组顺序重写应用 sort
-- 只改 sort 一个字段，价格、上架、档位、安装包都不动。
-- 写入规则：10, 20, 30 ……（越靠前越小）。
-- 可重复执行。
-- ============================================================

-- ---------- 商品 ----------
create or replace function public.api_admin_shop_sort(p_token text, p_ids jsonb)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  x text;
  i int := 0;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if u.role not in ('admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;
  if p_ids is null or jsonb_typeof(p_ids) <> 'array' then
    return jsonb_build_object('ok', false, 'error', '数据不对，刷新后再试');
  end if;

  for x in select jsonb_array_elements_text(p_ids) loop
    i := i + 1;
    update public.app_shop_items
       set sort = i * 10
     where id::text = x;
  end loop;

  return jsonb_build_object('ok', true, 'n', i);
end
$$;

revoke all on function public.api_admin_shop_sort(text, jsonb) from public;
grant execute on function public.api_admin_shop_sort(text, jsonb) to anon, authenticated;

-- ---------- 应用 ----------
create or replace function public.api_admin_app_sort(p_token text, p_ids jsonb)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  x text;
  i int := 0;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if u.role not in ('admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;
  if p_ids is null or jsonb_typeof(p_ids) <> 'array' then
    return jsonb_build_object('ok', false, 'error', '数据不对，刷新后再试');
  end if;

  for x in select jsonb_array_elements_text(p_ids) loop
    i := i + 1;
    update public.app_apps
       set sort = i * 10
     where id::text = x;
  end loop;

  return jsonb_build_object('ok', true, 'n', i);
end
$$;

revoke all on function public.api_admin_app_sort(text, jsonb) from public;
grant execute on function public.api_admin_app_sort(text, jsonb) to anon, authenticated;

select '✅ v70 排序调整 已就绪' as result;
