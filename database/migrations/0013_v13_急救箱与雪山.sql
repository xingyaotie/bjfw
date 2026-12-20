-- ============================================================
-- v13：修急救箱报错 + 雪山改成两张图（可选）
-- 用法：在 v12 之后整段粘贴 → Run。可重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 1. 修急救箱：Supabase 装了 safeupdate，没有 WHERE 的 DELETE 会被拒
--    （之前点「强制退出所有人」会报 DELETE requires a WHERE clause）
-- ------------------------------------------------------------
create or replace function public.api_admin_force_logout_all(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid  uuid;
  cnt  int;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select count(*) into cnt from public.app_sessions;
  delete from public.app_sessions where token is not null;

  return jsonb_build_object('ok', true, 'kicked', cnt);
end;
$$;

-- ------------------------------------------------------------
-- 2. 雪山背景：从「开/关」改成「不选 / 图1 / 图2」
--    snow_bg: '' 不显示 · '1' 雪山图1 · '2' 雪山图2
-- ------------------------------------------------------------
do $$
begin
  if exists (
    select 1 from information_schema.columns
     where table_schema = 'public' and table_name = 'app_users'
       and column_name = 'snow_bg' and data_type = 'boolean'
  ) then
    alter table public.app_users alter column snow_bg drop default;
    alter table public.app_users alter column snow_bg type text
      using (case when snow_bg then '1' else '' end);
  end if;
end $$;

alter table public.app_users alter column snow_bg set default '';

do $$
begin
  if not exists (select 1 from pg_constraint where conname = 'app_users_snow_chk') then
    alter table public.app_users
      add constraint app_users_snow_chk check (snow_bg in ('', '1', '2'));
  end if;
end $$;

-- 参数类型变了，旧的 boolean 版本要丢掉，否则变成重载
drop function if exists public.api_set_prefs(text, text, boolean);

create or replace function public.api_set_prefs(
  p_token text,
  p_theme text,
  p_snow  text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u  public.app_users;
  th text;
  sn text;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if u.role not in ('vip', 'admin') then
    return jsonb_build_object('ok', false, 'error', '专属配色只有高级用户能用');
  end if;

  th := trim(coalesce(p_theme, 'red'));
  if th not in ('red', 'wujin', 'danxia', 'tianlan', 'hantan') then
    return jsonb_build_object('ok', false, 'error', '不认识的配色');
  end if;

  sn := u.snow_bg;                       -- 不传就不动背景
  if p_snow is not null then
    if trim(p_snow) not in ('', '1', '2') then
      return jsonb_build_object('ok', false, 'error', '雪山图只能选 1 或 2');
    end if;
    sn := trim(p_snow);
  end if;

  update public.app_users
     set theme = th, snow_bg = sn
   where id = u.id;

  return jsonb_build_object('ok', true);
end;
$$;

revoke all on function public.api_set_prefs(text, text, text) from public;
revoke all on function public.api_admin_force_logout_all(text) from public;
grant execute on function public.api_set_prefs(text, text, text) to anon, authenticated;
grant execute on function public.api_admin_force_logout_all(text) to anon, authenticated;

select '✅ v13 急救箱修复 + 雪山两张图 已就绪' as result;
