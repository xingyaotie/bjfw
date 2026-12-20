-- ============================================================
-- v80 · 管理端「查看登录地点」：只显示手机定位（GPS）
-- ------------------------------------------------------------
-- 在 v57 基础上改了两个函数：总览 / 历史都只取 city 为空（手机定位）的记录，
-- 网络定位（city 有城市名）在数据库这一层就过滤掉，前端也同步过滤。
-- 可重复执行，不影响已有的位置数据。
-- ============================================================

-- ============================================================
-- v57 · 管理端「查看登录地点」
-- ------------------------------------------------------------
-- 1) api_admin_geo_overview：每个人最近一次登录的位置（一屏看完）
-- 2) api_admin_user_geo  ：某个人登录过的所有位置（按时间倒序）
-- 依赖 v42 的 app_login_geo 表 / _session_user()
-- 可重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 一、每个人最近一次的位置
--    city 有值 = 网络定位（只能参考）；city 为空 = 手机定位（准）
-- ------------------------------------------------------------
create or replace function public.api_admin_geo_overview(p_token text)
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
             'uid',  t.user_id,
             'name', coalesce(nullif(au.display_name, ''), au.username, '同学'),
             'city', coalesce(t.city, ''),
             'lat',  t.lat,
             'lng',  t.lng,
             'ip',   coalesce(t.ip, ''),
             'at',   to_char(t.at, 'MM-DD HH24:MI')
           ) order by t.at desc)
    from (
      select distinct on (g.user_id) g.*
        from public.app_login_geo g
       where g.at > now() - interval '180 days'
         and coalesce(g.city, '') = ''          /* 只取手机定位（GPS），网络定位不展示 */
       order by g.user_id, g.at desc
    ) t
    left join public.app_users au on au.id = t.user_id
  ), '[]'::jsonb));
end
$$;

grant execute on function public.api_admin_geo_overview(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 二、某个人的位置历史
-- ------------------------------------------------------------
create or replace function public.api_admin_user_geo(
  p_token   text,
  p_user_id uuid,
  p_limit   int default 40
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u   public.app_users;
  lim int := greatest(1, least(coalesce(p_limit, 40), 100));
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
             'city', coalesce(g.city, ''),
             'lat',  g.lat,
             'lng',  g.lng,
             'ip',   coalesce(g.ip, ''),
             'at',   to_char(g.at, 'YYYY-MM-DD HH24:MI')
           ) order by g.at desc)
    from (
      select * from public.app_login_geo
       where user_id = p_user_id
         and coalesce(city, '') = ''            /* 只取手机定位（GPS），网络定位不展示 */
       order by at desc
       limit lim
    ) g
  ), '[]'::jsonb));
end
$$;

grant execute on function public.api_admin_user_geo(text, uuid, int) to anon, authenticated;

-- ------------------------------------------------------------
-- 三、查一下有没有数据（可选，只是自己想看）
-- select * from public.app_login_geo order by at desc limit 20;
-- ------------------------------------------------------------
