-- ============================================================
-- v17：修复广告设置（管理端广告空白 / 保存报错）
--   线上数据库里这两个函数被旧版覆盖过：
--     · api_get_boot_info 不返回 ad_* 字段 → 管理端广告区空白
--     · api_admin_save_setting 不认 ad_* 键 → 保存报“不认识的设置项”
--   本文件用 广告改版.sql 里的正确版本重新覆盖回来。
-- 用法：整段粘贴 → Run。以后广告再出问题，重跑本文件即可。
-- ============================================================

create or replace function public.api_admin_save_setting(p_token text, p_key text, p_value text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid    uuid;
  k      text;
  v      text;
  maxlen int;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  k := trim(coalesce(p_key, ''));
  v := coalesce(p_value, '');

  if k not in ('login_notice', 'login_popup', 'home_notice', 'platform_status',
               'version', 'sponsors', 'changelog', 'appreciation',
               'ad_price', 'ad_content', 'ad_force', 'ad_seconds',
               'ad2_content', 'ad2_seconds', 'ad2_on', 'ad2_mode') then
    return jsonb_build_object('ok', false, 'error', '不认识的设置项：' || k);
  end if;

  if k = 'platform_status' then
    v := trim(v);
    if v not in ('run', 'update', 'down') then
      return jsonb_build_object('ok', false, 'error', '状态只能是 run / update / down');
    end if;
  end if;

  if k in ('ad_seconds', 'ad2_seconds') then
    v := trim(v);
    if v !~ '^[0-9]{1,3}$' then
      return jsonb_build_object('ok', false, 'error', '秒数填 1–999 的整数');
    end if;
    if v::int < 1 then
      return jsonb_build_object('ok', false, 'error', '秒数至少 1 秒');
    end if;
  end if;

  maxlen := case
              when k = 'sponsors' then 2000
              when k = 'changelog' then 3000
              when k = 'ad_price' then 3000
              when k in ('ad_content', 'ad2_content', 'appreciation') then 900000
              else 500
            end;

  if length(v) > maxlen then
    return jsonb_build_object('ok', false, 'error', '内容太长了');
  end if;

  insert into public.app_settings (key, value, updated_at)
  values (k, v, now())
  on conflict (key) do update set value = excluded.value, updated_at = now();

  return jsonb_build_object('ok', true);
end;
$$;

create or replace function public.api_get_boot_info()
returns jsonb
language sql
security definer
set search_path = public, extensions
stable
as $$
  select jsonb_build_object(
    'ok', true,
    'status',       coalesce((select value from public.app_settings where key = 'platform_status'), 'run'),
    'login_notice', coalesce((select value from public.app_settings where key = 'login_notice'), ''),
    'login_popup',  coalesce((select value from public.app_settings where key = 'login_popup'), ''),
    'home_notice',  coalesce((select value from public.app_settings where key = 'home_notice'), ''),
    'version',      coalesce((select value from public.app_settings where key = 'version'), ''),
    'sponsors',     coalesce((select value from public.app_settings where key = 'sponsors'), ''),
    'changelog',    coalesce((select value from public.app_settings where key = 'changelog'), ''),
    'appreciation', coalesce((select value from public.app_settings where key = 'appreciation'), ''),
    'ad_price',     coalesce((select value from public.app_settings where key = 'ad_price'), ''),
    'ad_content',   coalesce((select value from public.app_settings where key = 'ad_content'), ''),
    'ad_force',     coalesce((select value from public.app_settings where key = 'ad_force'), '1'),
    'ad_seconds',   coalesce((select value from public.app_settings where key = 'ad_seconds'), '5'),
    'ad2_content',  coalesce((select value from public.app_settings where key = 'ad2_content'), ''),
    'ad2_seconds',  coalesce((select value from public.app_settings where key = 'ad2_seconds'), '5'),
    'ad2_on',       coalesce((select value from public.app_settings where key = 'ad2_on'), '1'),
    'ad2_mode',     coalesce((select value from public.app_settings where key = 'ad2_mode'), 'always')
  );
$$;

revoke all on function public.api_admin_save_setting(text, text, text) from public;
revoke all on function public.api_get_boot_info() from public;
grant execute on function public.api_admin_save_setting(text, text, text) to anon, authenticated;
grant execute on function public.api_get_boot_info() to anon, authenticated;

select '✅ v17 广告设置已修复（管理端广告区会有内容，保存可用）' as result;
