-- ============================================================
-- v86 · 管理端 · 修改用户显示名
-- 用法：Supabase → SQL Editor → 整段粘贴 → Run。可重复执行。
-- 只改 app_users.display_name；登录名、密码、角色、会员等全部不动。
-- ============================================================

create or replace function public.api_admin_set_display_name(
  p_token text,
  p_user_id uuid,
  p_display_name text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
  v_name text := regexp_replace(btrim(coalesce(p_display_name, '')), '\s+', ' ', 'g');
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '只有管理员可以修改用户名');
  end if;
  if char_length(v_name) < 1 or char_length(v_name) > 20 then
    return jsonb_build_object('ok', false, 'error', '用户名要填 1–20 个字');
  end if;
  if not exists (select 1 from public.app_users where id = p_user_id) then
    return jsonb_build_object('ok', false, 'error', '用户不存在或已经被删除');
  end if;

  update public.app_users set display_name = v_name where id = p_user_id;

  return jsonb_build_object('ok', true, 'id', p_user_id, 'display_name', v_name);
end;
$$;

revoke all on function public.api_admin_set_display_name(text, uuid, text) from public;
grant execute on function public.api_admin_set_display_name(text, uuid, text) to anon, authenticated;

notify pgrst, 'reload schema';

select '✅ v86 管理员修改用户名 已就绪' as result;
