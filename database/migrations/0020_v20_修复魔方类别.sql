-- ============================================================
-- v20：修复「魔方教程类别不可用」
--   线上 api_admin_cube_save_tutorial 还写着「只能选二阶…全阶」的白名单，
--   所以金字塔/镜面/五魔方存不进去。改成按 app_cube_types 表校验。
-- 用法：在 v19 之后整段粘贴 → Run。可重复执行。
-- ============================================================

create or replace function public.api_admin_cube_save_tutorial(
  p_token   text,
  p_id      uuid,
  p_name    text,
  p_type    text,
  p_content text,
  p_pinned  boolean default false
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  nm    text;
  tp    text;
  body  text;
  newid uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  nm := trim(coalesce(p_name, ''));
  tp := trim(coalesce(p_type, ''));
  body := coalesce(p_content, '');

  if nm = '' then
    return jsonb_build_object('ok', false, 'error', '教程名称不能为空');
  end if;
  if length(nm) > 40 then
    return jsonb_build_object('ok', false, 'error', '教程名称最多 40 个字');
  end if;
  if tp = '' or not exists (select 1 from public.app_cube_types c where c.code = tp) then
    return jsonb_build_object('ok', false, 'error', '这个魔方类别不存在了，刷新一下再试');
  end if;
  if length(body) > 600000 then
    return jsonb_build_object('ok', false, 'error', '内容太大了，请少放几张图');
  end if;

  if p_id is null then
    insert into public.app_cube_tutorials (name, cube_type, content, pinned)
    values (nm, tp, body, coalesce(p_pinned, false))
    returning id into newid;
  else
    update public.app_cube_tutorials
       set name = nm,
           cube_type = tp,
           content = body,
           pinned = coalesce(p_pinned, false),
           updated_at = now()
     where id = p_id
     returning id into newid;

    if newid is null then
      return jsonb_build_object('ok', false, 'error', '这个教程已经不存在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

revoke all on function public.api_admin_cube_save_tutorial(text, uuid, text, text, text, boolean) from public;
grant execute on function public.api_admin_cube_save_tutorial(text, uuid, text, text, text, boolean) to anon, authenticated;

select '✅ v20 魔方类别校验已改为按类别表' as result;
