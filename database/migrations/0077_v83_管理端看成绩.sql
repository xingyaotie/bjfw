-- ============================================================
-- v83 · 管理端查看同学上传的成绩
-- 用法：Supabase → SQL Editor → 整段粘贴 → Run。可重复执行。
-- 依赖 v82 的 app_grades 表（同学在「班级 → 成绩分析」保存的数据）
--
-- api_admin_grades_list(p_token)：
--   只有管理员能调；返回所有已上传成绩的账号 + 他们保存的完整 data
--   返回结构 { ok, items:[{ id, name, username, class_name, data, updated_at }] }
-- ============================================================

create or replace function public.api_admin_grades_list(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  return jsonb_build_object('ok', true, 'items', coalesce((
    select jsonb_agg(jsonb_build_object(
             'id', u.id,
             'name', coalesce(nullif(u.display_name, ''), u.username, '同学'),
             'username', u.username,
             'class_name', coalesce(u.class_name, ''),
             'data', g.data,
             'updated_at', to_char(g.updated_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
           ) order by u.created_at desc)
      from public.app_grades g
      join public.app_users u on u.id = g.user_id
  ), '[]'::jsonb));
end;
$$;

revoke all on function public.api_admin_grades_list(text) from public;
grant execute on function public.api_admin_grades_list(text) to anon, authenticated;

select '✅ v83 管理端查看成绩 已就绪' as result;
