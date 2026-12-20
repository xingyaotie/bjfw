-- ============================================================
-- v14：会员方案里能看到「谁在用这个方案」
-- 用法：在 v13 之后整段粘贴 → Run。可重复执行。
-- ============================================================

create or replace function public.api_member_page(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  rows  jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id',    p.id,
           'name',  p.name,
           'sort',  p.sort,
           'users', (select count(*) from public.app_users x where x.member_plan_id = p.id),
           'members', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', x.id,
                      'name', coalesce(x.display_name, x.username),
                      'username', x.username
                    ) order by coalesce(x.display_name, x.username))
               from public.app_users x where x.member_plan_id = p.id
           ), '[]'::jsonb),
           'items', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', c.id, 'title', c.title, 'content', c.content
                    ) order by c.created_at)
               from public.app_member_cards c where c.plan_id = p.id
           ), '[]'::jsonb)
         ) order by p.sort, p.created_at), '[]'::jsonb)
    into rows
    from public.app_member_plans p;

  return jsonb_build_object('ok', true, 'plans', rows, 'my_plan_id', u.member_plan_id);
end;
$$;

revoke all on function public.api_member_page(text) from public;
grant execute on function public.api_member_page(text) to anon, authenticated;

select '✅ v14 会员方案可看成员 已就绪' as result;
