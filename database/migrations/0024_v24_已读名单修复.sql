-- ============================================================
-- v24：修「已读名单变成纯文本」
--   v19 的 api_forum_read_many 返回的是 ["张三","李四"] 这种字符串，
--   前端拿它刷新那一行，就把带 id 的按钮覆盖成了纯文本。
--   这里改成返回 [{"id":..., "name":...}]，跟 v22 的 api_forum_list 保持一致。
-- 用法：在 v23 之后整段粘贴 → Run。可重复执行。
-- ============================================================

create or replace function public.api_forum_read_many(p_token text, p_ids uuid[])
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  ids  uuid[];
  pid  uuid;
  out  jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  ids := coalesce(p_ids, '{}')::uuid[];

  if u.role <> 'admin' and array_length(ids, 1) is not null then
    foreach pid in array ids loop
      if exists (select 1 from public.app_forum_posts where id = pid) then
        insert into public.app_forum_reads (post_id, user_id)
        values (pid, u.id)
        on conflict do nothing;
      end if;
    end loop;
  end if;

  select coalesce(jsonb_object_agg(t.pid::text, t.names), '{}'::jsonb)
    into out
    from (
      select p.id as pid,
             coalesce((
               select jsonb_agg(jsonb_build_object(
                        'id', ru.id,
                        'name', coalesce(ru.display_name, ru.username)
                      ) order by rd.created_at)
                 from public.app_forum_reads rd
                 join public.app_users ru on ru.id = rd.user_id
                where rd.post_id = p.id and ru.role <> 'admin'
             ), '[]'::jsonb) as names
        from public.app_forum_posts p
       where p.id = any(ids)
    ) t;

  return jsonb_build_object('ok', true, 'readers', out);
end;
$$;

revoke all on function public.api_forum_read_many(text, uuid[]) from public;
grant execute on function public.api_forum_read_many(text, uuid[]) to anon, authenticated;

select '✅ v24 已读名单统一返回 {id,name}，不会再被刷成纯文本' as result;
