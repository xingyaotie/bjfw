-- ============================================================
-- v19：论坛「看见即已读」（批量）+ 配合右上角「发帖」
-- 用法：在 v18 之后整段粘贴 → Run。可重复执行。
-- ============================================================

-- 批量标记已读：打开论坛列表时一次标记所有看到的帖子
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

  -- 管理员不算已读，也不记录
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
               select jsonb_agg(x.nm order by x.cr)
                 from (
                   select coalesce(ru.display_name, ru.username) as nm, rd.created_at as cr
                     from public.app_forum_reads rd
                     join public.app_users ru on ru.id = rd.user_id
                    where rd.post_id = p.id and ru.role <> 'admin'
                 ) x
             ), '[]'::jsonb) as names
        from public.app_forum_posts p
       where p.id = any(ids)
    ) t;

  return jsonb_build_object('ok', true, 'readers', out);
end;
$$;

revoke all on function public.api_forum_read_many(text, uuid[]) from public;
grant execute on function public.api_forum_read_many(text, uuid[]) to anon, authenticated;

select '✅ v19 论坛批量已读 已就绪' as result;
