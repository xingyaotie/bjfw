-- ============================================================
-- 班级作业模块（v3 补丁）
-- 用法：Supabase 控制台 → SQL Editor → New query → 整段粘贴 → Run
-- 看到 ✅ 作业模块已就绪 就成了。可重复执行。
-- ============================================================

-- 1. 作业表
create table if not exists public.app_homework (
  id         uuid        primary key default gen_random_uuid(),
  content    text        not null,
  author     text,
  created_at timestamptz not null default now()
);

-- 2. 锁表：前端不能直接读表，只能走下面的接口
alter table public.app_homework enable row level security;
revoke all on public.app_homework from anon, authenticated;

-- 3. 学生端：读作业列表（新的在前面）
create or replace function public.api_list_homework(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  rows jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(x), '[]'::jsonb) into rows
  from (
    select id, content, author, created_at
      from public.app_homework
     order by created_at desc
     limit 200
  ) x;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

-- 4. 管理端：发布作业
create or replace function public.api_admin_save_homework(p_token text, p_content text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  me    public.app_users;
  body  text;
  newid uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  body := trim(coalesce(p_content, ''));
  if body = '' then
    return jsonb_build_object('ok', false, 'error', '作业内容不能为空');
  end if;
  if length(body) > 2000 then
    return jsonb_build_object('ok', false, 'error', '内容太长，最多 2000 字');
  end if;

  select * into me from public.app_users where id = aid;

  insert into public.app_homework (content, author)
  values (body, coalesce(me.display_name, me.username))
  returning id into newid;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

-- 5. 管理端：删除作业（学生端同步消失）
create or replace function public.api_admin_delete_homework(p_token text, p_id uuid)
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

  delete from public.app_homework where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

-- 6. 权限：只开放这三个接口
revoke all on function public.api_list_homework(text) from public;
revoke all on function public.api_admin_save_homework(text, text) from public;
revoke all on function public.api_admin_delete_homework(text, uuid) from public;

grant execute on function public.api_list_homework(text) to anon, authenticated;
grant execute on function public.api_admin_save_homework(text, text) to anon, authenticated;
grant execute on function public.api_admin_delete_homework(text, uuid) to anon, authenticated;

select '✅ 作业模块已就绪' as result;
