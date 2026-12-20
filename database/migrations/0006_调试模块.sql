-- ============================================================
-- 魔方调试（v7 补丁）
-- 结构：总名称 → 多个分支（每个分支 = 名字 + 一段文字）
-- 用法：SQL Editor → 整段粘贴 → Run，看到 ✅ 就成。可重复执行。
-- ============================================================

create table if not exists public.app_cube_debug (
  id         uuid        primary key default gen_random_uuid(),
  name       text        not null,
  created_by text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.app_cube_debug_branches (
  id         uuid        primary key default gen_random_uuid(),
  debug_id   uuid        not null references public.app_cube_debug(id) on delete cascade,
  name       text        not null,
  content    text        not null default '',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists app_cube_debug_branches_idx on public.app_cube_debug_branches (debug_id);

alter table public.app_cube_debug          enable row level security;
alter table public.app_cube_debug_branches enable row level security;
revoke all on public.app_cube_debug          from anon, authenticated;
revoke all on public.app_cube_debug_branches from anon, authenticated;

-- 学生端：所有总名称（不需要权限，登录就能看）
create or replace function public.api_debug_list(p_token text)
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

  select coalesce(jsonb_agg(x order by x.created_at desc), '[]'::jsonb) into rows
  from (
    select d.id, d.name, d.created_at,
           (select count(*) from public.app_cube_debug_branches b where b.debug_id = d.id) as branch_count
      from public.app_cube_debug d
     order by d.created_at desc
     limit 200
  ) x;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

-- 学生端：某个总名称下面的所有分支
create or replace function public.api_debug_detail(p_token text, p_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u      public.app_users;
  d      public.app_cube_debug;
  branch jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into d from public.app_cube_debug where id = p_id;
  if d.id is null then
    return jsonb_build_object('ok', false, 'error', '这个调试项目已经不存在了');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', b.id,
           'name', b.name,
           'content', b.content
         ) order by b.created_at), '[]'::jsonb)
    into branch
    from public.app_cube_debug_branches b
   where b.debug_id = d.id;

  return jsonb_build_object(
    'ok', true,
    'project', jsonb_build_object('id', d.id, 'name', d.name, 'created_at', d.created_at),
    'branches', branch
  );
end;
$$;

-- 管理端：新建 / 改名
create or replace function public.api_admin_debug_save(p_token text, p_id uuid, p_name text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  me    public.app_users;
  nm    text;
  newid uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  nm := trim(coalesce(p_name, ''));
  if nm = '' then
    return jsonb_build_object('ok', false, 'error', '总名称不能为空');
  end if;
  if length(nm) > 40 then
    return jsonb_build_object('ok', false, 'error', '名称最多 40 个字');
  end if;

  select * into me from public.app_users where id = aid;

  if p_id is null then
    insert into public.app_cube_debug (name, created_by)
    values (nm, coalesce(me.display_name, me.username))
    returning id into newid;
  else
    update public.app_cube_debug set name = nm, updated_at = now()
     where id = p_id
     returning id into newid;

    if newid is null then
      return jsonb_build_object('ok', false, 'error', '这个项目已经不存在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

create or replace function public.api_admin_debug_delete(p_token text, p_id uuid)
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

  delete from public.app_cube_debug where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

-- 管理端：新建 / 编辑分支
create or replace function public.api_admin_debug_branch_save(
  p_token    text,
  p_id       uuid,
  p_debug_id uuid,
  p_name     text,
  p_content  text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  nm    text;
  body  text;
  newid uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  nm := trim(coalesce(p_name, ''));
  body := coalesce(p_content, '');

  if nm = '' then
    return jsonb_build_object('ok', false, 'error', '分支名称不能为空');
  end if;
  if length(nm) > 60 then
    return jsonb_build_object('ok', false, 'error', '分支名称最多 60 个字');
  end if;
  if length(body) > 20000 then
    return jsonb_build_object('ok', false, 'error', '内容太长了');
  end if;

  if p_id is null then
    if p_debug_id is null or not exists (select 1 from public.app_cube_debug where id = p_debug_id) then
      return jsonb_build_object('ok', false, 'error', '总名称不存在');
    end if;

    insert into public.app_cube_debug_branches (debug_id, name, content)
    values (p_debug_id, nm, body)
    returning id into newid;
  else
    update public.app_cube_debug_branches
       set name = nm,
           content = body,
           updated_at = now()
     where id = p_id
     returning id into newid;

    if newid is null then
      return jsonb_build_object('ok', false, 'error', '这个分支已经不存在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

create or replace function public.api_admin_debug_branch_delete(p_token text, p_id uuid)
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

  delete from public.app_cube_debug_branches where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

revoke all on function public.api_debug_list(text) from public;
revoke all on function public.api_debug_detail(text, uuid) from public;
revoke all on function public.api_admin_debug_save(text, uuid, text) from public;
revoke all on function public.api_admin_debug_delete(text, uuid) from public;
revoke all on function public.api_admin_debug_branch_save(text, uuid, uuid, text, text) from public;
revoke all on function public.api_admin_debug_branch_delete(text, uuid) from public;

grant execute on function public.api_debug_list(text) to anon, authenticated;
grant execute on function public.api_debug_detail(text, uuid) to anon, authenticated;
grant execute on function public.api_admin_debug_save(text, uuid, text) to anon, authenticated;
grant execute on function public.api_admin_debug_delete(text, uuid) to anon, authenticated;
grant execute on function public.api_admin_debug_branch_save(text, uuid, uuid, text, text) to anon, authenticated;
grant execute on function public.api_admin_debug_branch_delete(text, uuid) to anon, authenticated;

select '✅ 魔方调试模块已就绪' as result;
