-- ============================================================
-- 魔方教程模块（v4 补丁）
-- 用法：Supabase 控制台 → SQL Editor → New query → 整段粘贴 → Run
-- 看到 ✅ 魔方模块已就绪 就成了。可重复执行。
-- ============================================================

-- 1. 教程表（一个"框"= 一条记录）
create table if not exists public.app_cube_tutorials (
  id         uuid        primary key default gen_random_uuid(),
  name       text        not null,
  cube_type  text        not null check (cube_type in ('2', '3', '4', '5')),
  content    text        not null default '',
  pinned     boolean     not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- 已经建过表的话，补上 pinned 字段（重复执行安全）
alter table public.app_cube_tutorials add column if not exists pinned boolean not null default false;

-- 2. 授权表（没有记录 = 无授权）
create table if not exists public.app_cube_perms (
  user_id     uuid        not null references public.app_users(id) on delete cascade,
  tutorial_id uuid        not null references public.app_cube_tutorials(id) on delete cascade,
  created_at  timestamptz not null default now(),
  primary key (user_id, tutorial_id)
);

-- 3. 锁表
alter table public.app_cube_tutorials enable row level security;
alter table public.app_cube_perms      enable row level security;
revoke all on public.app_cube_tutorials from anon, authenticated;
revoke all on public.app_cube_perms      from anon, authenticated;

-- 4. 学生端：我能看哪些教程（带 allowed 标记）
create or replace function public.api_cube_my_tutorials(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u      public.app_users;
  items  jsonb;
  any_ok boolean;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select exists (select 1 from public.app_cube_perms p where p.user_id = u.id) into any_ok;

  select coalesce(jsonb_agg(
           jsonb_build_object(
             'id',         t.id,
             'name',       t.name,
             'cube_type',  t.cube_type,
             'pinned',     t.pinned,
             'allowed',    exists (select 1 from public.app_cube_perms p
                                    where p.user_id = u.id and p.tutorial_id = t.id)
           ) order by t.pinned desc, t.cube_type, t.created_at
         ), '[]'::jsonb)
    into items
    from public.app_cube_tutorials t;

  return jsonb_build_object('ok', true, 'has_any', any_ok, 'items', items);
end;
$$;

-- 5. 学生端：打开某个教程（服务端再校验一次权限）
create or replace function public.api_cube_tutorial_content(p_token text, p_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  t public.app_cube_tutorials;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into t from public.app_cube_tutorials where id = p_id;
  if t.id is null then
    return jsonb_build_object('ok', false, 'error', '这个教程已经不存在了');
  end if;

  if not exists (select 1 from public.app_cube_perms p
                  where p.user_id = u.id and p.tutorial_id = p_id) then
    return jsonb_build_object('ok', false, 'error', '你还没有获得这个教程的授权');
  end if;

  return jsonb_build_object(
    'ok', true,
    'tutorial', jsonb_build_object(
      'id', t.id,
      'name', t.name,
      'cube_type', t.cube_type,
      'content', t.content
    )
  );
end;
$$;

-- 6. 管理端：一次拿全（人 + 教程 + 授权）
create or replace function public.api_admin_cube_overview(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid  uuid;
  us   jsonb;
  ts   jsonb;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(x order by x.display_name nulls last, x.username), '[]'::jsonb) into us
  from (
    select u.id,
           u.username,
           u.display_name,
           coalesce(jsonb_agg(p.tutorial_id) filter (where p.tutorial_id is not null), '[]'::jsonb) as tutorial_ids
      from public.app_users u
      left join public.app_cube_perms p on p.user_id = u.id
     where u.role <> 'admin'
     group by u.id, u.username, u.display_name
  ) x;

  select coalesce(jsonb_agg(
           jsonb_build_object(
             'id', t.id,
             'name', t.name,
             'cube_type', t.cube_type,
             'pinned', t.pinned,
             'content', t.content,
             'created_at', t.created_at
           ) order by t.pinned desc, t.cube_type, t.created_at
         ), '[]'::jsonb)
    into ts
    from public.app_cube_tutorials t;

  return jsonb_build_object('ok', true, 'users', us, 'tutorials', ts);
end;
$$;

-- 7. 管理端：新建 / 编辑教程（p_pinned = 置顶）
drop function if exists public.api_admin_cube_save_tutorial(text, uuid, text, text, text);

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
  if tp not in ('2', '3', '4', '5') then
    return jsonb_build_object('ok', false, 'error', '阶数只能是二阶、三阶、四阶、五阶');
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

-- 8. 管理端：删除教程
create or replace function public.api_admin_cube_delete_tutorial(p_token text, p_id uuid)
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

  delete from public.app_cube_tutorials where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

-- 9. 管理端：给某个同学设置授权（整组覆盖，空数组 = 无授权）
create or replace function public.api_admin_cube_set_perms(
  p_token        text,
  p_user_id      uuid,
  p_tutorial_ids text[]
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid  uuid;
  cnt  int;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if not exists (select 1 from public.app_users where id = p_user_id) then
    return jsonb_build_object('ok', false, 'error', '这个账号不存在');
  end if;

  delete from public.app_cube_perms where user_id = p_user_id;

  insert into public.app_cube_perms (user_id, tutorial_id)
  select p_user_id, t.id
    from public.app_cube_tutorials t
   where t.id = any(coalesce(p_tutorial_ids, '{}')::uuid[])
  on conflict do nothing;

  select count(*) into cnt from public.app_cube_perms where user_id = p_user_id;

  return jsonb_build_object('ok', true, 'count', cnt);
end;
$$;

-- 10. 权限
revoke all on function public.api_cube_my_tutorials(text) from public;
revoke all on function public.api_cube_tutorial_content(text, uuid) from public;
revoke all on function public.api_admin_cube_overview(text) from public;
revoke all on function public.api_admin_cube_save_tutorial(text, uuid, text, text, text, boolean) from public;
revoke all on function public.api_admin_cube_delete_tutorial(text, uuid) from public;
revoke all on function public.api_admin_cube_set_perms(text, uuid, text[]) from public;

grant execute on function public.api_cube_my_tutorials(text) to anon, authenticated;
grant execute on function public.api_cube_tutorial_content(text, uuid) to anon, authenticated;
grant execute on function public.api_admin_cube_overview(text) to anon, authenticated;
grant execute on function public.api_admin_cube_save_tutorial(text, uuid, text, text, text, boolean) to anon, authenticated;
grant execute on function public.api_admin_cube_delete_tutorial(text, uuid) to anon, authenticated;
grant execute on function public.api_admin_cube_set_perms(text, uuid, text[]) to anon, authenticated;

select '✅ 魔方模块已就绪' as result;
