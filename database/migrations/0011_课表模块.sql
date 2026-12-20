-- ============================================================
-- 班级事项 · 课表（v11 补丁）
-- 用法：SQL Editor → 整段粘贴 → Run，看到 ✅ 就成。可重复执行。
-- ============================================================

create table if not exists public.app_timetable (
  id         uuid        primary key default gen_random_uuid(),
  label      text        not null default '',
  cells      jsonb       not null default '[]'::jsonb,
  sort       int         not null default 0,
  created_at timestamptz not null default now()
);

alter table public.app_timetable enable row level security;
revoke all on public.app_timetable from anon, authenticated;

-- 学生端：整张课表
create or replace function public.api_timetable_get(p_token text)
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

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', t.id, 'label', t.label, 'cells', t.cells
         ) order by t.sort, t.created_at), '[]'::jsonb)
    into rows
    from public.app_timetable t;

  return jsonb_build_object('ok', true, 'rows', rows);
end;
$$;

-- 管理端：加一行
create or replace function public.api_admin_timetable_add(p_token text, p_label text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  n     int;
  newid uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(max(sort), 0) + 1 into n from public.app_timetable;

  insert into public.app_timetable (label, cells, sort)
  values (coalesce(nullif(trim(p_label), ''), '第 ' || n || ' 节'), '["","","","",""]'::jsonb, n)
  returning id into newid;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

-- 管理端：保存一行（节次名 + 5 个格子）
create or replace function public.api_admin_timetable_save(
  p_token text,
  p_id    uuid,
  p_label text,
  p_cells jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  v     jsonb;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v := case when jsonb_typeof(coalesce(p_cells, '[]'::jsonb)) = 'array'
            then coalesce(p_cells, '[]'::jsonb) else '[]'::jsonb end;

  if jsonb_array_length(v) > 7 then
    return jsonb_build_object('ok', false, 'error', '一天最多 7 节');
  end if;

  update public.app_timetable
     set label = trim(coalesce(p_label, '')),
         cells = v
   where id = p_id;

  if not found then
    return jsonb_build_object('ok', false, 'error', '这一行已经不存在了');
  end if;

  return jsonb_build_object('ok', true);
end;
$$;

create or replace function public.api_admin_timetable_delete(p_token text, p_id uuid)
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
  delete from public.app_timetable where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

revoke all on function public.api_timetable_get(text) from public;
revoke all on function public.api_admin_timetable_add(text, text) from public;
revoke all on function public.api_admin_timetable_save(text, uuid, text, jsonb) from public;
revoke all on function public.api_admin_timetable_delete(text, uuid) from public;

grant execute on function public.api_timetable_get(text) to anon, authenticated;
grant execute on function public.api_admin_timetable_add(text, text) to anon, authenticated;
grant execute on function public.api_admin_timetable_save(text, uuid, text, jsonb) to anon, authenticated;
grant execute on function public.api_admin_timetable_delete(text, uuid) to anon, authenticated;

select '✅ 班级事项·课表 已就绪' as result;
