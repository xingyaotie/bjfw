-- ============================================================
-- v85 · 班级 · 教室座位
-- 用法：Supabase → SQL Editor → 整段粘贴 → Run。可重复执行。
--
-- 数据表 app_classroom（只保存当前这一间教室）：
--   name / code：教室名称、教室编号
--   layout：20×20 的墙、门、桌椅、讲桌位置
--   seats：桌椅 id → 学生姓名（服务端只接受 layout 中存在的桌椅 id）
--
-- 学生端 / 老师端通过 api_classroom_get 只读查看；
-- 只有管理员能调用 api_admin_classroom_* 来创建和编辑。
-- 表本身开启 RLS，且不向浏览器直接开放读写权限。
-- ============================================================

-- ------------------------------------------------------------
-- 一、表
-- ------------------------------------------------------------
create table if not exists public.app_classroom (
  id          smallint primary key default 1 check (id = 1),
  name        text not null check (char_length(name) between 1 and 30),
  code        text not null check (char_length(code) between 1 and 20),
  layout      jsonb not null default
    '{"version":1,"rows":20,"cols":20,"walls":[],"doors":[],"desks":[],"podium":null}'::jsonb,
  seats       jsonb not null default '{}'::jsonb,
  created_by  uuid references public.app_users(id) on delete set null,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);

alter table public.app_classroom enable row level security;
revoke all on table public.app_classroom from public, anon, authenticated;

-- ------------------------------------------------------------
-- 二、内部辅助：空布局 / 布局格式校验
-- ------------------------------------------------------------
create or replace function public._classroom_empty_layout()
returns jsonb
language sql
immutable
set search_path = public, extensions
as $$
  select '{"version":1,"rows":20,"cols":20,"walls":[],"doors":[],"desks":[],"podium":null}'::jsonb;
$$;

revoke all on function public._classroom_empty_layout() from public, anon, authenticated;

-- 返回 null 表示格式合法；否则返回给前端显示的中文错误。
-- 只校验数据结构、坐标范围与格子占用冲突；是否封闭由前端编辑器和保存时一起校验。
create or replace function public._classroom_layout_bad(p_layout jsonb)
returns text
language plpgsql
immutable
set search_path = public, extensions
as $$
declare
  v_kind text;
  v jsonb;
  v_r int;
  v_c int;
  v_i int;
  v_id text;
  v_key text;
  v_used text[] := array[]::text[];
  v_ids text[] := array[]::text[];
begin
  if p_layout is null or jsonb_typeof(p_layout) <> 'object' then
    return '教室布局数据格式不对';
  end if;
  if coalesce(p_layout->>'rows', '') <> '20' or coalesce(p_layout->>'cols', '') <> '20' then
    return '教室必须是 20×20 的格子';
  end if;

  foreach v_kind in array array['walls', 'doors']::text[] loop
    if coalesce(jsonb_typeof(p_layout -> v_kind), '') <> 'array' then
      return '教室布局缺少墙或门的数据';
    end if;
    if jsonb_array_length(p_layout -> v_kind) > 400 then
      return '墙或门的数量太多了';
    end if;
    for v in select value from jsonb_array_elements(p_layout -> v_kind) loop
      if jsonb_typeof(v) <> 'array' or jsonb_array_length(v) <> 2 then
        return '墙或门的坐标格式不对';
      end if;
      if coalesce(jsonb_typeof(v -> 0), '') <> 'number' or coalesce(jsonb_typeof(v -> 1), '') <> 'number' then
        return '墙或门的坐标必须是数字';
      end if;
      v_r := trunc((v ->> 0)::numeric)::int;
      v_c := trunc((v ->> 1)::numeric)::int;
      if (v ->> 0)::numeric <> v_r or (v ->> 1)::numeric <> v_c
         or v_r < 0 or v_r > 19 or v_c < 0 or v_c > 19 then
        return '墙或门超出了 20×20 的范围';
      end if;
      v_key := v_r::text || ',' || v_c::text;
      if v_key = any(v_used) then
        return '同一个格子不能重复放东西';
      end if;
      v_used := array_append(v_used, v_key);
    end loop;
  end loop;

  if coalesce(jsonb_typeof(p_layout -> 'desks'), '') <> 'array' then
    return '教室布局缺少桌椅的数据';
  end if;
  if jsonb_array_length(p_layout -> 'desks') > 400 then
    return '桌椅数量太多了';
  end if;
  for v in select value from jsonb_array_elements(p_layout -> 'desks') loop
    if jsonb_typeof(v) <> 'object' then return '桌椅数据格式不对'; end if;
    v_id := v ->> 'id';
    if v_id is null or v_id = '' or char_length(v_id) > 40 or v_id !~ '^[A-Za-z0-9_-]+$' then
      return '桌椅编号格式不对';
    end if;
    if v_id = any(v_ids) then return '桌椅编号重复了'; end if;
    v_ids := array_append(v_ids, v_id);
    if coalesce(jsonb_typeof(v -> 'r'), '') <> 'number' or coalesce(jsonb_typeof(v -> 'c'), '') <> 'number' then
      return '桌椅坐标必须是数字';
    end if;
    v_r := trunc((v ->> 'r')::numeric)::int;
    v_c := trunc((v ->> 'c')::numeric)::int;
    if (v ->> 'r')::numeric <> v_r or (v ->> 'c')::numeric <> v_c
       or v_r < 0 or v_r > 19 or v_c < 0 or v_c > 19 then
      return '桌椅超出了 20×20 的范围';
    end if;
    v_key := v_r::text || ',' || v_c::text;
    if v_key = any(v_used) then return '同一个格子不能重复放东西'; end if;
    v_used := array_append(v_used, v_key);
  end loop;

  if p_layout -> 'podium' is not null and jsonb_typeof(p_layout -> 'podium') <> 'null' then
    v := p_layout -> 'podium';
    if jsonb_typeof(v) <> 'object' then return '讲桌数据格式不对'; end if;
    if coalesce(jsonb_typeof(v -> 'r'), '') <> 'number' or coalesce(jsonb_typeof(v -> 'c'), '') <> 'number' then
      return '讲桌坐标必须是数字';
    end if;
    v_r := trunc((v ->> 'r')::numeric)::int;
    v_c := trunc((v ->> 'c')::numeric)::int;
    if (v ->> 'r')::numeric <> v_r or (v ->> 'c')::numeric <> v_c
       or v_r < 0 or v_r > 19 or v_c < 0 or v_c > 17 then
      return '讲桌必须占同一排连续的 3 个格子，并且不能超出右边';
    end if;
    for v_i in 0..2 loop
      v_key := v_r::text || ',' || (v_c + v_i)::text;
      if v_key = any(v_used) then return '讲桌所在的位置被占用了，请先空出连续 3 格'; end if;
      v_used := array_append(v_used, v_key);
    end loop;
  end if;

  return null;
end;
$$;

revoke all on function public._classroom_layout_bad(jsonb) from public, anon, authenticated;

-- ------------------------------------------------------------
-- 三、所有登录用户：读取教室（不存在时 exists=false）
-- ------------------------------------------------------------
create or replace function public.api_classroom_get(p_token text)
returns jsonb
language plpgsql
stable
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  c public.app_classroom;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if coalesce(u.status, 'active') <> 'active' then
    return jsonb_build_object('ok', false, 'error', '账号已停用');
  end if;

  select * into c from public.app_classroom where id = 1;
  if not found then
    return jsonb_build_object('ok', true, 'exists', false);
  end if;
  return jsonb_build_object(
    'ok', true,
    'exists', true,
    'room', jsonb_build_object(
      'name', c.name,
      'code', c.code,
      'layout', c.layout,
      'seats', c.seats,
      'updated_at', to_char(c.updated_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
    )
  );
end;
$$;

revoke all on function public.api_classroom_get(text) from public;
grant execute on function public.api_classroom_get(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 四、管理员：创建教室（只能创建一间）
-- ------------------------------------------------------------
create or replace function public.api_admin_classroom_create(
  p_token text,
  p_name text,
  p_code text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid    uuid;
  v_name text := btrim(coalesce(p_name, ''));
  v_code text := btrim(coalesce(p_code, ''));
  c      public.app_classroom;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '只有管理员可以创建教室');
  end if;
  if char_length(v_name) < 1 or char_length(v_name) > 30 then
    return jsonb_build_object('ok', false, 'error', '教室名称要填 1–30 个字');
  end if;
  if char_length(v_code) < 1 or char_length(v_code) > 20 then
    return jsonb_build_object('ok', false, 'error', '教室编号要填 1–20 个字');
  end if;
  if exists (select 1 from public.app_classroom where id = 1) then
    return jsonb_build_object('ok', false, 'error', '教室已经创建过了，可以直接编辑教室');
  end if;

  insert into public.app_classroom (id, name, code, layout, seats, created_by)
  values (1, v_name, v_code, public._classroom_empty_layout(), '{}'::jsonb, aid)
  returning * into c;

  return jsonb_build_object(
    'ok', true,
    'exists', true,
    'room', jsonb_build_object(
      'name', c.name, 'code', c.code, 'layout', c.layout, 'seats', c.seats,
      'updated_at', to_char(c.updated_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
    )
  );
end;
$$;

revoke all on function public.api_admin_classroom_create(text, text, text) from public;
grant execute on function public.api_admin_classroom_create(text, text, text) to anon, authenticated;

-- ------------------------------------------------------------
-- 五、管理员：保存桌椅布局（墙 / 门 / 桌椅 / 讲桌）
--    - 已被移除的桌椅，其名字会同时清除
--    - 保留的桌椅 id 不动，名字不会丢
-- ------------------------------------------------------------
create or replace function public.api_admin_classroom_layout_save(
  p_token text,
  p_layout jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid      uuid;
  c        public.app_classroom;
  v_err    text;
  v_seats  jsonb;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '只有管理员可以编辑桌椅');
  end if;
  select * into c from public.app_classroom where id = 1;
  if not found then
    return jsonb_build_object('ok', false, 'error', '还没有教室，请先创建教室');
  end if;
  if pg_column_size(p_layout) > 200000 then
    return jsonb_build_object('ok', false, 'error', '教室布局数据太大了');
  end if;
  v_err := public._classroom_layout_bad(p_layout);
  if v_err is not null then
    return jsonb_build_object('ok', false, 'error', v_err);
  end if;

  select coalesce(jsonb_object_agg(s.key, s.value), '{}'::jsonb)
    into v_seats
    from jsonb_each_text(coalesce(c.seats, '{}'::jsonb)) as s(key, value)
   where exists (
     select 1 from jsonb_array_elements(p_layout -> 'desks') as d
      where d.value ->> 'id' = s.key
   );

  update public.app_classroom
     set layout = p_layout,
         seats = v_seats,
         updated_at = now()
   where id = 1;

  return jsonb_build_object('ok', true, 'layout', p_layout, 'seats', v_seats);
end;
$$;

revoke all on function public.api_admin_classroom_layout_save(text, jsonb) from public;
grant execute on function public.api_admin_classroom_layout_save(text, jsonb) to anon, authenticated;

-- ------------------------------------------------------------
-- 六、管理员：保存座位名字
--    p_seats: { "桌椅id": "姓名", ... }；空名字会被忽略
-- ------------------------------------------------------------
create or replace function public.api_admin_classroom_seats_save(
  p_token text,
  p_seats jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid     uuid;
  c       public.app_classroom;
  v_key   text;
  v_val   jsonb;
  v_name  text;
  v_clean jsonb := '{}'::jsonb;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '只有管理员可以编辑座位');
  end if;
  select * into c from public.app_classroom where id = 1;
  if not found then
    return jsonb_build_object('ok', false, 'error', '还没有教室，请先创建教室');
  end if;
  if p_seats is null or jsonb_typeof(p_seats) <> 'object' then
    return jsonb_build_object('ok', false, 'error', '座位数据格式不对');
  end if;
  if pg_column_size(p_seats) > 65536 then
    return jsonb_build_object('ok', false, 'error', '座位数据太大了');
  end if;

  for v_key, v_val in select key, value from jsonb_each(p_seats) loop
    if not exists (
      select 1 from jsonb_array_elements(c.layout -> 'desks') as d
       where d.value ->> 'id' = v_key
    ) then
      return jsonb_build_object('ok', false, 'error', '座位已经变化了，请刷新后再试');
    end if;
    if jsonb_typeof(v_val) <> 'string' then
      return jsonb_build_object('ok', false, 'error', '名字格式不对');
    end if;
    v_name := btrim(v_val #>> '{}');
    if char_length(v_name) > 20 then
      return jsonb_build_object('ok', false, 'error', '一个名字最多写 20 个字');
    end if;
    if v_name <> '' then
      v_clean := v_clean || jsonb_build_object(v_key, v_name);
    end if;
  end loop;

  update public.app_classroom
     set seats = v_clean, updated_at = now()
   where id = 1;

  return jsonb_build_object('ok', true, 'seats', v_clean);
end;
$$;

revoke all on function public.api_admin_classroom_seats_save(text, jsonb) from public;
grant execute on function public.api_admin_classroom_seats_save(text, jsonb) to anon, authenticated;

notify pgrst, 'reload schema';

select '✅ v85 教室座位 已就绪' as result;
