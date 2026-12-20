-- ============================================================
-- v87 · 班级 · 教室座位：允许同学调整 + 提交申请 + 管理员同意 / 拒绝
-- 用法：Supabase → SQL Editor → 整段粘贴 → Run。可重复执行。
--
-- 1) app_classroom.allow_student_edit：管理员是否允许同学提交调整方案（默认关）
-- 2) app_classroom_request：同学提交的调整方案（同一同学只保留一份待处理申请）
-- 3) 只有管理员能开关「允许同学调整」、查看申请、同意或拒绝；
--    所有登录用户可以在开启时提交自己的方案，并看到自己的最新申请状态。
-- ============================================================

alter table public.app_classroom
  add column if not exists allow_student_edit boolean not null default false;

create table if not exists public.app_classroom_request (
  id            uuid primary key default gen_random_uuid(),
  requested_by  uuid not null references public.app_users(id) on delete cascade,
  seats         jsonb not null default '{}'::jsonb,
  status        text not null default 'pending' check (status in ('pending', 'approved', 'rejected')),
  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now(),
  reviewed_by   uuid references public.app_users(id) on delete set null,
  reviewed_at   timestamptz
);

create index if not exists app_classroom_request_status_idx
  on public.app_classroom_request(status, created_at);
drop index if exists public.app_classroom_request_one_pending;
create unique index if not exists app_classroom_request_one_per_user
  on public.app_classroom_request(requested_by);

alter table public.app_classroom_request enable row level security;
revoke all on table public.app_classroom_request from public, anon, authenticated;

-- ------------------------------------------------------------
-- 内部辅助：按当前教室布局清理 / 校验一个 seats 映射
-- 返回 {ok:false,error} 或 {ok:true,seats}。
-- ------------------------------------------------------------
create or replace function public._classroom_clean_seats(p_layout jsonb, p_seats jsonb)
returns jsonb
language plpgsql
immutable
set search_path = public, extensions
as $$
declare
  v_key   text;
  v_val   jsonb;
  v_name  text;
  v_clean jsonb := '{}'::jsonb;
begin
  if p_seats is null or jsonb_typeof(p_seats) <> 'object' then
    return jsonb_build_object('ok', false, 'error', '座位数据格式不对');
  end if;
  if pg_column_size(p_seats) > 65536 then
    return jsonb_build_object('ok', false, 'error', '座位数据太大了');
  end if;

  for v_key, v_val in select key, value from jsonb_each(p_seats) loop
    if not exists (
      select 1 from jsonb_array_elements(coalesce(p_layout -> 'desks', '[]'::jsonb)) as d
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

  return jsonb_build_object('ok', true, 'seats', v_clean);
end;
$$;

revoke all on function public._classroom_clean_seats(jsonb, jsonb) from public, anon, authenticated;

-- ------------------------------------------------------------
-- 所有登录用户：读取教室（增加 allow_student_edit 与自己的最新申请状态）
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
      'allow_student_edit', coalesce(c.allow_student_edit, false),
      'updated_at', to_char(c.updated_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
    ),
    'my_request', (
      select jsonb_build_object(
        'id', r.id,
        'status', r.status,
        'created_at', to_char(r.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI'),
        'reviewed_at', case when r.reviewed_at is null then null
                            else to_char(r.reviewed_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI') end
      )
      from public.app_classroom_request r
      where r.requested_by = u.id
      order by r.created_at desc
      limit 1
    )
  );
end;
$$;

revoke all on function public.api_classroom_get(text) from public;
grant execute on function public.api_classroom_get(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 管理员：允许 / 关闭同学调整
-- ------------------------------------------------------------
create or replace function public.api_admin_classroom_allow_student(
  p_token text,
  p_allow boolean
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
  v_allow boolean := coalesce(p_allow, false);
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '只有管理员可以设置同学调整');
  end if;
  if not exists (select 1 from public.app_classroom where id = 1) then
    return jsonb_build_object('ok', false, 'error', '还没有教室，请先创建教室');
  end if;

  update public.app_classroom
     set allow_student_edit = v_allow
   where id = 1;

  return jsonb_build_object('ok', true, 'allow_student_edit', v_allow);
end;
$$;

revoke all on function public.api_admin_classroom_allow_student(text, boolean) from public;
grant execute on function public.api_admin_classroom_allow_student(text, boolean) to anon, authenticated;

-- ------------------------------------------------------------
-- 登录用户：提交 / 更新自己的调整方案（需管理员已开启；同一用户只保留一份待处理）
-- ------------------------------------------------------------
create or replace function public.api_classroom_request_submit(
  p_token text,
  p_seats jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u       public.app_users;
  c       public.app_classroom;
  v_clean jsonb;
  req     public.app_classroom_request;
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
    return jsonb_build_object('ok', false, 'error', '还没有教室，不能提交调整');
  end if;
  if not coalesce(c.allow_student_edit, false) then
    return jsonb_build_object('ok', false, 'error', '老师还没有开启「允许同学调整」');
  end if;

  v_clean := public._classroom_clean_seats(c.layout, p_seats);
  if not coalesce((v_clean ->> 'ok')::boolean, false) then
    return v_clean;
  end if;

  insert into public.app_classroom_request (requested_by, seats, status, created_at, updated_at)
  values (u.id, v_clean -> 'seats', 'pending', now(), now())
  on conflict (requested_by)
  do update set seats = excluded.seats, status = 'pending',
                created_at = now(), updated_at = now(),
                reviewed_by = null, reviewed_at = null
  returning * into req;

  return jsonb_build_object(
    'ok', true,
    'request', jsonb_build_object(
      'id', req.id,
      'status', req.status,
      'created_at', to_char(req.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
    )
  );
end;
$$;

revoke all on function public.api_classroom_request_submit(text, jsonb) from public;
grant execute on function public.api_classroom_request_submit(text, jsonb) to anon, authenticated;

-- ------------------------------------------------------------
-- 管理员：查看所有待处理的同学调整申请
-- ------------------------------------------------------------
create or replace function public.api_admin_classroom_requests(p_token text)
returns jsonb
language plpgsql
stable
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '只有管理员可以查看同学调整申请');
  end if;

  return jsonb_build_object(
    'ok', true,
    'items', coalesce((
      select jsonb_agg(
        jsonb_build_object(
          'id', r.id,
          'requested_by', r.requested_by,
          'requested_by_name', coalesce(nullif(btrim(u.display_name), ''), u.username, '同学'),
          'requested_by_username', u.username,
          'seats', r.seats,
          'created_at', to_char(r.created_at at time zone 'Asia/Shanghai', 'MM-DD HH24:MI')
        )
        order by r.created_at
      )
      from public.app_classroom_request r
      join public.app_users u on u.id = r.requested_by
      where r.status = 'pending'
    ), '[]'::jsonb)
  );
end;
$$;

revoke all on function public.api_admin_classroom_requests(text) from public;
grant execute on function public.api_admin_classroom_requests(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 管理员：同意 / 拒绝一份申请
--   - 同意：按当前布局再校验一次，替换 app_classroom.seats
--   - 拒绝：只改申请状态，不动座位
-- ------------------------------------------------------------
create or replace function public.api_admin_classroom_request_decide(
  p_token text,
  p_request_id uuid,
  p_approve boolean
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid     uuid;
  req     public.app_classroom_request;
  c       public.app_classroom;
  v_clean jsonb;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '只有管理员可以处理同学调整申请');
  end if;

  select * into req from public.app_classroom_request where id = p_request_id for update;
  if not found then
    return jsonb_build_object('ok', false, 'error', '这份申请不存在或已经被删除');
  end if;
  if req.status <> 'pending' then
    return jsonb_build_object('ok', false, 'error', '这份申请已经处理过了，请刷新后再试');
  end if;

  if coalesce(p_approve, false) then
    select * into c from public.app_classroom where id = 1;
    if not found then
      return jsonb_build_object('ok', false, 'error', '还没有教室，不能应用调整');
    end if;
    v_clean := public._classroom_clean_seats(c.layout, req.seats);
    if not coalesce((v_clean ->> 'ok')::boolean, false) then
      return jsonb_build_object('ok', false, 'error', '这份申请里的座位和当前教室不一致，不能直接同意；请拒绝后让同学重新提交。');
    end if;

    update public.app_classroom_request
       set status = 'approved', seats = v_clean -> 'seats', reviewed_by = aid, reviewed_at = now(), updated_at = now()
     where id = req.id;
    update public.app_classroom
       set seats = v_clean -> 'seats', updated_at = now()
     where id = 1;

    return jsonb_build_object('ok', true, 'approved', true, 'seats', v_clean -> 'seats');
  else
    update public.app_classroom_request
       set status = 'rejected', reviewed_by = aid, reviewed_at = now(), updated_at = now()
     where id = req.id;
    return jsonb_build_object('ok', true, 'approved', false);
  end if;
end;
$$;

revoke all on function public.api_admin_classroom_request_decide(text, uuid, boolean) from public;
grant execute on function public.api_admin_classroom_request_decide(text, uuid, boolean) to anon, authenticated;

notify pgrst, 'reload schema';

select '✅ v87 同学调整申请 已就绪' as result;
