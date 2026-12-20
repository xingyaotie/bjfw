-- ============================================================
-- v32：排行榜 + 分页面的运行状态
-- ------------------------------------------------------------
--   1) 排行榜（总名称 / 小字 / 计量单位 / 计量说明 / 分数）
--   2) 搜索、班级热点、论坛、排行榜、更多 各自的「运行 / 更新 / 停运」
-- 可重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 1. 排行榜
-- ------------------------------------------------------------
create table if not exists public.app_rank_boards (
  id         uuid primary key default gen_random_uuid(),
  name       text not null,
  sub        text,
  unit       text,
  unit_desc  text,
  sort       int not null default 0,
  created_by uuid references public.app_users(id) on delete set null,
  created_at timestamptz not null default now()
);

create table if not exists public.app_rank_scores (
  board_id   uuid not null references public.app_rank_boards(id) on delete cascade,
  user_id    uuid not null references public.app_users(id) on delete cascade,
  score      int not null default 0,
  updated_at timestamptz not null default now(),
  primary key (board_id, user_id)
);

alter table public.app_rank_boards enable row level security;
alter table public.app_rank_scores enable row level security;
revoke all on public.app_rank_boards from anon, authenticated;
revoke all on public.app_rank_scores from anon, authenticated;

-- 列表
create or replace function public.api_rank_boards(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  return jsonb_build_object('ok', true, 'items', coalesce((
    select jsonb_agg(jsonb_build_object(
             'id', b.id,
             'name', b.name,
             'sub', b.sub,
             'unit', b.unit,
             'unit_desc', b.unit_desc,
             'people', (select count(*) from public.app_rank_scores s
                         where s.board_id = b.id and s.score <> 0),
             'my_score', coalesce((select s.score from public.app_rank_scores s
                                    where s.board_id = b.id and s.user_id = u.id), 0)
           ) order by b.sort, b.created_at)
      from public.app_rank_boards b
  ), '[]'::jsonb));
end;
$$;

-- 单个排行榜：谁的分数高谁在前；我给自己的分一起带回来
create or replace function public.api_rank_board(p_token text, p_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  b    public.app_rank_boards;
  rows jsonb;
  mine int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into b from public.app_rank_boards where id = p_id;
  if b.id is null then
    return jsonb_build_object('ok', false, 'error', '这个排行榜已经不存在了');
  end if;

  select coalesce((select s.score from public.app_rank_scores s
                    where s.board_id = p_id and s.user_id = u.id), 0)
    into mine;

  select coalesce(jsonb_agg(t.x order by t.sort_key desc, t.nm), '[]'::jsonb)
    into rows
    from (
      select jsonb_build_object(
               'user_id', s.user_id,
               'name', coalesce(a.display_name, a.username),
               'score', s.score,
               'is_me', (s.user_id = u.id),
               'is_vip', (a.role = 'vip')
             ) as x,
             s.score as sort_key,
             coalesce(a.display_name, a.username) as nm
        from public.app_rank_scores s
        join public.app_users a on a.id = s.user_id
       where s.board_id = p_id and s.score <> 0 and a.status = 'active'
    ) t;

  return jsonb_build_object(
    'ok', true,
    'board', jsonb_build_object('id', b.id, 'name', b.name, 'sub', b.sub,
                                'unit', b.unit, 'unit_desc', b.unit_desc),
    'rows', rows,
    'my_score', mine
  );
end;
$$;

-- 管理端：看所有人（含 0 分），方便找人加分
create or replace function public.api_admin_rank_members(p_token text, p_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
  b   public.app_rank_boards;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into b from public.app_rank_boards where id = p_id;
  if b.id is null then
    return jsonb_build_object('ok', false, 'error', '这个排行榜已经不存在了');
  end if;

  return jsonb_build_object(
    'ok', true,
    'board', jsonb_build_object('id', b.id, 'name', b.name, 'sub', b.sub,
                                'unit', b.unit, 'unit_desc', b.unit_desc),
    'items', coalesce((
      select jsonb_agg(jsonb_build_object(
               'id', a.id,
               'name', coalesce(a.display_name, a.username),
               'username', a.username,
               'score', coalesce((select s.score from public.app_rank_scores s
                                   where s.board_id = p_id and s.user_id = a.id), 0)
             ) order by coalesce((select s.score from public.app_rank_scores s
                                   where s.board_id = p_id and s.user_id = a.id), 0) desc,
                        coalesce(a.display_name, a.username))
        from public.app_users a
       where a.status = 'active'
    ), '[]'::jsonb)
  );
end;
$$;

-- 管理端：新建 / 编辑排行榜
create or replace function public.api_admin_rank_save(
  p_token text, p_id uuid, p_name text, p_sub text, p_unit text, p_unit_desc text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  nm    text;
  newid uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  nm := trim(coalesce(p_name, ''));
  if nm = '' then
    return jsonb_build_object('ok', false, 'error', '请填写排行榜名称');
  end if;
  if length(nm) > 30 then
    return jsonb_build_object('ok', false, 'error', '名称最多 30 个字');
  end if;

  if p_id is null then
    insert into public.app_rank_boards (name, sub, unit, unit_desc, sort, created_by)
    values (nm, nullif(trim(coalesce(p_sub, '')), ''), nullif(trim(coalesce(p_unit, '')), ''),
            nullif(trim(coalesce(p_unit_desc, '')), ''),
            coalesce((select max(sort) from public.app_rank_boards), 0) + 10, aid)
    returning id into newid;
  else
    update public.app_rank_boards
       set name = nm,
           sub = nullif(trim(coalesce(p_sub, '')), ''),
           unit = nullif(trim(coalesce(p_unit, '')), ''),
           unit_desc = nullif(trim(coalesce(p_unit_desc, '')), '')
     where id = p_id
     returning id into newid;
    if newid is null then
      return jsonb_build_object('ok', false, 'error', '这个排行榜已经不存在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

create or replace function public.api_admin_rank_delete(p_token text, p_id uuid)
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

  delete from public.app_rank_boards where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

-- 管理端：加减分（可正可负）
create or replace function public.api_admin_rank_add(
  p_token text, p_id uuid, p_user_id uuid, p_delta int
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
  cur int;
  nw  int;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if not exists (select 1 from public.app_rank_boards where id = p_id) then
    return jsonb_build_object('ok', false, 'error', '这个排行榜已经不存在了');
  end if;
  if not exists (select 1 from public.app_users where id = p_user_id) then
    return jsonb_build_object('ok', false, 'error', '找不到这个用户');
  end if;

  select coalesce((select score from public.app_rank_scores
                    where board_id = p_id and user_id = p_user_id), 0) into cur;
  nw := cur + coalesce(p_delta, 0);

  insert into public.app_rank_scores (board_id, user_id, score, updated_at)
  values (p_id, p_user_id, nw, now())
  on conflict (board_id, user_id) do update
    set score = excluded.score, updated_at = now();

  return jsonb_build_object('ok', true, 'score', nw);
end;
$$;

revoke all on function public.api_rank_boards(text) from public;
revoke all on function public.api_rank_board(text, uuid) from public;
revoke all on function public.api_admin_rank_members(text, uuid) from public;
revoke all on function public.api_admin_rank_save(text, uuid, text, text, text, text) from public;
revoke all on function public.api_admin_rank_delete(text, uuid) from public;
revoke all on function public.api_admin_rank_add(text, uuid, uuid, int) from public;

grant execute on function public.api_rank_boards(text) to anon, authenticated;
grant execute on function public.api_rank_board(text, uuid) to anon, authenticated;
grant execute on function public.api_admin_rank_members(text, uuid) to anon, authenticated;
grant execute on function public.api_admin_rank_save(text, uuid, text, text, text, text) to anon, authenticated;
grant execute on function public.api_admin_rank_delete(text, uuid) to anon, authenticated;
grant execute on function public.api_admin_rank_add(text, uuid, uuid, int) to anon, authenticated;

-- ------------------------------------------------------------
-- 2. 保存设置：多认几个分页面状态
-- ------------------------------------------------------------
create or replace function public.api_admin_save_setting(p_token text, p_key text, p_value text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
  k   text;
  v   text;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  k := trim(coalesce(p_key, ''));
  v := coalesce(p_value, '');

  if k not in ('login_notice', 'login_popup', 'home_notice', 'platform_status',
               'version', 'sponsors', 'changelog', 'appreciation',
               'ad_price', 'ad_content', 'ad_force', 'ad_seconds',
               'ad2_content', 'ad2_seconds', 'ad2_on', 'ad2_mode',
               'status_search', 'status_class', 'status_forum', 'status_rank', 'status_more') then
    return jsonb_build_object('ok', false, 'error', '不认识的设置项：' || k);
  end if;

  if k like 'status_%' or k = 'platform_status' then
    if v not in ('run', 'update', 'down') then
      return jsonb_build_object('ok', false, 'error', '状态只能是 run / update / down');
    end if;
  end if;

  insert into public.app_settings (key, value)
  values (k, v)
  on conflict (key) do update set value = excluded.value;

  return jsonb_build_object('ok', true);
end;
$$;

revoke all on function public.api_admin_save_setting(text, text, text) from public;
grant execute on function public.api_admin_save_setting(text, text, text) to anon, authenticated;

-- ------------------------------------------------------------
-- 3. 启动信息：把五个分页面状态带给前端
-- ------------------------------------------------------------
create or replace function public.api_get_boot_info()
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_guard text;
begin
  v_guard := public._guard_ok('boot');
  if v_guard is not null then
    return jsonb_build_object('ok', false, 'error', v_guard);
  end if;

  return (
    select jsonb_build_object(
        'ok', true,
        'status',       coalesce((select value from public.app_settings where key = 'platform_status'), 'run'),
        'status_search', coalesce((select value from public.app_settings where key = 'status_search'), 'run'),
        'status_class',  coalesce((select value from public.app_settings where key = 'status_class'), 'run'),
        'status_forum',  coalesce((select value from public.app_settings where key = 'status_forum'), 'run'),
        'status_rank',   coalesce((select value from public.app_settings where key = 'status_rank'), 'run'),
        'status_more',   coalesce((select value from public.app_settings where key = 'status_more'), 'run'),
        'login_notice', coalesce((select value from public.app_settings where key = 'login_notice'), ''),
        'login_popup',  coalesce((select value from public.app_settings where key = 'login_popup'), ''),
        'home_notice',  coalesce((select value from public.app_settings where key = 'home_notice'), ''),
        'version',      coalesce((select value from public.app_settings where key = 'version'), ''),
        'sponsors',     coalesce((select value from public.app_settings where key = 'sponsors'), ''),
        'changelog',    coalesce((select value from public.app_settings where key = 'changelog'), ''),
        'appreciation', coalesce((select value from public.app_settings where key = 'appreciation'), ''),
        'ad_price',     coalesce((select value from public.app_settings where key = 'ad_price'), ''),
        'ad_content',   coalesce((select value from public.app_settings where key = 'ad_content'), ''),
        'ad_force',     coalesce((select value from public.app_settings where key = 'ad_force'), '1'),
        'ad_seconds',   coalesce((select value from public.app_settings where key = 'ad_seconds'), '5'),
        'ad2_content',  coalesce((select value from public.app_settings where key = 'ad2_content'), ''),
        'ad2_seconds',  coalesce((select value from public.app_settings where key = 'ad2_seconds'), '5'),
        'ad2_on',       coalesce((select value from public.app_settings where key = 'ad2_on'), '1'),
        'ad2_mode',     coalesce((select value from public.app_settings where key = 'ad2_mode'), 'always')
      )
  );
end;
$$;
