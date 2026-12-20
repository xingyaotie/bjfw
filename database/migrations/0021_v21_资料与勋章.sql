-- ============================================================
-- v21：个人资料（性别 / 生日 / 签名）+ 勋章系统
-- 用法：在 v20 之后整段粘贴 → Run。可重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 1. 个人资料字段
-- ------------------------------------------------------------
alter table public.app_users add column if not exists gender         text        not null default '';
alter table public.app_users add column if not exists gender_set_at  timestamptz;
alter table public.app_users add column if not exists birth_year     int;
alter table public.app_users add column if not exists birth_month    int;
alter table public.app_users add column if not exists birth_day      int;
alter table public.app_users add column if not exists birthday_set_at timestamptz;
alter table public.app_users add column if not exists bio            text        not null default '';
alter table public.app_users add column if not exists bio_set_at     timestamptz;

do $$
begin
  if not exists (select 1 from pg_constraint where conname = 'app_users_gender_chk') then
    alter table public.app_users
      add constraint app_users_gender_chk check (gender in ('', 'male', 'female'));
  end if;
end $$;

-- 资料字段一并带在登录资料里
create or replace function public._profile_json(u public.app_users)
returns jsonb
language sql
stable
as $$
  select jsonb_build_object(
    'id',            u.id,
    'username',      u.username,
    'role',          u.role,
    'display_name',  u.display_name,
    'class_name',    u.class_name,
    'student_no',    u.student_no,
    'phone',         u.phone,
    'status',        u.status,
    'last_login_at', u.last_login_at,
    'theme',         u.theme,
    'snow_bg',       u.snow_bg,
    'member_plan_id',   u.member_plan_id,
    'member_plan_name', (select p.name from public.app_member_plans p where p.id = u.member_plan_id),
    'gender',        u.gender,
    'gender_set_at', u.gender_set_at,
    'birth_year',    u.birth_year,
    'birth_month',   u.birth_month,
    'birth_day',     u.birth_day,
    'birthday_set_at', u.birthday_set_at,
    'bio',           u.bio,
    'bio_set_at',    u.bio_set_at
  );
$$;

-- ------------------------------------------------------------
-- 2. 资料修改（各字段独立保存，带冷却）
-- ------------------------------------------------------------
create or replace function public.api_profile_set_gender(p_token text, p_gender text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  g    text;
  wait_days int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  g := coalesce(trim(p_gender), '');
  if g not in ('', 'male', 'female') then
    return jsonb_build_object('ok', false, 'error', '性别只能选男或女');
  end if;

  if u.gender_set_at is not null and g <> u.gender
     and now() < u.gender_set_at + interval '30 days' then
    wait_days := ceil(extract(epoch from (u.gender_set_at + interval '30 days' - now())) / 86400)::int;
    return jsonb_build_object('ok', false, 'error', '性别 30 天只能改一次，还要等 ' || greatest(1, wait_days) || ' 天');
  end if;

  update public.app_users
     set gender = g, gender_set_at = now()
   where id = u.id;

  return jsonb_build_object('ok', true);
end;
$$;

create or replace function public.api_profile_set_birthday(
  p_token text,
  p_year  int,
  p_month int,
  p_day   int
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  y     int := p_year;
  m     int := nullif(p_month, 0);
  d     int := nullif(p_day, 0);
  wait_days int;
  only_add  boolean;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if y is null then
    -- 年份都不填 = 清空生日，这时月/日也必须为空
    if m is not null or d is not null then
      return jsonb_build_object('ok', false, 'error', '年份不填时，月份和日期也要一起不填');
    end if;
  elsif y < 2012 or y > extract(year from (now() at time zone 'Asia/Shanghai'))::int then
    return jsonb_build_object('ok', false, 'error', '出生年份要在 2012 到今年之间');
  end if;
  if m is not null and (m < 1 or m > 12) then
    return jsonb_build_object('ok', false, 'error', '月份要在 1 到 12 之间');
  end if;
  if d is not null and (d < 1 or d > 31) then
    return jsonb_build_object('ok', false, 'error', '日期要在 1 到 31 之间');
  end if;
  if m is null and d is not null then
    return jsonb_build_object('ok', false, 'error', '要先填月份才能填日期');
  end if;

  -- 只补月 / 补日（原来没填的）随时可以，不受 180 天限制
  only_add := (u.birth_month is null and m is not null)
           or (u.birth_day is null and d is not null);

  if not only_add
     and u.birthday_set_at is not null
     and now() < u.birthday_set_at + interval '180 days' then
    wait_days := ceil(extract(epoch from (u.birthday_set_at + interval '180 days' - now())) / 86400)::int;
    return jsonb_build_object('ok', false, 'error', '出生日期 180 天才能改一次，还要等 ' || greatest(1, wait_days) || ' 天（只补月份/日期不受限）');
  end if;

  update public.app_users
     set birth_year = y,
         birth_month = m,
         birth_day = d,
         birthday_set_at = now()
   where id = u.id;

  return jsonb_build_object('ok', true);
end;
$$;

create or replace function public.api_profile_set_bio(p_token text, p_bio text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  b    text;
  wait_days int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  b := trim(coalesce(p_bio, ''));
  if length(b) > 60 then
    return jsonb_build_object('ok', false, 'error', '个性签名最多 60 个字');
  end if;

  if u.bio_set_at is not null and b <> u.bio
     and now() < u.bio_set_at + interval '30 days' then
    wait_days := ceil(extract(epoch from (u.bio_set_at + interval '30 days' - now())) / 86400)::int;
    return jsonb_build_object('ok', false, 'error', '个性签名 30 天只能改一次，还要等 ' || greatest(1, wait_days) || ' 天');
  end if;

  update public.app_users
     set bio = b, bio_set_at = now()
   where id = u.id;

  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 3. 勋章表
--    once  ：一次性，管理端手动授予 / 撤销
--    tiered：分阶级，按分数自动升级，每级有独立名字和门槛
-- ------------------------------------------------------------
create table if not exists public.app_medals (
  id          uuid        primary key default gen_random_uuid(),
  name        text        not null,
  kind        text        not null check (kind in ('once', 'tiered')),
  requirement text        not null default '',
  sort        int         not null default 100,
  created_at  timestamptz not null default now()
);

create table if not exists public.app_medal_levels (
  id          uuid primary key default gen_random_uuid(),
  medal_id    uuid not null references public.app_medals(id) on delete cascade,
  level       int  not null,
  name        text not null,
  threshold   int  not null default 0,
  requirement text not null default '',
  unique (medal_id, level)
);
create index if not exists app_medal_levels_medal_idx on public.app_medal_levels (medal_id, level);

create table if not exists public.app_medal_users (
  user_id  uuid not null references public.app_users(id) on delete cascade,
  medal_id uuid not null references public.app_medals(id) on delete cascade,
  score    int  not null default 0,
  awarded  boolean not null default false,
  primary key (user_id, medal_id)
);

alter table public.app_medals       enable row level security;
alter table public.app_medal_levels enable row level security;
alter table public.app_medal_users  enable row level security;
revoke all on public.app_medals       from anon, authenticated;
revoke all on public.app_medal_levels from anon, authenticated;
revoke all on public.app_medal_users  from anon, authenticated;

-- ------------------------------------------------------------
-- 4. 资料（含勋章）查询：自己看 / 论坛看别人 / 管理端看
-- ------------------------------------------------------------
create or replace function public._medals_of(p_user uuid)
returns jsonb
language sql
security definer
set search_path = public, extensions
stable
as $$
  select coalesce(jsonb_agg(m order by m->>'sort_order', m->>'name'), '[]'::jsonb)
  from (
    select jsonb_build_object(
      'id', md.id,
      'name', md.name,
      'kind', md.kind,
      'requirement', md.requirement,
      'sort_order', md.sort,
      'awarded', case when md.kind = 'once'
                      then coalesce(mu.awarded, false)
                      else coalesce((
                        select max(l.level) from public.app_medal_levels l
                         where l.medal_id = md.id and l.threshold <= coalesce(mu.score, 0)
                      ), 0) > 0
                 end,
      'level', case when md.kind = 'once' then null
                    else coalesce((
                      select max(l.level) from public.app_medal_levels l
                       where l.medal_id = md.id and l.threshold <= coalesce(mu.score, 0)
                    ), 0)
               end,
      'score', coalesce(mu.score, 0),
      'levels', coalesce((
        select jsonb_agg(jsonb_build_object(
                 'level', l.level,
                 'name', l.name,
                 'threshold', l.threshold,
                 'requirement', l.requirement
               ) order by l.level)
          from public.app_medal_levels l where l.medal_id = md.id
      ), '[]'::jsonb)
    ) as m
    from public.app_medals md
    left join public.app_medal_users mu on mu.medal_id = md.id and mu.user_id = p_user
  ) x;
$$;

create or replace function public.api_user_profile(p_token text, p_user_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  me public.app_users;
  u  public.app_users;
begin
  me := public._session_user(p_token);
  if me.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into u from public.app_users where id = p_user_id;
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '这个人已经不存在了');
  end if;

  return jsonb_build_object(
    'ok', true,
    'user', jsonb_build_object(
      'id', u.id,
      'name', coalesce(u.display_name, u.username),
      'username', u.username,
      'role', u.role,
      'is_vip', u.role = 'vip',
      'member_plan_name', (select p.name from public.app_member_plans p where p.id = u.member_plan_id),
      'gender', u.gender,
      'birth_year', u.birth_year,
      'birth_month', u.birth_month,
      'birth_day', u.birth_day,
      'bio', u.bio,
      'is_me', u.id = me.id
    ),
    'medals', public._medals_of(u.id)
  );
end;
$$;

-- 管理端看用户（额外带封禁等信息，便于同一处展示）
create or replace function public.api_admin_user_profile(p_token text, p_user_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
  r   jsonb;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  r := public.api_user_profile(p_token, p_user_id);
  return r;
end;
$$;

-- ------------------------------------------------------------
-- 5. 勋章：管理端
-- ------------------------------------------------------------
create or replace function public.api_admin_medals(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid  uuid;
  rows jsonb;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', m.id,
           'name', m.name,
           'kind', m.kind,
           'requirement', m.requirement,
           'sort', m.sort,
           'levels', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'level', l.level, 'name', l.name,
                      'threshold', l.threshold, 'requirement', l.requirement
                    ) order by l.level)
               from public.app_medal_levels l where l.medal_id = m.id
           ), '[]'::jsonb)
         ) order by m.sort, m.name), '[]'::jsonb)
    into rows
    from public.app_medals m;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

create or replace function public.api_admin_medal_save(
  p_token       text,
  p_id          uuid,
  p_name        text,
  p_kind        text,
  p_requirement text,
  p_levels      jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid  uuid;
  nm   text;
  kd   text;
  mid  uuid;
  lv   jsonb;
  n    int;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  nm := trim(coalesce(p_name, ''));
  kd := trim(coalesce(p_kind, 'once'));
  if nm = '' then
    return jsonb_build_object('ok', false, 'error', '请填写勋章名称');
  end if;
  if length(nm) > 20 then
    return jsonb_build_object('ok', false, 'error', '勋章名称最多 20 个字');
  end if;
  if kd not in ('once', 'tiered') then
    return jsonb_build_object('ok', false, 'error', '类型只能是 一次 或 分阶级');
  end if;

  if kd = 'tiered' then
    n := coalesce(jsonb_array_length(p_levels), 0);
    if n < 1 then
      return jsonb_build_object('ok', false, 'error', '分阶级勋章至少要设置一级');
    end if;
    for lv in select * from jsonb_array_elements(p_levels) loop
      if coalesce(trim(lv->>'name'), '') = '' then
        return jsonb_build_object('ok', false, 'error', '每一级都要填名字');
      end if;
      if coalesce((lv->>'threshold')::int, -1) < 0 then
        return jsonb_build_object('ok', false, 'error', '每一级的分数不能是负数');
      end if;
    end loop;
  end if;

  if p_id is null then
    insert into public.app_medals (name, kind, requirement, sort)
    values (left(nm, 20), kd, coalesce(p_requirement, ''), 100)
    returning id into mid;
  else
    update public.app_medals
       set name = left(nm, 20), kind = kd, requirement = coalesce(p_requirement, '')
     where id = p_id
     returning id into mid;
    if mid is null then
      return jsonb_build_object('ok', false, 'error', '这个勋章已经不存在了');
    end if;
    delete from public.app_medal_levels where medal_id = mid;
  end if;

  if kd = 'tiered' then
    for lv in select * from jsonb_array_elements(p_levels) loop
      insert into public.app_medal_levels (medal_id, level, name, threshold, requirement)
      values (mid,
              (lv->>'level')::int,
              left(lv->>'name', 20),
              (lv->>'threshold')::int,
              coalesce(lv->>'requirement', ''));
    end loop;
  end if;

  return jsonb_build_object('ok', true, 'id', mid);
end;
$$;

create or replace function public.api_admin_medal_delete(p_token text, p_id uuid)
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
  delete from public.app_medals where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

-- 一次性勋章：授予 / 撤销
create or replace function public.api_admin_medal_toggle(p_token text, p_user_id uuid, p_medal_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid  uuid;
  v_kind text;
  cur  boolean;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select m.kind into v_kind from public.app_medals m where m.id = p_medal_id;
  if v_kind is null then
    return jsonb_build_object('ok', false, 'error', '这个勋章已经不存在了');
  end if;
  if v_kind <> 'once' then
    return jsonb_build_object('ok', false, 'error', '这个勋章是分阶级的，请用加减分');
  end if;

  select awarded into cur from public.app_medal_users
   where user_id = p_user_id and medal_id = p_medal_id;
  cur := not coalesce(cur, false);

  insert into public.app_medal_users (user_id, medal_id, awarded)
  values (p_user_id, p_medal_id, cur)
  on conflict (user_id, medal_id) do update set awarded = excluded.awarded;

  return jsonb_build_object('ok', true, 'awarded', cur);
end;
$$;

-- 分级勋章：加分 / 减分（减到阈值以下会自动掉级）
create or replace function public.api_admin_medal_score(
  p_token    text,
  p_user_id  uuid,
  p_medal_id uuid,
  p_delta    int
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  v_kind text;
  now_score int;
  lvl   int;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select m.kind into v_kind from public.app_medals m where m.id = p_medal_id;
  if v_kind is null then
    return jsonb_build_object('ok', false, 'error', '这个勋章已经不存在了');
  end if;
  if v_kind <> 'tiered' then
    return jsonb_build_object('ok', false, 'error', '这个勋章是一次性的，请直接授予/撤销');
  end if;

  select score into now_score from public.app_medal_users
   where user_id = p_user_id and medal_id = p_medal_id;
  now_score := greatest(0, coalesce(now_score, 0) + coalesce(p_delta, 0));

  insert into public.app_medal_users (user_id, medal_id, score)
  values (p_user_id, p_medal_id, now_score)
  on conflict (user_id, medal_id) do update set score = excluded.score;

  select coalesce(max(l.level), 0) into lvl
    from public.app_medal_levels l
   where l.medal_id = p_medal_id and l.threshold <= now_score;

  return jsonb_build_object('ok', true, 'score', now_score, 'level', lvl);
end;
$$;


-- ------------------------------------------------------------
-- 7. 论坛列表补上作者 id（点名字能打开对方主页）
-- ------------------------------------------------------------
create or replace function public.api_forum_list(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  rows jsonb;
  lim  int;
  used int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', p.id,
           'body', p.body,
           'user_id', p.user_id,
           'author', coalesce(au.display_name, au.username),
           'author_role', au.role,
           'is_mine', p.user_id = u.id,
           'created_at', to_char(p.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI'),
           'reply_count', (select count(*) from public.app_forum_replies r where r.post_id = p.id),
           'readers', coalesce((
             select jsonb_agg(coalesce(ru.display_name, ru.username) order by rd.created_at)
               from public.app_forum_reads rd
               join public.app_users ru on ru.id = rd.user_id
              where rd.post_id = p.id and ru.role <> 'admin'
           ), '[]'::jsonb)
         ) order by p.created_at desc), '[]'::jsonb)
    into rows
    from public.app_forum_posts p
    join public.app_users au on au.id = p.user_id;

  lim := case when u.role = 'vip' then 5 else 3 end;
  select count(*) into used
    from public.app_forum_posts
   where user_id = u.id
     and (created_at at time zone 'Asia/Shanghai')::date
         = (now() at time zone 'Asia/Shanghai')::date;

  return jsonb_build_object(
    'ok', true,
    'items', rows,
    'my_today', used,
    'my_limit', lim,
    'muted', public._mute_msg(u.id)
  );
end;
$$;

create or replace function public.api_forum_replies(p_token text, p_post_id uuid)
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
           'id', r.id,
           'body', r.body,
           'user_id', r.user_id,
           'author', coalesce(au.display_name, au.username),
           'author_role', au.role,
           'is_mine', r.user_id = u.id,
           'created_at', to_char(r.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
         ) order by r.created_at), '[]'::jsonb)
    into rows
    from public.app_forum_replies r
    join public.app_users au on au.id = r.user_id
   where r.post_id = p_post_id;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

revoke all on function public.api_forum_list(text) from public;
revoke all on function public.api_forum_replies(text, uuid) from public;
grant execute on function public.api_forum_list(text) to anon, authenticated;
grant execute on function public.api_forum_replies(text, uuid) to anon, authenticated;

-- ------------------------------------------------------------
-- 6. 权限
-- ------------------------------------------------------------
do $$
declare
  f text;
begin
  foreach f in array array[
    'api_profile_set_gender(text,text)',
    'api_profile_set_birthday(text,int,int,int)',
    'api_profile_set_bio(text,text)',
    'api_user_profile(text,uuid)',
    'api_admin_user_profile(text,uuid)',
    'api_admin_medals(text)',
    'api_admin_medal_save(text,uuid,text,text,text,jsonb)',
    'api_admin_medal_delete(text,uuid)',
    'api_admin_medal_toggle(text,uuid,uuid)',
    'api_admin_medal_score(text,uuid,uuid,int)',
    '_medals_of(uuid)'
  ] loop
    execute format('revoke all on function public.%s from public', f);
    execute format('grant execute on function public.%s to anon, authenticated', f);
  end loop;
end $$;

revoke all on function public._medals_of(uuid) from anon, authenticated;

select '✅ v21 个人资料 + 勋章系统 已就绪' as result;
