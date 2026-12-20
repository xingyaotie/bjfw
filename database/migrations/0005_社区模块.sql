-- ============================================================
-- 封号 / 身份 / 站内信 / 反馈（v6 补丁）
-- 用法：Supabase 控制台 → SQL Editor → New query → 整段粘贴 → Run
-- 看到 ✅ 社区模块已就绪 就成了。可重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 1. 封禁表（一人一条记录，until 为空 = 永久）
-- ------------------------------------------------------------
create table if not exists public.app_bans (
  user_id    uuid        primary key references public.app_users(id) on delete cascade,
  until      timestamptz,
  reason     text,
  created_at timestamptz not null default now(),
  created_by text
);

-- ------------------------------------------------------------
-- 2. 站内信
-- ------------------------------------------------------------
create table if not exists public.app_mails (
  id          uuid        primary key default gen_random_uuid(),
  subject     text,
  body        text        not null,
  allow_reply boolean     not null default false,
  to_all      boolean     not null default true,
  created_by  text,
  created_at  timestamptz not null default now()
);

create table if not exists public.app_mail_targets (
  mail_id uuid not null references public.app_mails(id) on delete cascade,
  user_id uuid not null references public.app_users(id) on delete cascade,
  primary key (mail_id, user_id)
);

create table if not exists public.app_mail_replies (
  id         uuid        primary key default gen_random_uuid(),
  mail_id    uuid        not null references public.app_mails(id) on delete cascade,
  user_id    uuid        not null references public.app_users(id) on delete cascade,
  body       text        not null,
  created_at timestamptz not null default now()
);

-- ------------------------------------------------------------
-- 3. 反馈（论坛式）
-- ------------------------------------------------------------
create table if not exists public.app_feedback (
  id          uuid        primary key default gen_random_uuid(),
  user_id     uuid        not null references public.app_users(id) on delete cascade,
  body        text        not null,
  status      text        not null default 'new' check (status in ('new', 'doing', 'done')),
  allow_reply boolean     not null default true,
  created_at  timestamptz not null default now()
);

create table if not exists public.app_feedback_replies (
  id          uuid        primary key default gen_random_uuid(),
  feedback_id uuid        not null references public.app_feedback(id) on delete cascade,
  user_id     uuid        not null references public.app_users(id) on delete cascade,
  body        text        not null,
  created_at  timestamptz not null default now()
);

-- 锁表
alter table public.app_bans            enable row level security;
alter table public.app_mails           enable row level security;
alter table public.app_mail_targets    enable row level security;
alter table public.app_mail_replies    enable row level security;
alter table public.app_feedback        enable row level security;
alter table public.app_feedback_replies enable row level security;

revoke all on public.app_bans             from anon, authenticated;
revoke all on public.app_mails            from anon, authenticated;
revoke all on public.app_mail_targets     from anon, authenticated;
revoke all on public.app_mail_replies     from anon, authenticated;
revoke all on public.app_feedback         from anon, authenticated;
revoke all on public.app_feedback_replies from anon, authenticated;

-- ------------------------------------------------------------
-- 4. 登录改造：封禁优先，其次平台状态
-- ------------------------------------------------------------
create or replace function public.api_login(p_username text, p_password text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  b     public.app_bans;
  tok   text;
  fails int;
  wait_min int;
  st    text;
begin
  if coalesce(trim(p_username), '') = '' or coalesce(p_password, '') = '' then
    return jsonb_build_object('ok', false, 'error', '请输入登录名和密码');
  end if;

  select * into u from public.app_users where username = lower(trim(p_username));

  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录名或密码不正确');
  end if;

  if u.locked_until is not null and u.locked_until > now() then
    wait_min := greatest(1, ceil(extract(epoch from (u.locked_until - now())) / 60)::int);
    return jsonb_build_object('ok', false, 'error', '密码错误次数过多，请 ' || wait_min || ' 分钟后再试');
  end if;

  if u.locked_until is not null and u.locked_until <= now() then
    update public.app_users set login_fail_count = 0, locked_until = null where id = u.id;
    u.login_fail_count := 0;
    u.locked_until := null;
  end if;

  if extensions.crypt(p_password, u.password_hash) <> u.password_hash then
    fails := coalesce(u.login_fail_count, 0) + 1;
    update public.app_users
       set login_fail_count = fails,
           locked_until = case when fails >= 5 then now() + interval '10 minutes' else null end
     where id = u.id;

    return jsonb_build_object(
      'ok', false,
      'error', case when fails >= 5
                    then '密码输错 5 次，账号已锁定 10 分钟'
                    else '登录名或密码不正确（还可以试 ' || greatest(0, 5 - fails) || ' 次）' end
    );
  end if;

  if u.status <> 'active' then
    return jsonb_build_object('ok', false, 'error', '这个账号已被停用，请联系管理员');
  end if;

  -- 封禁：清掉过期的，再看有没有有效的
  delete from public.app_bans where until is not null and until <= now();

  select * into b from public.app_bans where user_id = u.id;
  if b.user_id is not null then
    return jsonb_build_object(
      'ok', false,
      'banned', true,
      'error', '账号已被封禁',
      'until', b.until,
      'reason', coalesce(b.reason, '')
    );
  end if;

  -- 平台状态：更新 / 停服 期间，非管理员一律不让进
  if u.role <> 'admin' then
    st := coalesce(public._setting('platform_status'), 'run');
    if st = 'update' then
      return jsonb_build_object('ok', false, 'error', '系统正在更新中，暂时无法登录');
    end if;
    if st = 'down' then
      return jsonb_build_object('ok', false, 'error', '系统已停服，暂时无法登录');
    end if;
  end if;

  delete from public.app_sessions where expires_at < now();

  tok := encode(extensions.gen_random_bytes(32), 'hex');
  insert into public.app_sessions (token, user_id, expires_at)
  values (tok, u.id, now() + interval '7 days');

  update public.app_users
     set last_login_at    = now(),
         login_count      = login_count + 1,
         login_fail_count = 0,
         locked_until     = null
   where id = u.id;

  return jsonb_build_object('ok', true, 'token', tok, 'profile', public._profile_json(u));
end;
$$;

-- ------------------------------------------------------------
-- 5. 用户列表（带封禁信息）——覆盖旧版本
-- ------------------------------------------------------------
create or replace function public.api_admin_list_users(
  p_token  text,
  p_search text default ''
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  kw    text;
  rows  jsonb;
  total int;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  delete from public.app_bans where until is not null and until <= now();

  kw := lower(coalesce(trim(p_search), ''));

  select count(*) into total
    from public.app_users
   where kw = ''
      or username like '%' || kw || '%'
      or lower(coalesce(display_name, '')) like '%' || kw || '%';

  select coalesce(jsonb_agg(x order by x.created_at desc), '[]'::jsonb) into rows
  from (
    select u.id, u.display_name, u.username, u.role, u.status,
           u.last_login_at, u.created_at,
           (b.user_id is not null) as banned,
           b.until as banned_until, b.reason as ban_reason
      from public.app_users u
      left join public.app_bans b on b.user_id = u.id
     where kw = ''
        or u.username like '%' || kw || '%'
        or lower(coalesce(u.display_name, '')) like '%' || kw || '%'
     order by u.created_at desc
     limit 500
  ) x;

  return jsonb_build_object('ok', true, 'total', total, 'users', rows);
end;
$$;

-- ------------------------------------------------------------
-- 6. 封号 / 解封
-- ------------------------------------------------------------
create or replace function public.api_admin_ban_users(
  p_token   text,
  p_user_ids text[],
  p_minutes  int,          -- null = 永久
  p_reason   text default ''
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  me    public.app_users;
  uid   uuid;
  until_ts timestamptz;
  cnt   int := 0;
  ids   uuid[];
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  ids := coalesce(p_user_ids, '{}')::uuid[];
  if array_length(ids, 1) is null then
    return jsonb_build_object('ok', false, 'error', '请先选择要封禁的账号');
  end if;

  if p_minutes is not null and p_minutes < 60 then
    return jsonb_build_object('ok', false, 'error', '封禁时长最少 1 小时');
  end if;

  until_ts := case when p_minutes is null then null else now() + (p_minutes || ' minutes')::interval end;

  select * into me from public.app_users where id = aid;

  foreach uid in array ids loop
    if uid = aid then
      continue;   -- 不能封自己
    end if;
    if not exists (select 1 from public.app_users where id = uid) then
      continue;
    end if;

    insert into public.app_bans (user_id, until, reason, created_by)
    values (uid, until_ts, nullif(trim(coalesce(p_reason, '')), ''), me.username)
    on conflict (user_id) do update
      set until = excluded.until,
          reason = excluded.reason,
          created_at = now(),
          created_by = excluded.created_by;

    delete from public.app_sessions where user_id = uid;
    cnt := cnt + 1;
  end loop;

  return jsonb_build_object('ok', true, 'count', cnt);
end;
$$;

create or replace function public.api_admin_unban(p_token text, p_user_ids text[])
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
  ids uuid[];
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  ids := coalesce(p_user_ids, '{}')::uuid[];
  delete from public.app_bans where user_id = any(ids);
  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 7. 身份
-- ------------------------------------------------------------
create or replace function public.api_admin_set_role(p_token text, p_id uuid, p_role text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid    uuid;
  target public.app_users;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if coalesce(p_role, '') not in ('admin', 'user', 'vip') then
    return jsonb_build_object('ok', false, 'error', '身份只能是普通 / 高级 / 管理员');
  end if;

  select * into target from public.app_users where id = p_id;
  if target.id is null then
    return jsonb_build_object('ok', false, 'error', '账号不存在');
  end if;

  if target.role = 'admin' and p_role <> 'admin'
     and (select count(*) from public.app_users where role = 'admin' and status = 'active') <= 1 then
    return jsonb_build_object('ok', false, 'error', '至少要保留一个管理员');
  end if;

  update public.app_users set role = p_role where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 8. 站内信
-- ------------------------------------------------------------
create or replace function public.api_admin_send_mail(
  p_token       text,
  p_to_all      boolean,
  p_user_ids    text[],
  p_subject     text,
  p_body        text,
  p_allow_reply boolean default false
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  me    public.app_users;
  mid   uuid;
  ids   uuid[];
  uid   uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if coalesce(trim(p_body), '') = '' then
    return jsonb_build_object('ok', false, 'error', '内容不能为空');
  end if;
  if length(p_body) > 2000 then
    return jsonb_build_object('ok', false, 'error', '内容太长了，最多 2000 字');
  end if;

  ids := coalesce(p_user_ids, '{}')::uuid[];
  if not coalesce(p_to_all, true) and array_length(ids, 1) is null then
    return jsonb_build_object('ok', false, 'error', '请选择收件人');
  end if;

  select * into me from public.app_users where id = aid;

  insert into public.app_mails (subject, body, allow_reply, to_all, created_by)
  values (nullif(trim(coalesce(p_subject, '')), ''), trim(p_body), coalesce(p_allow_reply, false),
          coalesce(p_to_all, true), coalesce(me.display_name, me.username))
  returning id into mid;

  if not coalesce(p_to_all, true) then
    foreach uid in array ids loop
      insert into public.app_mail_targets (mail_id, user_id)
      select mid, u.id from public.app_users u where u.id = uid
      on conflict do nothing;
    end loop;
  end if;

  return jsonb_build_object('ok', true, 'id', mid);
end;
$$;

create or replace function public.api_list_mails(p_token text)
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
    select m.id, m.subject, m.body, m.allow_reply, m.created_by, m.created_at,
           (select count(*) from public.app_mail_replies r where r.mail_id = m.id) as reply_count
      from public.app_mails m
     where m.to_all
        or exists (select 1 from public.app_mail_targets t where t.mail_id = m.id and t.user_id = u.id)
     order by m.created_at desc
     limit 100
  ) x;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

create or replace function public.api_mail_detail(p_token text, p_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  m    public.app_mails;
  reps jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into m from public.app_mails where id = p_id;
  if m.id is null then
    return jsonb_build_object('ok', false, 'error', '这封信不存在');
  end if;

  if not m.to_all
     and not exists (select 1 from public.app_mail_targets t where t.mail_id = m.id and t.user_id = u.id)
     and u.role <> 'admin' then
    return jsonb_build_object('ok', false, 'error', '这封信不是发给你的');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', r.id,
           'body', r.body,
           'created_at', r.created_at,
           'name', coalesce(au.display_name, au.username)
         ) order by r.created_at), '[]'::jsonb)
    into reps
    from public.app_mail_replies r
    join public.app_users au on au.id = r.user_id
   where r.mail_id = m.id;

  return jsonb_build_object(
    'ok', true,
    'mail', jsonb_build_object(
      'id', m.id, 'subject', m.subject, 'body', m.body,
      'allow_reply', m.allow_reply, 'created_by', m.created_by, 'created_at', m.created_at
    ),
    'replies', reps
  );
end;
$$;

create or replace function public.api_reply_mail(p_token text, p_id uuid, p_body text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  m public.app_mails;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into m from public.app_mails where id = p_id;
  if m.id is null then
    return jsonb_build_object('ok', false, 'error', '这封信不存在');
  end if;

  if not m.allow_reply then
    return jsonb_build_object('ok', false, 'error', '这封信不允许回复');
  end if;

  if coalesce(trim(p_body), '') = '' then
    return jsonb_build_object('ok', false, 'error', '回复内容不能为空');
  end if;
  if length(p_body) > 1000 then
    return jsonb_build_object('ok', false, 'error', '回复太长了');
  end if;

  insert into public.app_mail_replies (mail_id, user_id, body)
  values (m.id, u.id, trim(p_body));

  return jsonb_build_object('ok', true);
end;
$$;

-- 管理端：我发出去的信 + 回复数
create or replace function public.api_admin_mail_list(p_token text)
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

  select coalesce(jsonb_agg(x order by x.created_at desc), '[]'::jsonb) into rows
  from (
    select m.id, m.subject, m.body, m.allow_reply, m.to_all, m.created_by, m.created_at,
           (select count(*) from public.app_mail_replies r where r.mail_id = m.id) as reply_count
      from public.app_mails m
     order by m.created_at desc
     limit 100
  ) x;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

create or replace function public.api_admin_delete_mail(p_token text, p_id uuid)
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
  delete from public.app_mails where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 9. 反馈
-- ------------------------------------------------------------
create or replace function public.api_feedback_list(p_token text, p_status text default 'all')
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  st   text;
  rows jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  st := coalesce(nullif(trim(p_status), ''), 'all');

  select coalesce(jsonb_agg(x order by x.created_at desc), '[]'::jsonb) into rows
  from (
    select f.id, f.body, f.status, f.allow_reply, f.created_at,
           coalesce(au.display_name, au.username) as author,
           au.role as author_role,
           (select count(*) from public.app_feedback_replies r where r.feedback_id = f.id) as reply_count
      from public.app_feedback f
      join public.app_users au on au.id = f.user_id
     where st = 'all' or f.status = st
     order by f.created_at desc
     limit 200
  ) x;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

create or replace function public.api_feedback_add(p_token text, p_body text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  body  text;
  today int;
  rid   uuid;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  body := trim(coalesce(p_body, ''));
  if body = '' then
    return jsonb_build_object('ok', false, 'error', '反馈内容不能为空');
  end if;
  if length(body) > 500 then
    return jsonb_build_object('ok', false, 'error', '反馈最多 500 字');
  end if;

  select count(*) into today
    from public.app_feedback
   where user_id = u.id
     and created_at >= (date_trunc('day', now() at time zone 'Asia/Shanghai') at time zone 'Asia/Shanghai');

  if today >= 3 then
    return jsonb_build_object('ok', false, 'error', '今天已经发了 3 条反馈，明天再来吧');
  end if;

  insert into public.app_feedback (user_id, body) values (u.id, body) returning id into rid;
  return jsonb_build_object('ok', true, 'id', rid);
end;
$$;

create or replace function public.api_feedback_detail(p_token text, p_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  f    public.app_feedback;
  reps jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into f from public.app_feedback where id = p_id;
  if f.id is null then
    return jsonb_build_object('ok', false, 'error', '这条反馈已经不存在了');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', r.id,
           'body', r.body,
           'created_at', r.created_at,
           'name', coalesce(au.display_name, au.username),
           'role', au.role
         ) order by r.created_at), '[]'::jsonb)
    into reps
    from public.app_feedback_replies r
    join public.app_users au on au.id = r.user_id
   where r.feedback_id = f.id;

  return jsonb_build_object(
    'ok', true,
    'feedback', jsonb_build_object(
      'id', f.id, 'body', f.body, 'status', f.status,
      'allow_reply', f.allow_reply, 'created_at', f.created_at,
      'author', (select coalesce(display_name, username) from public.app_users where id = f.user_id),
      'is_admin', u.role = 'admin'
    ),
    'replies', reps
  );
end;
$$;

create or replace function public.api_feedback_reply(p_token text, p_id uuid, p_body text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  f public.app_feedback;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into f from public.app_feedback where id = p_id;
  if f.id is null then
    return jsonb_build_object('ok', false, 'error', '这条反馈已经不存在了');
  end if;

  if not f.allow_reply and u.role <> 'admin' then
    return jsonb_build_object('ok', false, 'error', '这条反馈已关闭回复');
  end if;

  if coalesce(trim(p_body), '') = '' then
    return jsonb_build_object('ok', false, 'error', '回复内容不能为空');
  end if;
  if length(p_body) > 500 then
    return jsonb_build_object('ok', false, 'error', '回复最多 500 字');
  end if;

  insert into public.app_feedback_replies (feedback_id, user_id, body)
  values (f.id, u.id, trim(p_body));

  return jsonb_build_object('ok', true);
end;
$$;

create or replace function public.api_admin_feedback_update(
  p_token       text,
  p_id          uuid,
  p_status      text,
  p_allow_reply boolean
)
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

  if coalesce(p_status, '') not in ('new', 'doing', 'done') then
    return jsonb_build_object('ok', false, 'error', '状态只能是 新 / 处理中 / 已解决');
  end if;

  update public.app_feedback
     set status = p_status,
         allow_reply = coalesce(p_allow_reply, allow_reply)
   where id = p_id;

  return jsonb_build_object('ok', true);
end;
$$;

create or replace function public.api_admin_feedback_delete(p_token text, p_id uuid)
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
  delete from public.app_feedback where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 9. 魔方：阶数放开到「高阶 / 全阶」
--    注意：v12 之后类别改成 app_cube_types 表，这里不再写死取值范围，
--    只把老的 CHECK 约束拆掉；否则重跑本文件会把自定义类别重新卡死。
-- ------------------------------------------------------------
do $$
begin
  if exists (select 1 from information_schema.tables
              where table_schema = 'public' and table_name = 'app_cube_tutorials') then
    execute 'alter table public.app_cube_tutorials drop constraint if exists app_cube_tutorials_cube_type_check';
  end if;
end $$;

drop function if exists public.api_admin_cube_save_tutorial(text, uuid, text, text, text, boolean);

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
  -- 类别改成由 app_cube_types 表决定（v12 之后可自定义）
  if tp = '' or not exists (select 1 from public.app_cube_types c where c.code = tp) then
    return jsonb_build_object('ok', false, 'error', '这个魔方类别不存在了，刷新一下再试');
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

-- ------------------------------------------------------------
-- 10. 权限
-- ------------------------------------------------------------
revoke all on function public.api_admin_ban_users(text, text[], int, text) from public;
revoke all on function public.api_admin_unban(text, text[]) from public;
revoke all on function public.api_admin_set_role(text, uuid, text) from public;
revoke all on function public.api_admin_send_mail(text, boolean, text[], text, text, boolean) from public;
revoke all on function public.api_list_mails(text) from public;
revoke all on function public.api_mail_detail(text, uuid) from public;
revoke all on function public.api_reply_mail(text, uuid, text) from public;
revoke all on function public.api_admin_mail_list(text) from public;
revoke all on function public.api_admin_delete_mail(text, uuid) from public;
revoke all on function public.api_feedback_list(text, text) from public;
revoke all on function public.api_feedback_add(text, text) from public;
revoke all on function public.api_feedback_detail(text, uuid) from public;
revoke all on function public.api_feedback_reply(text, uuid, text) from public;
revoke all on function public.api_admin_feedback_update(text, uuid, text, boolean) from public;
revoke all on function public.api_admin_feedback_delete(text, uuid) from public;
revoke all on function public.api_admin_cube_save_tutorial(text, uuid, text, text, text, boolean) from public;

grant execute on function public.api_admin_ban_users(text, text[], int, text) to anon, authenticated;
grant execute on function public.api_admin_unban(text, text[]) to anon, authenticated;
grant execute on function public.api_admin_set_role(text, uuid, text) to anon, authenticated;
grant execute on function public.api_admin_send_mail(text, boolean, text[], text, text, boolean) to anon, authenticated;
grant execute on function public.api_list_mails(text) to anon, authenticated;
grant execute on function public.api_mail_detail(text, uuid) to anon, authenticated;
grant execute on function public.api_reply_mail(text, uuid, text) to anon, authenticated;
grant execute on function public.api_admin_mail_list(text) to anon, authenticated;
grant execute on function public.api_admin_delete_mail(text, uuid) to anon, authenticated;
grant execute on function public.api_feedback_list(text, text) to anon, authenticated;
grant execute on function public.api_feedback_add(text, text) to anon, authenticated;
grant execute on function public.api_feedback_detail(text, uuid) to anon, authenticated;
grant execute on function public.api_feedback_reply(text, uuid, text) to anon, authenticated;
grant execute on function public.api_admin_feedback_update(text, uuid, text, boolean) to anon, authenticated;
grant execute on function public.api_admin_feedback_delete(text, uuid) to anon, authenticated;
grant execute on function public.api_admin_cube_save_tutorial(text, uuid, text, text, text, boolean) to anon, authenticated;

grant execute on function public.api_login(text, text) to anon, authenticated;
grant execute on function public.api_admin_list_users(text, text) to anon, authenticated;

select '✅ 社区模块已就绪' as result;
