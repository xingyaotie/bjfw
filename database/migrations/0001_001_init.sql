-- ============================================================
-- xkyctp · 班级服务平台
-- 数据库初始化 / 升级脚本  v2.0
--
-- 用法：Supabase 控制台 → 左侧 SQL Editor → New query
--       把本文件全部内容粘贴进去 → Run
--
-- 特点：
--   1. 可以重复执行（幂等）：不会重复建表、不会重置密码、不会覆盖已有账号
--   2. 从 v1 升级也用它：会先删掉旧版函数再重建，不会出现“函数重载”
--   3. 所有表都开了 RLS 且不开放任何策略；前端只能通过 api_* 函数读写
--   4. 密码用 bcrypt 哈希，明文永不落库
-- ============================================================

create extension if not exists pgcrypto with schema extensions;

-- ------------------------------------------------------------
-- 〇、清理 v1 遗留的函数（签名变了的必须删，否则会变成重载）
-- ------------------------------------------------------------

drop function if exists public.api_admin_overview(text);
drop function if exists public.api_admin_list_users(text, text, text, text, int, int);
drop function if exists public.api_admin_create_user(text, text, text, text, text, text, text, text);
drop function if exists public.api_admin_update_user(text, uuid, text, text, text, text, text);
drop function if exists public.api_admin_set_status(text, uuid, text);

-- ------------------------------------------------------------
-- 一、数据表
-- ------------------------------------------------------------

-- 1. 用户表（管理员 / 普通用户 / 高级用户 共用一张表，用 role 区分）
create table if not exists public.app_users (
  id            uuid        primary key default gen_random_uuid(),
  username      text        not null unique,          -- 登录名
  password_hash text        not null,
  role          text        not null default 'user' check (role in ('admin', 'user', 'vip')),
  display_name  text,                                  -- 用户名（显示给同学看）
  class_name    text        default '我的班级',
  student_no    text,
  phone         text,
  status        text        not null default 'active' check (status in ('active', 'disabled')),
  login_count   int         not null default 0,
  last_login_at timestamptz,
  login_fail_count int      not null default 0,        -- 连续输错次数
  locked_until  timestamptz,                           -- 锁定到期时间
  created_by    text,
  created_at    timestamptz not null default now()
);

-- v1 → v2 的字段补齐（表已存在时不会重建）
alter table public.app_users add column if not exists login_fail_count int not null default 0;
alter table public.app_users add column if not exists locked_until timestamptz;

-- 2. 登录会话（token → 用户，7 天过期）
create table if not exists public.app_sessions (
  token      text        primary key,
  user_id    uuid        not null references public.app_users(id) on delete cascade,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null
);
create index if not exists app_sessions_user_idx on public.app_sessions (user_id);

-- 3. 班级热点 / 公告
create table if not exists public.app_announcements (
  id         uuid        primary key default gen_random_uuid(),
  title      text        not null,
  content    text        not null,
  pinned     boolean     not null default false,
  author     text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- ------------------------------------------------------------
-- 二、锁表：禁止前端直接读写，只能走 RPC
-- ------------------------------------------------------------

alter table public.app_users         enable row level security;
alter table public.app_sessions      enable row level security;
alter table public.app_announcements enable row level security;

revoke all on public.app_users         from anon, authenticated;
revoke all on public.app_sessions      from anon, authenticated;
revoke all on public.app_announcements from anon, authenticated;

-- ------------------------------------------------------------
-- 三、内部工具函数（不对前端开放）
-- ------------------------------------------------------------

-- 根据 token 取当前有效用户（无则返回 null）
create or replace function public._session_user(p_token text)
returns public.app_users
language sql
security definer
set search_path = public, extensions
stable
as $$
  select u.*
  from public.app_users u
  join public.app_sessions s on s.user_id = u.id
  where s.token = p_token
    and s.expires_at > now()
  limit 1;
$$;

-- 根据 token 取管理员 id（非管理员 / 已停用 / 过期 均返回 null）
create or replace function public._admin_id(p_token text)
returns uuid
language sql
security definer
set search_path = public, extensions
stable
as $$
  select u.id
  from public.app_users u
  join public.app_sessions s on s.user_id = u.id
  where s.token = p_token
    and s.expires_at > now()
    and u.role = 'admin'
    and u.status = 'active'
  limit 1;
$$;

-- 返回给前端的用户资料（不含密码哈希）
create or replace function public._profile_json(u public.app_users)
returns jsonb
language sql
immutable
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
    'last_login_at', u.last_login_at
  );
$$;

revoke all on function public._session_user(text)          from public, anon, authenticated;
revoke all on function public._admin_id(text)              from public, anon, authenticated;
revoke all on function public._profile_json(public.app_users) from public, anon, authenticated;

-- ------------------------------------------------------------
-- 四、连接检测 / 登录 / 会话
-- ------------------------------------------------------------

create or replace function public.api_ping()
returns jsonb
language sql
security definer
set search_path = public, extensions
as $$
  select jsonb_build_object(
    'ok', true,
    'app', 'xbh-class-platform',
    'version', '2.0.0',
    'server_time', now()
  );
$$;

-- 登录：登录名 + 密码 → token + 资料
-- 连续输错 5 次锁定 10 分钟，避免被暴力猜密码
create or replace function public.api_login(p_username text, p_password text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  tok   text;
  fails int;
  wait_min int;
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

  -- 锁已过期：把计数清零，重新给 5 次机会
  if u.locked_until is not null and u.locked_until <= now() then
    update public.app_users
       set login_fail_count = 0, locked_until = null
     where id = u.id;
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

  -- 顺手清理过期会话
  delete from public.app_sessions where expires_at < now();

  tok := encode(extensions.gen_random_bytes(32), 'hex');
  insert into public.app_sessions (token, user_id, expires_at)
  values (tok, u.id, now() + interval '7 days');

  update public.app_users
     set last_login_at   = now(),
         login_count     = login_count + 1,
         login_fail_count = 0,
         locked_until    = null
   where id = u.id;

  return jsonb_build_object(
    'ok', true,
    'token', tok,
    'profile', public._profile_json(u)
  );
end;
$$;

-- 校验 token（刷新页面后自动登录用）
create or replace function public.api_me(p_token text)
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

  if u.status <> 'active' then
    return jsonb_build_object('ok', false, 'error', '这个账号已被停用，请联系管理员');
  end if;

  return jsonb_build_object('ok', true, 'profile', public._profile_json(u));
end;
$$;

-- 退出登录
create or replace function public.api_logout(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  delete from public.app_sessions where token = p_token;
  return jsonb_build_object('ok', true);
end;
$$;

-- 修改自己的密码
create or replace function public.api_change_password(p_token text, p_old_password text, p_new_password text)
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

  if extensions.crypt(p_old_password, u.password_hash) <> u.password_hash then
    return jsonb_build_object('ok', false, 'error', '当前密码不正确');
  end if;

  if length(coalesce(p_new_password, '')) < 6 then
    return jsonb_build_object('ok', false, 'error', '新密码至少 6 位');
  end if;

  update public.app_users
     set password_hash = extensions.crypt(p_new_password, extensions.gen_salt('bf', 10))
   where id = u.id;

  -- 改密后让其他设备上的会话失效，但保留当前这一个
  delete from public.app_sessions
   where user_id = u.id and token <> p_token;

  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 五、管理端：用户管理
-- ------------------------------------------------------------

-- 用户列表（按登录名 / 用户名搜索）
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

  kw := lower(coalesce(trim(p_search), ''));

  select count(*) into total
    from public.app_users
   where kw = ''
      or username like '%' || kw || '%'
      or lower(coalesce(display_name, '')) like '%' || kw || '%';

  select coalesce(jsonb_agg(x order by x.created_at desc), '[]'::jsonb) into rows
  from (
    select id, display_name, username, role, status, last_login_at, created_at
      from public.app_users
     where kw = ''
        or username like '%' || kw || '%'
        or lower(coalesce(display_name, '')) like '%' || kw || '%'
     order by created_at desc
     limit 500
  ) x;

  return jsonb_build_object('ok', true, 'total', total, 'users', rows);
end;
$$;

-- 新增用户（管理端三个输入框：用户名 / 登录名 / 密码）
create or replace function public.api_admin_create_user(
  p_token        text,
  p_display_name text,
  p_username     text,
  p_password     text,
  p_role         text default 'user'
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  uname text;
  dname text;
  me    public.app_users;
  newu  public.app_users;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  dname := trim(coalesce(p_display_name, ''));
  uname := lower(trim(coalesce(p_username, '')));

  if dname = '' then
    return jsonb_build_object('ok', false, 'error', '请填写用户名');
  end if;
  if length(dname) > 20 then
    return jsonb_build_object('ok', false, 'error', '用户名最多 20 个字');
  end if;

  if uname !~ '^[a-z0-9_][a-z0-9_.-]{2,31}$' then
    return jsonb_build_object('ok', false, 'error', '登录名要 3–32 位，只能用小写字母、数字或 _ . -');
  end if;

  if length(coalesce(p_password, '')) < 6 then
    return jsonb_build_object('ok', false, 'error', '密码至少 6 位');
  end if;

  if coalesce(p_role, 'user') not in ('admin', 'user', 'vip') then
    return jsonb_build_object('ok', false, 'error', '角色不合法');
  end if;

  if exists (select 1 from public.app_users where username = uname) then
    return jsonb_build_object('ok', false, 'error', '登录名「' || uname || '」已经有人用了');
  end if;

  select * into me from public.app_users where id = aid;

  insert into public.app_users
    (username, password_hash, role, display_name, class_name, status, created_by)
  values
    (uname,
     extensions.crypt(p_password, extensions.gen_salt('bf', 10)),
     coalesce(p_role, 'user'),
     dname,
     '我的班级',
     'active',
     me.username)
  returning * into newu;

  return jsonb_build_object(
    'ok', true,
    'user', jsonb_build_object(
      'id', newu.id,
      'username', newu.username,
      'display_name', newu.display_name,
      'role', newu.role,
      'created_at', newu.created_at
    )
  );
exception
  when unique_violation then
    return jsonb_build_object('ok', false, 'error', '登录名已存在');
end;
$$;

-- 删除用户
create or replace function public.api_admin_delete_user(p_token text, p_id uuid)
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

  if p_id = aid then
    return jsonb_build_object('ok', false, 'error', '不能删除自己的账号');
  end if;

  select * into target from public.app_users where id = p_id;
  if target.id is null then
    return jsonb_build_object('ok', false, 'error', '这个账号已经不存在了');
  end if;

  if target.role = 'admin'
     and (select count(*) from public.app_users where role = 'admin') <= 1 then
    return jsonb_build_object('ok', false, 'error', '至少要保留一个管理员');
  end if;

  delete from public.app_users where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

-- 重置密码（这一版页面暂时没用到，接口先留着）
create or replace function public.api_admin_reset_password(p_token text, p_id uuid, p_new_password text)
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

  if length(coalesce(p_new_password, '')) < 6 then
    return jsonb_build_object('ok', false, 'error', '新密码至少 6 位');
  end if;

  if not exists (select 1 from public.app_users where id = p_id) then
    return jsonb_build_object('ok', false, 'error', '用户不存在');
  end if;

  update public.app_users
     set password_hash = extensions.crypt(p_new_password, extensions.gen_salt('bf', 10)),
         login_fail_count = 0,
         locked_until = null
   where id = p_id;

  if p_id <> aid then
    delete from public.app_sessions where user_id = p_id;
  end if;

  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 六、班级热点（公告）
-- ------------------------------------------------------------

create or replace function public.api_list_announcements(p_token text)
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
    select id, title, content, pinned, author, created_at, updated_at
      from public.app_announcements
     order by pinned desc, created_at desc
     limit 100
  ) x;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

create or replace function public.api_admin_save_announcement(
  p_token   text,
  p_id      uuid,
  p_title   text,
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
  me    public.app_users;
  newid uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if coalesce(trim(p_title), '') = '' or coalesce(trim(p_content), '') = '' then
    return jsonb_build_object('ok', false, 'error', '标题和正文都不能为空');
  end if;

  select * into me from public.app_users where id = aid;

  if p_id is null then
    insert into public.app_announcements (title, content, pinned, author)
    values (trim(p_title), trim(p_content), coalesce(p_pinned, false), me.display_name)
    returning id into newid;
  else
    update public.app_announcements
       set title = trim(p_title),
           content = trim(p_content),
           pinned = coalesce(p_pinned, false),
           updated_at = now()
     where id = p_id
     returning id into newid;

    if newid is null then
      return jsonb_build_object('ok', false, 'error', '公告不存在');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

create or replace function public.api_admin_delete_announcement(p_token text, p_id uuid)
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

  delete from public.app_announcements where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 七、权限：前端只有这些 RPC 的调用权
-- ------------------------------------------------------------

revoke all on function public.api_ping() from public;
revoke all on function public.api_login(text, text) from public;
revoke all on function public.api_me(text) from public;
revoke all on function public.api_logout(text) from public;
revoke all on function public.api_change_password(text, text, text) from public;
revoke all on function public.api_admin_list_users(text, text) from public;
revoke all on function public.api_admin_create_user(text, text, text, text, text) from public;
revoke all on function public.api_admin_delete_user(text, uuid) from public;
revoke all on function public.api_admin_reset_password(text, uuid, text) from public;
revoke all on function public.api_list_announcements(text) from public;
revoke all on function public.api_admin_save_announcement(text, uuid, text, text, boolean) from public;
revoke all on function public.api_admin_delete_announcement(text, uuid) from public;

grant execute on function public.api_ping()                 to anon, authenticated;
grant execute on function public.api_login(text, text)      to anon, authenticated;
grant execute on function public.api_me(text)               to anon, authenticated;
grant execute on function public.api_logout(text)           to anon, authenticated;
grant execute on function public.api_change_password(text, text, text) to anon, authenticated;
grant execute on function public.api_admin_list_users(text, text) to anon, authenticated;
grant execute on function public.api_admin_create_user(text, text, text, text, text) to anon, authenticated;
grant execute on function public.api_admin_delete_user(text, uuid) to anon, authenticated;
grant execute on function public.api_admin_reset_password(text, uuid, text) to anon, authenticated;
grant execute on function public.api_list_announcements(text) to anon, authenticated;
grant execute on function public.api_admin_save_announcement(text, uuid, text, text, boolean) to anon, authenticated;
grant execute on function public.api_admin_delete_announcement(text, uuid) to anon, authenticated;

-- ------------------------------------------------------------
-- 八、初始数据
-- ------------------------------------------------------------
-- 管理员账号不在迁移文件里写死。
-- 全部迁移执行完后，按 database/create_admin.sql 的提示创建你的管理员账号。

insert into public.app_announcements (title, content, pinned, author)
select '欢迎来到我们班的班级服务平台',
       '这是班级热点，管理员在管理端发布公告后，这里会实时显示。' || chr(10) || chr(10) ||
       '账号由管理员统一发放，忘记密码找管理员重置。',
       true,
       '系统'
where not exists (select 1 from public.app_announcements);

-- 完成
select '✅ 数据库已就绪（v2.0）' as result;
