-- ============================================================
-- xkyctp 班级服务平台 · 数据库安装总脚本
-- 适用于全新的 Supabase 项目：SQL Editor -> New query -> 整段粘贴 -> Run
-- 顺序来自 migrations/ 下的编号文件；如需逐段阅读，可运行单个迁移。
-- 重要：迁移中不包含任何默认管理员密码，安装完成后请用 database/create_admin.sql 创建管理员。
-- ============================================================

-- ==================== [0001] 001_init.sql ====================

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


-- ==================== [0002] 作业模块.sql ====================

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


-- ==================== [0003] 魔方模块.sql ====================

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


-- ==================== [0004] 平台模块.sql ====================

-- ============================================================
-- 公告 / 平台状态 / 版本 / 赞助商（v5 补丁）
-- 用法：Supabase 控制台 → SQL Editor → New query → 整段粘贴 → Run
-- 看到 ✅ 平台模块已就绪 就成了。可重复执行。
-- ============================================================

-- 1. 设置表（键值对）
create table if not exists public.app_settings (
  key        text        primary key,
  value      text        not null default '',
  updated_at timestamptz not null default now()
);

alter table public.app_settings enable row level security;
revoke all on public.app_settings from anon, authenticated;

-- 2. 内部取值函数（不对外）
create or replace function public._setting(p_key text)
returns text
language sql
security definer
set search_path = public, extensions
stable
as $$
  select value from public.app_settings where key = p_key;
$$;

revoke all on function public._setting(text) from public, anon, authenticated;

-- 3. 登录前就能拿的公开信息（没有敏感数据）
create or replace function public.api_get_boot_info()
returns jsonb
language sql
security definer
set search_path = public, extensions
stable
as $$
  select jsonb_build_object(
    'ok', true,
    'status',       coalesce((select value from public.app_settings where key = 'platform_status'), 'run'),
    'login_notice', coalesce((select value from public.app_settings where key = 'login_notice'), ''),
    'login_popup',  coalesce((select value from public.app_settings where key = 'login_popup'), ''),
    'home_notice',  coalesce((select value from public.app_settings where key = 'home_notice'), ''),
    'version',      coalesce((select value from public.app_settings where key = 'version'), ''),
    'sponsors',     coalesce((select value from public.app_settings where key = 'sponsors'), '')
  );
$$;

-- 4. 管理端保存设置
create or replace function public.api_admin_save_setting(p_token text, p_key text, p_value text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid    uuid;
  k      text;
  v      text;
  maxlen int;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  k := trim(coalesce(p_key, ''));
  v := coalesce(p_value, '');

  if k not in ('login_notice', 'login_popup', 'home_notice', 'platform_status', 'version', 'sponsors') then
    return jsonb_build_object('ok', false, 'error', '不认识的设置项：' || k);
  end if;

  if k = 'platform_status' then
    v := trim(v);
    if v not in ('run', 'update', 'down') then
      return jsonb_build_object('ok', false, 'error', '状态只能是 run / update / down');
    end if;
  end if;

  maxlen := case when k = 'sponsors' then 2000 else 500 end;

  if length(v) > maxlen then
    return jsonb_build_object('ok', false, 'error', '内容太长了');
  end if;

  insert into public.app_settings (key, value, updated_at)
  values (k, v, now())
  on conflict (key) do update set value = excluded.value, updated_at = now();

  return jsonb_build_object('ok', true);
end;
$$;

-- 5. 登录改造：更新 / 停服 时只有管理员能进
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

-- 6. 权限
revoke all on function public.api_get_boot_info() from public;
revoke all on function public.api_admin_save_setting(text, text, text) from public;

grant execute on function public.api_get_boot_info() to anon, authenticated;
grant execute on function public.api_admin_save_setting(text, text, text) to anon, authenticated;
grant execute on function public.api_login(text, text) to anon, authenticated;

select '✅ 平台模块已就绪' as result;


-- ==================== [0005] 社区模块.sql ====================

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


-- ==================== [0006] 调试模块.sql ====================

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


-- ==================== [0007] 付费与更多.sql ====================

-- ============================================================
-- 付费分支 / 更新日志 / 赞赏 / 更多设置（v8 补丁）
-- 用法：SQL Editor → 整段粘贴 → Run，看到 ✅ 就成。可重复执行。
-- ============================================================

-- 1. 分支加「收费」和「价格档位」
alter table public.app_cube_debug_branches add column if not exists paid  boolean not null default false;
alter table public.app_cube_debug_branches add column if not exists tiers jsonb   not null default '[]'::jsonb;

-- 2. 付费申请
create table if not exists public.app_pay_requests (
  id           uuid        primary key default gen_random_uuid(),
  user_id      uuid        not null references public.app_users(id) on delete cascade,
  branch_id    uuid        references public.app_cube_debug_branches(id) on delete set null,
  project_name text,
  branch_name  text,
  tier_name    text,
  price        numeric(10, 2) not null default 0,
  status       text        not null default 'new' check (status in ('new', 'done')),
  note         text,
  allow_reply  boolean     not null default false,
  created_at   timestamptz not null default now(),
  handled_at   timestamptz,
  handled_by   text
);

alter table public.app_pay_requests enable row level security;
revoke all on public.app_pay_requests from anon, authenticated;

-- 3. 分支保存（多两个参数：是否收费 + 价格档位）
drop function if exists public.api_admin_debug_branch_save(text, uuid, uuid, text, text);

create or replace function public.api_admin_debug_branch_save(
  p_token    text,
  p_id       uuid,
  p_debug_id uuid,
  p_name     text,
  p_content  text,
  p_paid     boolean default false,
  p_tiers    jsonb default '[]'::jsonb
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
  v_tiers jsonb;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  nm := trim(coalesce(p_name, ''));
  body := coalesce(p_content, '');
  v_tiers := case when jsonb_typeof(coalesce(p_tiers, '[]'::jsonb)) = 'array' then coalesce(p_tiers, '[]'::jsonb) else '[]'::jsonb end;

  if nm = '' then
    return jsonb_build_object('ok', false, 'error', '分支名称不能为空');
  end if;
  if length(nm) > 60 then
    return jsonb_build_object('ok', false, 'error', '分支名称最多 60 个字');
  end if;
  if length(body) > 20000 then
    return jsonb_build_object('ok', false, 'error', '内容太长了');
  end if;
  if jsonb_array_length(v_tiers) > 10 then
    return jsonb_build_object('ok', false, 'error', '价格最多填 10 个');
  end if;

  if p_id is null then
    if p_debug_id is null or not exists (select 1 from public.app_cube_debug where id = p_debug_id) then
      return jsonb_build_object('ok', false, 'error', '总名称不存在');
    end if;

    insert into public.app_cube_debug_branches (debug_id, name, content, paid, tiers)
    values (p_debug_id, nm, body, coalesce(p_paid, false), v_tiers)
    returning id into newid;
  else
    update public.app_cube_debug_branches
       set name = nm,
           content = body,
           paid = coalesce(p_paid, false),
           tiers = v_tiers,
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

-- 4. 分支详情带上收费信息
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
           'content', b.content,
           'paid', b.paid,
           'tiers', b.tiers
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

-- 5. 学生：下单（只是记录 + 提示，不走真实支付）
create or replace function public.api_pay_request_add(
  p_token     text,
  p_branch_id uuid,
  p_tier_name text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  b     public.app_cube_debug_branches;
  d     public.app_cube_debug;
  tier  jsonb;
  price numeric(10, 2);
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into b from public.app_cube_debug_branches where id = p_branch_id;
  if b.id is null then
    return jsonb_build_object('ok', false, 'error', '这个分支已经不存在了');
  end if;
  if not b.paid then
    return jsonb_build_object('ok', false, 'error', '这个分支不需要付费');
  end if;

  select t into tier
    from jsonb_array_elements(b.tiers) t
   where t ->> 'name' = p_tier_name
   limit 1;

  if tier is null then
    return jsonb_build_object('ok', false, 'error', '这个价格选项已经没了，刷新看看');
  end if;

  price := coalesce((tier ->> 'price')::numeric, 0);

  select * into d from public.app_cube_debug where id = b.debug_id;

  insert into public.app_pay_requests (user_id, branch_id, project_name, branch_name, tier_name, price)
  values (u.id, b.id, coalesce(d.name, ''), b.name, p_tier_name, price);

  return jsonb_build_object('ok', true, 'price', price);
end;
$$;

-- 6. 管理员：付费申请列表
create or replace function public.api_admin_pay_list(p_token text, p_status text default 'all')
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid  uuid;
  st   text;
  rows jsonb;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  st := coalesce(nullif(trim(p_status), ''), 'all');

  select coalesce(jsonb_agg(x order by x.created_at desc), '[]'::jsonb) into rows
  from (
    select r.id, r.project_name, r.branch_name, r.tier_name, r.price,
           r.status, r.note, r.allow_reply, r.created_at, r.handled_at,
           coalesce(u.display_name, u.username) as who,
           u.username as login
      from public.app_pay_requests r
      join public.app_users u on u.id = r.user_id
     where st = 'all' or r.status = st
     order by r.created_at desc
     limit 200
  ) x;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

-- 7. 管理员：处理（写备注 + 决定能不能回复 + 给学生发一封站内信）
create or replace function public.api_admin_pay_handle(
  p_token       text,
  p_id          uuid,
  p_note        text,
  p_allow_reply boolean default false
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid  uuid;
  me   public.app_users;
  r    public.app_pay_requests;
  body text;
  mid  uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into r from public.app_pay_requests where id = p_id;
  if r.id is null then
    return jsonb_build_object('ok', false, 'error', '这条申请不存在');
  end if;

  select * into me from public.app_users where id = aid;

  update public.app_pay_requests
     set status = 'done',
         note = nullif(trim(coalesce(p_note, '')), ''),
         allow_reply = coalesce(p_allow_reply, false),
         handled_at = now(),
         handled_by = coalesce(me.display_name, me.username)
   where id = p_id;

  body := '你申请的「' || coalesce(r.project_name, '') || ' / ' || coalesce(r.branch_name, '') ||
          '」（' || coalesce(r.tier_name, '') || ' ' || r.price || ' 元）管理员已经处理。' ||
          case when coalesce(trim(p_note), '') <> '' then E'\n\n管理员备注：' || trim(p_note) else '' end;

  insert into public.app_mails (subject, body, allow_reply, to_all, created_by)
  values ('付费申请已处理 · ' || coalesce(r.branch_name, ''), body,
          coalesce(p_allow_reply, false), false, coalesce(me.display_name, me.username))
  returning id into mid;

  insert into public.app_mail_targets (mail_id, user_id) values (mid, r.user_id)
  on conflict do nothing;

  return jsonb_build_object('ok', true);
end;
$$;

-- 8. 设置项扩容：更新日志 + 赞赏
create or replace function public.api_admin_save_setting(p_token text, p_key text, p_value text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid    uuid;
  k      text;
  v      text;
  maxlen int;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  k := trim(coalesce(p_key, ''));
  v := coalesce(p_value, '');

  if k not in ('login_notice', 'login_popup', 'home_notice', 'platform_status',
               'version', 'sponsors', 'changelog', 'appreciation') then
    return jsonb_build_object('ok', false, 'error', '不认识的设置项：' || k);
  end if;

  if k = 'platform_status' then
    v := trim(v);
    if v not in ('run', 'update', 'down') then
      return jsonb_build_object('ok', false, 'error', '状态只能是 run / update / down');
    end if;
  end if;

  maxlen := case
              when k = 'sponsors' then 2000
              when k = 'changelog' then 3000
              when k = 'appreciation' then 900000
              else 500
            end;

  if length(v) > maxlen then
    return jsonb_build_object('ok', false, 'error', '内容太长了');
  end if;

  insert into public.app_settings (key, value, updated_at)
  values (k, v, now())
  on conflict (key) do update set value = excluded.value, updated_at = now();

  return jsonb_build_object('ok', true);
end;
$$;

-- 9. 开机信息带上新字段
create or replace function public.api_get_boot_info()
returns jsonb
language sql
security definer
set search_path = public, extensions
stable
as $$
  select jsonb_build_object(
    'ok', true,
    'status',       coalesce((select value from public.app_settings where key = 'platform_status'), 'run'),
    'login_notice', coalesce((select value from public.app_settings where key = 'login_notice'), ''),
    'login_popup',  coalesce((select value from public.app_settings where key = 'login_popup'), ''),
    'home_notice',  coalesce((select value from public.app_settings where key = 'home_notice'), ''),
    'version',      coalesce((select value from public.app_settings where key = 'version'), ''),
    'sponsors',     coalesce((select value from public.app_settings where key = 'sponsors'), ''),
    'changelog',    coalesce((select value from public.app_settings where key = 'changelog'), ''),
    'appreciation', coalesce((select value from public.app_settings where key = 'appreciation'), '')
  );
$$;

-- 10. 权限
revoke all on function public.api_admin_debug_branch_save(text, uuid, uuid, text, text, boolean, jsonb) from public;
revoke all on function public.api_pay_request_add(text, uuid, text) from public;
revoke all on function public.api_admin_pay_list(text, text) from public;
revoke all on function public.api_admin_pay_handle(text, uuid, text, boolean) from public;

grant execute on function public.api_admin_debug_branch_save(text, uuid, uuid, text, text, boolean, jsonb) to anon, authenticated;
grant execute on function public.api_pay_request_add(text, uuid, text) to anon, authenticated;
grant execute on function public.api_admin_pay_list(text, text) to anon, authenticated;
grant execute on function public.api_admin_pay_handle(text, uuid, text, boolean) to anon, authenticated;

select '✅ 付费与更多模块已就绪' as result;


-- ==================== [0008] 会员与广告.sql ====================

-- ============================================================
-- 会员权益 + 广告推销（v9 补丁）
-- 用法：SQL Editor → 整段粘贴 → Run，看到 ✅ 就成。可重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 1. 会员权益卡片
-- ------------------------------------------------------------
create table if not exists public.app_member_cards (
  id         uuid        primary key default gen_random_uuid(),
  title      text        not null,
  content    text        not null default '',
  created_at timestamptz not null default now()
);

alter table public.app_member_cards enable row level security;
revoke all on public.app_member_cards from anon, authenticated;

create or replace function public.api_member_list(p_token text)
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
           'id', c.id, 'title', c.title, 'content', c.content
         ) order by c.created_at), '[]'::jsonb)
    into rows
    from public.app_member_cards c;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

create or replace function public.api_admin_member_save(p_token text, p_id uuid, p_title text, p_content text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  tt    text;
  body  text;
  newid uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  tt := trim(coalesce(p_title, ''));
  body := coalesce(p_content, '');

  if tt = '' then
    return jsonb_build_object('ok', false, 'error', '标题不能为空');
  end if;
  if length(tt) > 60 then
    return jsonb_build_object('ok', false, 'error', '标题最多 60 个字');
  end if;
  if length(body) > 600000 then
    return jsonb_build_object('ok', false, 'error', '内容太大了，少放几张图');
  end if;

  if p_id is null then
    insert into public.app_member_cards (title, content) values (tt, body) returning id into newid;
  else
    update public.app_member_cards set title = tt, content = body where id = p_id returning id into newid;
    if newid is null then
      return jsonb_build_object('ok', false, 'error', '这条已经不在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

create or replace function public.api_admin_member_delete(p_token text, p_id uuid)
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
  delete from public.app_member_cards where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 2. 广告推销
-- ------------------------------------------------------------
create table if not exists public.app_ads (
  id         uuid        primary key default gen_random_uuid(),
  name       text        not null,
  created_at timestamptz not null default now()
);

create table if not exists public.app_ad_branches (
  id         uuid        primary key default gen_random_uuid(),
  ad_id      uuid        not null references public.app_ads(id) on delete cascade,
  name       text        not null,
  content    text        not null default '',
  paid       boolean     not null default false,
  tiers      jsonb       not null default '[]'::jsonb,
  active     boolean     not null default false,
  start_date date,
  end_date   date,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists app_ad_branches_idx on public.app_ad_branches (ad_id);

alter table public.app_ads         enable row level security;
alter table public.app_ad_branches enable row level security;
revoke all on public.app_ads         from anon, authenticated;
revoke all on public.app_ad_branches from anon, authenticated;

create or replace function public.api_ad_list(p_token text)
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
    select a.id, a.name, a.created_at,
           (select count(*) from public.app_ad_branches b where b.ad_id = a.id) as branch_count
      from public.app_ads a
     order by a.created_at desc
     limit 100
  ) x;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

create or replace function public.api_ad_detail(p_token text, p_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u      public.app_users;
  a      public.app_ads;
  branch jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into a from public.app_ads where id = p_id;
  if a.id is null then
    return jsonb_build_object('ok', false, 'error', '这个广告已经不在了');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', b.id, 'name', b.name, 'content', b.content,
           'paid', b.paid, 'tiers', b.tiers, 'active', b.active,
           'start_date', b.start_date, 'end_date', b.end_date
         ) order by b.created_at), '[]'::jsonb)
    into branch
    from public.app_ad_branches b
   where b.ad_id = a.id;

  return jsonb_build_object('ok', true,
    'project', jsonb_build_object('id', a.id, 'name', a.name),
    'branches', branch);
end;
$$;

-- 登录时播的那一条（全库只有一条 active）
create or replace function public.api_ad_current(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  b public.app_ad_branches;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into b from public.app_ad_branches where active order by updated_at desc limit 1;
  if b.id is null then
    return jsonb_build_object('ok', true, 'ad', null);
  end if;

  return jsonb_build_object('ok', true, 'ad', jsonb_build_object(
    'id', b.id, 'name', b.name, 'content', b.content
  ));
end;
$$;

create or replace function public.api_admin_ad_save(p_token text, p_id uuid, p_name text)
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
    return jsonb_build_object('ok', false, 'error', '名称不能为空');
  end if;
  if length(nm) > 40 then
    return jsonb_build_object('ok', false, 'error', '名称最多 40 个字');
  end if;

  if p_id is null then
    insert into public.app_ads (name) values (nm) returning id into newid;
  else
    update public.app_ads set name = nm where id = p_id returning id into newid;
    if newid is null then
      return jsonb_build_object('ok', false, 'error', '这个广告已经不在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

create or replace function public.api_admin_ad_delete(p_token text, p_id uuid)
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
  delete from public.app_ads where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

create or replace function public.api_admin_ad_branch_save(
  p_token    text,
  p_id       uuid,
  p_ad_id    uuid,
  p_name     text,
  p_content  text,
  p_paid     boolean default false,
  p_tiers    jsonb default '[]'::jsonb,
  p_active   boolean default false,
  p_start    date default null,
  p_end      date default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid     uuid;
  nm      text;
  body    text;
  v_tiers jsonb;
  newid   uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  nm := trim(coalesce(p_name, ''));
  body := coalesce(p_content, '');
  v_tiers := case when jsonb_typeof(coalesce(p_tiers, '[]'::jsonb)) = 'array'
                  then coalesce(p_tiers, '[]'::jsonb) else '[]'::jsonb end;

  if nm = '' then
    return jsonb_build_object('ok', false, 'error', '分支名称不能为空');
  end if;
  if length(nm) > 60 then
    return jsonb_build_object('ok', false, 'error', '分支名称最多 60 个字');
  end if;
  if length(body) > 600000 then
    return jsonb_build_object('ok', false, 'error', '内容太大了，少放几张图');
  end if;
  if jsonb_array_length(v_tiers) > 10 then
    return jsonb_build_object('ok', false, 'error', '价格最多填 10 个');
  end if;
  if p_start is not null and p_end is not null and p_end < p_start then
    return jsonb_build_object('ok', false, 'error', '结束日期不能早于开始日期');
  end if;

  -- 全库只留一条「正在播放」
  if coalesce(p_active, false) then
    update public.app_ad_branches set active = false where active = true;
  end if;

  if p_id is null then
    if p_ad_id is null or not exists (select 1 from public.app_ads where id = p_ad_id) then
      return jsonb_build_object('ok', false, 'error', '广告名称不存在');
    end if;

    insert into public.app_ad_branches (ad_id, name, content, paid, tiers, active, start_date, end_date)
    values (p_ad_id, nm, body, coalesce(p_paid, false), v_tiers, coalesce(p_active, false), p_start, p_end)
    returning id into newid;
  else
    update public.app_ad_branches
       set name = nm,
           content = body,
           paid = coalesce(p_paid, false),
           tiers = v_tiers,
           active = coalesce(p_active, false),
           start_date = p_start,
           end_date = p_end,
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

create or replace function public.api_admin_ad_branch_delete(p_token text, p_id uuid)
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
  delete from public.app_ad_branches where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 3. 付费申请：支持广告分支（去掉旧外键，加 source）
-- ------------------------------------------------------------
alter table public.app_pay_requests drop constraint if exists app_pay_requests_branch_id_fkey;
alter table public.app_pay_requests add column if not exists source text not null default 'debug';

create or replace function public.api_ad_pay_request_add(
  p_token     text,
  p_branch_id uuid,
  p_tier_name text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  b     public.app_ad_branches;
  a     public.app_ads;
  tier  jsonb;
  price numeric(10, 2);
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into b from public.app_ad_branches where id = p_branch_id;
  if b.id is null then
    return jsonb_build_object('ok', false, 'error', '这个广告分支已经不存在了');
  end if;
  if not b.paid then
    return jsonb_build_object('ok', false, 'error', '这个分支不需要付费');
  end if;

  select t into tier from jsonb_array_elements(b.tiers) t where t ->> 'name' = p_tier_name limit 1;
  if tier is null then
    return jsonb_build_object('ok', false, 'error', '这个价格选项已经没了，刷新看看');
  end if;

  price := coalesce((tier ->> 'price')::numeric, 0);

  select * into a from public.app_ads where id = b.ad_id;

  insert into public.app_pay_requests
    (user_id, branch_id, project_name, branch_name, tier_name, price, source)
  values
    (u.id, b.id, coalesce(a.name, ''), b.name, p_tier_name, price, 'ad');

  return jsonb_build_object('ok', true, 'price', price);
end;
$$;

-- 管理端列表带上 source，方便区分
create or replace function public.api_admin_pay_list(p_token text, p_status text default 'all')
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid  uuid;
  st   text;
  rows jsonb;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  st := coalesce(nullif(trim(p_status), ''), 'all');

  select coalesce(jsonb_agg(x order by x.created_at desc), '[]'::jsonb) into rows
  from (
    select r.id, r.project_name, r.branch_name, r.tier_name, r.price,
           r.status, r.note, r.allow_reply, r.created_at, r.handled_at, r.source,
           coalesce(u.display_name, u.username) as who,
           u.username as login
      from public.app_pay_requests r
      join public.app_users u on u.id = r.user_id
     where st = 'all' or r.status = st
     order by r.created_at desc
     limit 200
  ) x;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

-- ------------------------------------------------------------
-- 4. 权限
-- ------------------------------------------------------------
revoke all on function public.api_member_list(text) from public;
revoke all on function public.api_admin_member_save(text, uuid, text, text) from public;
revoke all on function public.api_admin_member_delete(text, uuid) from public;
revoke all on function public.api_ad_list(text) from public;
revoke all on function public.api_ad_detail(text, uuid) from public;
revoke all on function public.api_ad_current(text) from public;
revoke all on function public.api_admin_ad_save(text, uuid, text) from public;
revoke all on function public.api_admin_ad_delete(text, uuid) from public;
revoke all on function public.api_admin_ad_branch_save(text, uuid, uuid, text, text, boolean, jsonb, boolean, date, date) from public;
revoke all on function public.api_admin_ad_branch_delete(text, uuid) from public;
revoke all on function public.api_ad_pay_request_add(text, uuid, text) from public;

grant execute on function public.api_member_list(text) to anon, authenticated;
grant execute on function public.api_admin_member_save(text, uuid, text, text) to anon, authenticated;
grant execute on function public.api_admin_member_delete(text, uuid) to anon, authenticated;
grant execute on function public.api_ad_list(text) to anon, authenticated;
grant execute on function public.api_ad_detail(text, uuid) to anon, authenticated;
grant execute on function public.api_ad_current(text) to anon, authenticated;
grant execute on function public.api_admin_ad_save(text, uuid, text) to anon, authenticated;
grant execute on function public.api_admin_ad_delete(text, uuid) to anon, authenticated;
grant execute on function public.api_admin_ad_branch_save(text, uuid, uuid, text, text, boolean, jsonb, boolean, date, date) to anon, authenticated;
grant execute on function public.api_admin_ad_branch_delete(text, uuid) to anon, authenticated;
grant execute on function public.api_ad_pay_request_add(text, uuid, text) to anon, authenticated;

select '✅ 会员与广告模块已就绪' as result;


-- ==================== [0009] 广告改版.sql ====================

-- ============================================================
-- 广告改版（价格 / 公布广告 / 排期）+ 邮件删除（v10 修正版）
-- 用法：SQL Editor → 整段粘贴 → Run，看到 ✅ 就成。可重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 1. 排期时间轴（广告名 + 上架日期 + 下架日期）
-- ------------------------------------------------------------
-- 不要 drop：每次都删表会把已排的期全清空。
-- 分类字段 scope 由 广告排期分类.sql 补。
create table if not exists public.app_ad_schedule (
  id         uuid        primary key default gen_random_uuid(),
  title      text        not null,
  start_date date,
  end_date   date,
  created_at timestamptz not null default now()
);

alter table public.app_ad_schedule enable row level security;
revoke all on public.app_ad_schedule from anon, authenticated;

-- 学生端：广告价格 + 排期
create or replace function public.api_ad_page(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  rows  jsonb;
  price text;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  price := coalesce((select value from public.app_settings where key = 'ad_price'), '');

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', s.id,
           'title', s.title,
           -- 用 to_jsonb(s) 取 scope：这一版跑在「广告排期分类.sql」之前时
           -- 字段还不存在，取到 null；跑在它之后时原样带出去，不会把分类抹掉。
           'scope', to_jsonb(s) -> 'scope',
           'start_date', s.start_date,
           'end_date', s.end_date
         ) order by s.start_date nulls last, s.created_at), '[]'::jsonb)
    into rows
    from public.app_ad_schedule s;

  return jsonb_build_object('ok', true, 'price', price, 'schedule', rows);
end;
$$;

-- 登录时播的那条（settings 里的 ad_content，ad_force=0 时不播）
create or replace function public.api_ad_current(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  body  text;
  force text;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  body  := coalesce((select value from public.app_settings where key = 'ad_content'), '');
  force := coalesce((select value from public.app_settings where key = 'ad_force'), '1');

  if trim(body) = '' or force = '0' then
    return jsonb_build_object('ok', true, 'ad', null);
  end if;

  return jsonb_build_object('ok', true, 'ad', jsonb_build_object('content', body));
end;
$$;

-- 管理端：排期增改
create or replace function public.api_admin_ad_schedule_save(
  p_token text,
  p_id    uuid,
  p_title text,
  p_start date,
  p_end   date
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  tt    text;
  newid uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  tt := trim(coalesce(p_title, ''));
  if tt = '' then
    return jsonb_build_object('ok', false, 'error', '请填写广告名称');
  end if;
  if length(tt) > 60 then
    return jsonb_build_object('ok', false, 'error', '名称最多 60 个字');
  end if;
  if p_start is not null and p_end is not null and p_end < p_start then
    return jsonb_build_object('ok', false, 'error', '下架日期不能早于上架日期');
  end if;

  if p_id is null then
    insert into public.app_ad_schedule (title, start_date, end_date)
    values (tt, p_start, p_end)
    returning id into newid;
  else
    update public.app_ad_schedule set title = tt, start_date = p_start, end_date = p_end
     where id = p_id
     returning id into newid;
    if newid is null then
      return jsonb_build_object('ok', false, 'error', '这条排期已经不存在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

create or replace function public.api_admin_ad_schedule_delete(p_token text, p_id uuid)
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
  delete from public.app_ad_schedule where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 2. 设置项：广告价格 / 公布广告 / 是否登录播放
-- ------------------------------------------------------------
create or replace function public.api_admin_save_setting(p_token text, p_key text, p_value text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid    uuid;
  k      text;
  v      text;
  maxlen int;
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
               'ad2_content', 'ad2_seconds', 'ad2_on', 'ad2_mode') then
    return jsonb_build_object('ok', false, 'error', '不认识的设置项：' || k);
  end if;

  if k = 'platform_status' then
    v := trim(v);
    if v not in ('run', 'update', 'down') then
      return jsonb_build_object('ok', false, 'error', '状态只能是 run / update / down');
    end if;
  end if;

  if k in ('ad_seconds', 'ad2_seconds') then
    v := trim(v);
    if v !~ '^[0-9]{1,3}$' then
      return jsonb_build_object('ok', false, 'error', '秒数填 1–999 的整数');
    end if;
    if v::int < 1 then
      return jsonb_build_object('ok', false, 'error', '秒数至少 1 秒');
    end if;
  end if;

  maxlen := case
              when k = 'sponsors' then 2000
              when k = 'changelog' then 3000
              when k = 'ad_price' then 3000
              when k in ('ad_content', 'ad2_content', 'appreciation') then 900000
              else 500
            end;

  if length(v) > maxlen then
    return jsonb_build_object('ok', false, 'error', '内容太长了');
  end if;

  insert into public.app_settings (key, value, updated_at)
  values (k, v, now())
  on conflict (key) do update set value = excluded.value, updated_at = now();

  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 3. 开机信息带上广告三块
-- ------------------------------------------------------------
create or replace function public.api_get_boot_info()
returns jsonb
language sql
security definer
set search_path = public, extensions
stable
as $$
  select jsonb_build_object(
    'ok', true,
    'status',       coalesce((select value from public.app_settings where key = 'platform_status'), 'run'),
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
  );
$$;

-- ------------------------------------------------------------
-- 4. 邮件：用户可以删掉自己收到的信
-- ------------------------------------------------------------
create table if not exists public.app_mail_deletes (
  mail_id uuid not null references public.app_mails(id) on delete cascade,
  user_id uuid not null references public.app_users(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (mail_id, user_id)
);

alter table public.app_mail_deletes enable row level security;
revoke all on public.app_mail_deletes from anon, authenticated;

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
     where (m.to_all
            or exists (select 1 from public.app_mail_targets t where t.mail_id = m.id and t.user_id = u.id))
       and not exists (select 1 from public.app_mail_deletes d where d.mail_id = m.id and d.user_id = u.id)
     order by m.created_at desc
     limit 100
  ) x;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

create or replace function public.api_delete_my_mail(p_token text, p_id uuid)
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

  if not exists (select 1 from public.app_mails where id = p_id) then
    return jsonb_build_object('ok', false, 'error', '这封信已经不存在了');
  end if;

  insert into public.app_mail_deletes (mail_id, user_id) values (p_id, u.id)
  on conflict do nothing;

  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 5. 权限
-- ------------------------------------------------------------
revoke all on function public.api_ad_page(text) from public;
revoke all on function public.api_ad_current(text) from public;
revoke all on function public.api_admin_ad_schedule_save(text, uuid, text, date, date) from public;
revoke all on function public.api_admin_ad_schedule_delete(text, uuid) from public;
revoke all on function public.api_list_mails(text) from public;
revoke all on function public.api_delete_my_mail(text, uuid) from public;

grant execute on function public.api_ad_page(text) to anon, authenticated;
grant execute on function public.api_ad_current(text) to anon, authenticated;
grant execute on function public.api_admin_ad_schedule_save(text, uuid, text, date, date) to anon, authenticated;
grant execute on function public.api_admin_ad_schedule_delete(text, uuid) to anon, authenticated;
grant execute on function public.api_list_mails(text) to anon, authenticated;
grant execute on function public.api_delete_my_mail(text, uuid) to anon, authenticated;

select '✅ 广告改版与邮件删除 已就绪' as result;


-- ==================== [0010] 广告排期分类.sql ====================

-- ============================================================
-- 广告排期分类（登录广告 / 四宫格广告）+ 默认班级名
-- 用法：先跑完 广告改版.sql，再整段粘贴本文件 → Run。可重复执行。
-- 说明：广告改版.sql 已改成 create table if not exists，重跑不会清空排期。
-- ============================================================

-- ------------------------------------------------------------
-- 1. 排期加「分类」字段
--    scope = 'login' 登录广告 / 'cube' 四宫格广告
--    只在第一次加字段时按标题里的「（四宫格）」回填老数据，
--    以后管理员手动选的分类不会被覆盖。
-- ------------------------------------------------------------
do $$
declare
  added boolean := false;
begin
  if not exists (
    select 1 from information_schema.columns
     where table_schema = 'public' and table_name = 'app_ad_schedule' and column_name = 'scope'
  ) then
    alter table public.app_ad_schedule
      add column scope text not null default 'login';
    added := true;
  end if;

  if not exists (
    select 1 from pg_constraint where conname = 'app_ad_schedule_scope_chk'
  ) then
    alter table public.app_ad_schedule
      add constraint app_ad_schedule_scope_chk check (scope in ('login', 'cube'));
  end if;

  -- 老数据：标题里写了「四宫格」的归到四宫格，其余算登录广告
  if added then
    update public.app_ad_schedule
       set scope = 'cube'
     where title like '%四宫格%';
  end if;
end $$;

create index if not exists app_ad_schedule_scope_idx
  on public.app_ad_schedule (scope, start_date);

-- ------------------------------------------------------------
-- 2. 学生端：价格 + 两条时间轴的排期（带 scope）
-- ------------------------------------------------------------
create or replace function public.api_ad_page(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  rows  jsonb;
  price text;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  price := coalesce((select value from public.app_settings where key = 'ad_price'), '');

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', s.id,
           'title', s.title,
           'scope', s.scope,
           'start_date', s.start_date,
           'end_date', s.end_date
         ) order by s.scope, s.start_date nulls last, s.created_at), '[]'::jsonb)
    into rows
    from public.app_ad_schedule s;

  return jsonb_build_object('ok', true, 'price', price, 'schedule', rows);
end;
$$;

-- ------------------------------------------------------------
-- 3. 管理端：排期增改（多一个分类参数）
--    参数列表变了，必须先 drop 掉旧的 5 参版本，否则会变成重载
-- ------------------------------------------------------------
drop function if exists public.api_admin_ad_schedule_save(text, uuid, text, date, date);

create or replace function public.api_admin_ad_schedule_save(
  p_token  text,
  p_id     uuid,
  p_title  text,
  p_start  date,
  p_end    date,
  p_scope  text default 'login'
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  tt    text;
  sc    text;
  newid uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  tt := trim(coalesce(p_title, ''));
  if tt = '' then
    return jsonb_build_object('ok', false, 'error', '请填写广告名称');
  end if;
  if length(tt) > 60 then
    return jsonb_build_object('ok', false, 'error', '名称最多 60 个字');
  end if;

  sc := trim(coalesce(p_scope, 'login'));
  if sc = '' then sc := 'login'; end if;
  if sc not in ('login', 'cube') then
    return jsonb_build_object('ok', false, 'error', '分类只能是 login 或 cube');
  end if;

  if p_start is not null and p_end is not null and p_end < p_start then
    return jsonb_build_object('ok', false, 'error', '下架日期不能早于上架日期');
  end if;

  if p_id is null then
    insert into public.app_ad_schedule (title, scope, start_date, end_date)
    values (tt, sc, p_start, p_end)
    returning id into newid;
  else
    update public.app_ad_schedule
       set title = tt, scope = sc, start_date = p_start, end_date = p_end
     where id = p_id
     returning id into newid;
    if newid is null then
      return jsonb_build_object('ok', false, 'error', '这条排期已经不存在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

-- ------------------------------------------------------------
-- 4. 默认班级名（部署后可在管理端「身份管理」里改）
-- ------------------------------------------------------------
alter table public.app_users alter column class_name set default '我的班级';

update public.app_users
   set class_name = '我的班级'
 where class_name is null;

-- ------------------------------------------------------------
-- 5. 权限
-- ------------------------------------------------------------
revoke all on function public.api_ad_page(text) from public;
revoke all on function public.api_admin_ad_schedule_save(text, uuid, text, date, date, text) from public;

grant execute on function public.api_ad_page(text) to anon, authenticated;
grant execute on function public.api_admin_ad_schedule_save(text, uuid, text, date, date, text) to anon, authenticated;

select '✅ 排期分类（登录 / 四宫格）+ 默认班级名 已就绪' as result;


-- ==================== [0011] 课表模块.sql ====================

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


-- ==================== [0012] v12_类别会员主题.sql ====================

-- ============================================================
-- v12：魔方类别 / 会员方案 / 主题与雪山 / 急救箱强制退出
-- 用法：在 课表模块.sql 之后整段粘贴 → Run。可重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 1. 魔方类别（可自定义，管理端能加能删）
--    原来 cube_type 只能取 6 个写死的值，这里改成一张表
-- ------------------------------------------------------------
create table if not exists public.app_cube_types (
  code       text        primary key,
  label      text        not null,
  sort       int         not null default 100,
  created_at timestamptz not null default now()
);

alter table public.app_cube_types enable row level security;
revoke all on public.app_cube_types from anon, authenticated;

insert into public.app_cube_types (code, label, sort) values
  ('2',        '二阶',        10),
  ('3',        '三阶',        20),
  ('4',        '四阶',        30),
  ('5',        '五阶',        40),
  ('high',     '高阶',        50),
  ('all',      '全阶',        60),
  ('pyramid',  '金字塔魔方',  70),
  ('mirror',   '镜面魔方',    80),
  ('megaminx', '五魔方',      90)
on conflict (code) do nothing;

-- 拆掉写死的 CHECK（往后类别由表决定）
alter table public.app_cube_tutorials
  drop constraint if exists app_cube_tutorials_cube_type_check;

-- 类别列表（学生筛选用，带每个类别的教程数）
create or replace function public.api_cube_types(p_token text)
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
           'code',  t.code,
           'label', t.label,
           'sort',  t.sort,
           'count', (select count(*) from public.app_cube_tutorials x where x.cube_type = t.code)
         ) order by t.sort, t.label), '[]'::jsonb)
    into rows
    from public.app_cube_types t;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

create or replace function public.api_admin_cube_type_add(p_token text, p_label text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  lb    text;
  cd    text;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  lb := trim(coalesce(p_label, ''));
  if lb = '' then
    return jsonb_build_object('ok', false, 'error', '请填写类别名称');
  end if;
  if length(lb) > 20 then
    return jsonb_build_object('ok', false, 'error', '类别名称最多 20 个字');
  end if;
  if exists (select 1 from public.app_cube_types where label = lb) then
    return jsonb_build_object('ok', false, 'error', '已经有同名类别了');
  end if;

  cd := 'c' || substr(replace(gen_random_uuid()::text, '-', ''), 1, 8);

  insert into public.app_cube_types (code, label, sort)
  values (cd, lb, coalesce((select max(sort) from public.app_cube_types), 0) + 10);

  return jsonb_build_object('ok', true, 'code', cd, 'label', lb);
end;
$$;

-- 删除类别：连同这个类别下的教程一起删（前端会二次确认）
create or replace function public.api_admin_cube_type_delete(p_token text, p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid     uuid;
  cd      text;
  cnt     int := 0;
  lefts   int;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  cd := trim(coalesce(p_code, ''));

  if not exists (select 1 from public.app_cube_types where code = cd) then
    return jsonb_build_object('ok', false, 'error', '这个类别已经不存在了');
  end if;

  select count(*) into lefts from public.app_cube_types;
  if lefts <= 1 then
    return jsonb_build_object('ok', false, 'error', '至少要留一个类别');
  end if;

  delete from public.app_cube_tutorials where cube_type = cd;
  get diagnostics cnt = row_count;

  delete from public.app_cube_types where code = cd;

  return jsonb_build_object('ok', true, 'deleted_tutorials', cnt);
end;
$$;

-- ------------------------------------------------------------
-- 2. 会员方案（两层：方案 → 权益条目）
-- ------------------------------------------------------------
create table if not exists public.app_member_plans (
  id         uuid        primary key default gen_random_uuid(),
  name       text        not null,
  sort       int         not null default 100,
  created_at timestamptz not null default now()
);

alter table public.app_member_plans enable row level security;
revoke all on public.app_member_plans from anon, authenticated;

alter table public.app_member_cards add column if not exists plan_id uuid;
alter table public.app_users      add column if not exists member_plan_id uuid;

-- 老数据：还没有方案时，建一个「默认方案」把现有权益收进去
do $$
declare pid uuid;
begin
  if not exists (select 1 from public.app_member_plans) then
    insert into public.app_member_plans (name, sort) values ('默认方案', 10) returning id into pid;
    update public.app_member_cards set plan_id = pid where plan_id is null;
  end if;
end $$;

-- 学生端/管理端共用：所有方案 + 各自的条目 + 自己被分到的方案
create or replace function public.api_member_page(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  rows  jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id',    p.id,
           'name',  p.name,
           'sort',  p.sort,
           'users', (select count(*) from public.app_users x where x.member_plan_id = p.id),
           'items', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', c.id, 'title', c.title, 'content', c.content
                    ) order by c.created_at)
               from public.app_member_cards c where c.plan_id = p.id
           ), '[]'::jsonb)
         ) order by p.sort, p.created_at), '[]'::jsonb)
    into rows
    from public.app_member_plans p;

  return jsonb_build_object('ok', true, 'plans', rows, 'my_plan_id', u.member_plan_id);
end;
$$;

create or replace function public.api_admin_member_plan_save(
  p_token text,
  p_id    uuid,
  p_name  text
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
    return jsonb_build_object('ok', false, 'error', '请填写方案名称');
  end if;
  if length(nm) > 30 then
    return jsonb_build_object('ok', false, 'error', '方案名称最多 30 个字');
  end if;

  if p_id is null then
    insert into public.app_member_plans (name, sort)
    values (nm, coalesce((select max(sort) from public.app_member_plans), 0) + 10)
    returning id into newid;
  else
    update public.app_member_plans set name = nm where id = p_id returning id into newid;
    if newid is null then
      return jsonb_build_object('ok', false, 'error', '这个方案已经不存在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

-- 删方案：条目一起删，原来挂在这个方案上的人变回没有方案
create or replace function public.api_admin_member_plan_delete(p_token text, p_id uuid)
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

  delete from public.app_member_cards   where plan_id = p_id;
  update public.app_users set member_plan_id = null where member_plan_id = p_id;
  delete from public.app_member_plans   where id = p_id;

  return jsonb_build_object('ok', true);
end;
$$;

create or replace function public.api_admin_member_item_save(
  p_token   text,
  p_id      uuid,
  p_plan_id uuid,
  p_title   text,
  p_content text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  tt    text;
  newid uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  tt := trim(coalesce(p_title, ''));
  if tt = '' then
    return jsonb_build_object('ok', false, 'error', '请填写权益标题');
  end if;
  if length(tt) > 60 then
    return jsonb_build_object('ok', false, 'error', '标题最多 60 个字');
  end if;
  if not exists (select 1 from public.app_member_plans where id = p_plan_id) then
    return jsonb_build_object('ok', false, 'error', '方案不存在，刷新一下再试');
  end if;

  if p_id is null then
    insert into public.app_member_cards (plan_id, title, content)
    values (p_plan_id, tt, coalesce(p_content, ''))
    returning id into newid;
  else
    update public.app_member_cards
       set plan_id = p_plan_id, title = tt, content = coalesce(p_content, '')
     where id = p_id
     returning id into newid;
    if newid is null then
      return jsonb_build_object('ok', false, 'error', '这条权益已经不存在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

create or replace function public.api_admin_member_item_delete(p_token text, p_id uuid)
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
  delete from public.app_member_cards where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

-- 改身份：多一个「分到哪个会员方案」；不再是高级就自动清空方案
drop function if exists public.api_admin_set_role(text, uuid, text);

create or replace function public.api_admin_set_role(
  p_token   text,
  p_id      uuid,
  p_role    text,
  p_plan_id uuid default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
  rl  text;
  pl  uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if p_id = aid then
    return jsonb_build_object('ok', false, 'error', '不能改自己的身份');
  end if;

  rl := trim(coalesce(p_role, ''));
  if rl not in ('user', 'vip', 'admin') then
    return jsonb_build_object('ok', false, 'error', '身份只能是 user / vip / admin');
  end if;

  pl := p_plan_id;
  if rl <> 'vip' then
    pl := null;                                  -- 只有高级用户才有会员方案
  elsif pl is not null and not exists (select 1 from public.app_member_plans where id = pl) then
    return jsonb_build_object('ok', false, 'error', '这个会员方案已经不存在了');
  end if;

  update public.app_users
     set role = rl,
         member_plan_id = pl
   where id = p_id;

  if not found then
    return jsonb_build_object('ok', false, 'error', '这个账号已经不存在了');
  end if;

  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 3. 主题 / 雪山背景（跟着账号走，不存在本地）
--    theme: red 红 / wujin 乌金 / danxia 丹霞 / tianlan 天蓝 / hantan 寒潭
-- ------------------------------------------------------------
alter table public.app_users add column if not exists theme   text    not null default 'red';
alter table public.app_users add column if not exists snow_bg boolean not null default false;

do $$
begin
  if not exists (select 1 from pg_constraint where conname = 'app_users_theme_chk') then
    alter table public.app_users
      add constraint app_users_theme_chk
      check (theme in ('red', 'wujin', 'danxia', 'tianlan', 'hantan'));
  end if;
end $$;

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
    'member_plan_name', (select p.name from public.app_member_plans p where p.id = u.member_plan_id)
  );
$$;

-- 存自己的配色 / 雪山开关
create or replace function public.api_set_prefs(
  p_token text,
  p_theme text,
  p_snow  boolean default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  th text;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  -- 配色和雪山只给高级用户 / 管理员
  if u.role not in ('vip', 'admin') then
    return jsonb_build_object('ok', false, 'error', '专属配色只有高级用户能用');
  end if;

  th := trim(coalesce(p_theme, 'red'));
  if th not in ('red', 'wujin', 'danxia', 'tianlan', 'hantan') then
    return jsonb_build_object('ok', false, 'error', '不认识的配色');
  end if;

  update public.app_users
     set theme   = th,
         snow_bg = coalesce(p_snow, snow_bg)
   where id = u.id;

  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 4. 急救箱：强制退出所有人（管理员自己也会掉线）
-- ------------------------------------------------------------
create or replace function public.api_admin_force_logout_all(p_token text)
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

  select count(*) into cnt from public.app_sessions;
  delete from public.app_sessions where token is not null;

  return jsonb_build_object('ok', true, 'kicked', cnt);
end;
$$;

-- ------------------------------------------------------------
-- 5. 权限
-- ------------------------------------------------------------
revoke all on function public.api_cube_types(text) from public;
revoke all on function public.api_admin_cube_type_add(text, text) from public;
revoke all on function public.api_admin_cube_type_delete(text, text) from public;
revoke all on function public.api_member_page(text) from public;
revoke all on function public.api_admin_member_plan_save(text, uuid, text) from public;
revoke all on function public.api_admin_member_plan_delete(text, uuid) from public;
revoke all on function public.api_admin_member_item_save(text, uuid, uuid, text, text) from public;
revoke all on function public.api_admin_member_item_delete(text, uuid) from public;
revoke all on function public.api_admin_set_role(text, uuid, text, uuid) from public;
revoke all on function public.api_set_prefs(text, text, boolean) from public;
revoke all on function public.api_admin_force_logout_all(text) from public;

grant execute on function public.api_cube_types(text) to anon, authenticated;
grant execute on function public.api_admin_cube_type_add(text, text) to anon, authenticated;
grant execute on function public.api_admin_cube_type_delete(text, text) to anon, authenticated;
grant execute on function public.api_member_page(text) to anon, authenticated;
grant execute on function public.api_admin_member_plan_save(text, uuid, text) to anon, authenticated;
grant execute on function public.api_admin_member_plan_delete(text, uuid) to anon, authenticated;
grant execute on function public.api_admin_member_item_save(text, uuid, uuid, text, text) to anon, authenticated;
grant execute on function public.api_admin_member_item_delete(text, uuid) to anon, authenticated;
grant execute on function public.api_admin_set_role(text, uuid, text, uuid) to anon, authenticated;
grant execute on function public.api_set_prefs(text, text, boolean) to anon, authenticated;
grant execute on function public.api_admin_force_logout_all(text) to anon, authenticated;

select '✅ v12 类别 / 会员方案 / 配色 / 急救箱 已就绪' as result;


-- ==================== [0013] v13_急救箱与雪山.sql ====================

-- ============================================================
-- v13：修急救箱报错 + 雪山改成两张图（可选）
-- 用法：在 v12 之后整段粘贴 → Run。可重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 1. 修急救箱：Supabase 装了 safeupdate，没有 WHERE 的 DELETE 会被拒
--    （之前点「强制退出所有人」会报 DELETE requires a WHERE clause）
-- ------------------------------------------------------------
create or replace function public.api_admin_force_logout_all(p_token text)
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

  select count(*) into cnt from public.app_sessions;
  delete from public.app_sessions where token is not null;

  return jsonb_build_object('ok', true, 'kicked', cnt);
end;
$$;

-- ------------------------------------------------------------
-- 2. 雪山背景：从「开/关」改成「不选 / 图1 / 图2」
--    snow_bg: '' 不显示 · '1' 雪山图1 · '2' 雪山图2
-- ------------------------------------------------------------
do $$
begin
  if exists (
    select 1 from information_schema.columns
     where table_schema = 'public' and table_name = 'app_users'
       and column_name = 'snow_bg' and data_type = 'boolean'
  ) then
    alter table public.app_users alter column snow_bg drop default;
    alter table public.app_users alter column snow_bg type text
      using (case when snow_bg then '1' else '' end);
  end if;
end $$;

alter table public.app_users alter column snow_bg set default '';

do $$
begin
  if not exists (select 1 from pg_constraint where conname = 'app_users_snow_chk') then
    alter table public.app_users
      add constraint app_users_snow_chk check (snow_bg in ('', '1', '2'));
  end if;
end $$;

-- 参数类型变了，旧的 boolean 版本要丢掉，否则变成重载
drop function if exists public.api_set_prefs(text, text, boolean);

create or replace function public.api_set_prefs(
  p_token text,
  p_theme text,
  p_snow  text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u  public.app_users;
  th text;
  sn text;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if u.role not in ('vip', 'admin') then
    return jsonb_build_object('ok', false, 'error', '专属配色只有高级用户能用');
  end if;

  th := trim(coalesce(p_theme, 'red'));
  if th not in ('red', 'wujin', 'danxia', 'tianlan', 'hantan') then
    return jsonb_build_object('ok', false, 'error', '不认识的配色');
  end if;

  sn := u.snow_bg;                       -- 不传就不动背景
  if p_snow is not null then
    if trim(p_snow) not in ('', '1', '2') then
      return jsonb_build_object('ok', false, 'error', '雪山图只能选 1 或 2');
    end if;
    sn := trim(p_snow);
  end if;

  update public.app_users
     set theme = th, snow_bg = sn
   where id = u.id;

  return jsonb_build_object('ok', true);
end;
$$;

revoke all on function public.api_set_prefs(text, text, text) from public;
revoke all on function public.api_admin_force_logout_all(text) from public;
grant execute on function public.api_set_prefs(text, text, text) to anon, authenticated;
grant execute on function public.api_admin_force_logout_all(text) to anon, authenticated;

select '✅ v13 急救箱修复 + 雪山两张图 已就绪' as result;


-- ==================== [0014] v14_会员方案成员.sql ====================

-- ============================================================
-- v14：会员方案里能看到「谁在用这个方案」
-- 用法：在 v13 之后整段粘贴 → Run。可重复执行。
-- ============================================================

create or replace function public.api_member_page(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  rows  jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id',    p.id,
           'name',  p.name,
           'sort',  p.sort,
           'users', (select count(*) from public.app_users x where x.member_plan_id = p.id),
           'members', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', x.id,
                      'name', coalesce(x.display_name, x.username),
                      'username', x.username
                    ) order by coalesce(x.display_name, x.username))
               from public.app_users x where x.member_plan_id = p.id
           ), '[]'::jsonb),
           'items', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', c.id, 'title', c.title, 'content', c.content
                    ) order by c.created_at)
               from public.app_member_cards c where c.plan_id = p.id
           ), '[]'::jsonb)
         ) order by p.sort, p.created_at), '[]'::jsonb)
    into rows
    from public.app_member_plans p;

  return jsonb_build_object('ok', true, 'plans', rows, 'my_plan_id', u.member_plan_id);
end;
$$;

revoke all on function public.api_member_page(text) from public;
grant execute on function public.api_member_page(text) to anon, authenticated;

select '✅ v14 会员方案可看成员 已就绪' as result;


-- ==================== [0015] v15_论坛.sql ====================

-- ============================================================
-- v15：论坛（发帖 + 跟评 3 条）+ 论坛禁言 + 反馈防刷空行
-- 用法：在 v14 之后整段粘贴 → Run。可重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 1. 表
-- ------------------------------------------------------------
create table if not exists public.app_forum_posts (
  id         uuid        primary key default gen_random_uuid(),
  user_id    uuid        not null references public.app_users(id) on delete cascade,
  body       text        not null,
  created_at timestamptz not null default now()
);
create index if not exists app_forum_posts_time_idx on public.app_forum_posts (created_at desc);

create table if not exists public.app_forum_replies (
  id         uuid        primary key default gen_random_uuid(),
  post_id    uuid        not null references public.app_forum_posts(id) on delete cascade,
  user_id    uuid        not null references public.app_users(id) on delete cascade,
  body       text        not null,
  created_at timestamptz not null default now()
);
create index if not exists app_forum_replies_post_idx on public.app_forum_replies (post_id, created_at);

-- 论坛禁言（一人一条；until 为空=永久）
create table if not exists public.app_mutes (
  user_id    uuid        primary key references public.app_users(id) on delete cascade,
  until      timestamptz,
  reason     text        not null default '',
  created_at timestamptz not null default now()
);

alter table public.app_forum_posts   enable row level security;
alter table public.app_forum_replies enable row level security;
alter table public.app_mutes         enable row level security;

revoke all on public.app_forum_posts   from anon, authenticated;
revoke all on public.app_forum_replies from anon, authenticated;
revoke all on public.app_mutes         from anon, authenticated;

-- ------------------------------------------------------------
-- 2. 内容检查：字数 + 连续空行（最多连续 2 行）
-- ------------------------------------------------------------
create or replace function public._forum_body_check(p_body text, p_max int, p_label text)
returns text
language plpgsql
immutable
as $$
declare
  b     text;
  lines text[];
  l     text;
  blank int := 0;
  mx    int := 0;
begin
  b := trim(coalesce(p_body, ''));
  if b = '' then
    return p_label || '内容不能为空';
  end if;
  if length(b) > p_max then
    return p_label || '最多 ' || p_max || ' 字';
  end if;

  lines := string_to_array(b, E'\n');
  foreach l in array lines loop
    if trim(l) = '' then
      blank := blank + 1;
      if blank > mx then mx := blank; end if;
    else
      blank := 0;
    end if;
  end loop;

  if mx >= 3 then
    return '空行太多了，最多连续空 2 行';
  end if;

  return null;
end;
$$;

-- 禁言检查：返回提示文字，没被禁言返回 null
create or replace function public._mute_msg(p_user uuid)
returns text
language plpgsql
security definer
set search_path = public, extensions
stable
as $$
declare
  m_until  timestamptz;
  m_reason text;
  found_row boolean;
  left_txt text;
begin
  select true, until, reason into found_row, m_until, m_reason
    from public.app_mutes where user_id = p_user;

  if not coalesce(found_row, false) then return null; end if;

  if m_until is null then
    left_txt := '永久';
  elsif m_until <= now() then
    delete from public.app_mutes where user_id = p_user and until is not null and until <= now();
    return null;
  else
    left_txt := ceil(extract(epoch from (m_until - now())) / 60)::int || ' 分钟';
  end if;

  return '你已被禁言（' || left_txt || '）' ||
         case when trim(coalesce(m_reason, '')) <> '' then '。系统提示：' || trim(m_reason) else '' end;
end;
$$;

revoke all on function public._forum_body_check(text, int, text) from public, anon, authenticated;
revoke all on function public._mute_msg(uuid) from public, anon, authenticated;

-- ------------------------------------------------------------
-- 3. 论坛（学生端）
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
           'author', coalesce(au.display_name, au.username),
           'author_role', au.role,
           'is_mine', p.user_id = u.id,
           'created_at', to_char(p.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI'),
           'reply_count', (select count(*) from public.app_forum_replies r where r.post_id = p.id)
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

create or replace function public.api_forum_post(p_token text, p_body text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  err   text;
  lim   int;
  used  int;
  muted text;
  newid uuid;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  muted := public._mute_msg(u.id);
  if muted is not null then
    return jsonb_build_object('ok', false, 'error', muted);
  end if;

  err := public._forum_body_check(p_body, 200, '帖子');
  if err is not null then
    return jsonb_build_object('ok', false, 'error', err);
  end if;

  lim := case when u.role = 'vip' then 5 else 3 end;
  select count(*) into used
    from public.app_forum_posts
   where user_id = u.id
     and (created_at at time zone 'Asia/Shanghai')::date
         = (now() at time zone 'Asia/Shanghai')::date;

  if used >= lim then
    return jsonb_build_object('ok', false, 'error', '今天已经发了 ' || lim || ' 条，明天再来吧');
  end if;

  insert into public.app_forum_posts (user_id, body)
  values (u.id, trim(p_body))
  returning id into newid;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

create or replace function public.api_forum_reply(p_token text, p_post_id uuid, p_body text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  err   text;
  used  int;
  muted text;
  newid uuid;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  muted := public._mute_msg(u.id);
  if muted is not null then
    return jsonb_build_object('ok', false, 'error', muted);
  end if;

  if not exists (select 1 from public.app_forum_posts where id = p_post_id) then
    return jsonb_build_object('ok', false, 'error', '这条帖子已经不存在了');
  end if;

  err := public._forum_body_check(p_body, 200, '跟评');
  if err is not null then
    return jsonb_build_object('ok', false, 'error', err);
  end if;

  select count(*) into used
    from public.app_forum_replies
   where post_id = p_post_id and user_id = u.id;

  if used >= 3 then
    return jsonb_build_object('ok', false, 'error', '这条帖子你最多跟评 3 条');
  end if;

  insert into public.app_forum_replies (post_id, user_id, body)
  values (p_post_id, u.id, trim(p_body))
  returning id into newid;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

-- ------------------------------------------------------------
-- 4. 管理端
-- ------------------------------------------------------------
create or replace function public.api_admin_forum_delete(p_token text, p_id uuid)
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
  delete from public.app_forum_posts where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

create or replace function public.api_admin_forum_reply_delete(p_token text, p_id uuid)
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
  delete from public.app_forum_replies where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

-- 禁言面板用：所有人 + 当前禁言状态
create or replace function public.api_admin_users_for_mute(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid  uuid;
  me   uuid;
  rows jsonb;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  me := aid;

  delete from public.app_mutes where until is not null and until <= now();

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', u.id,
           'username', u.username,
           'name', coalesce(u.display_name, u.username),
           'role', u.role,
           'muted_until', m.until,
           'mute_reason', m.reason,
           'muted', (m.user_id is not null),
           'is_me', u.id = me
         ) order by u.created_at), '[]'::jsonb)
    into rows
    from public.app_users u
    left join public.app_mutes m on m.user_id = u.id;

  return jsonb_build_object('ok', true, 'users', rows);
end;
$$;

create or replace function public.api_admin_mute_users(
  p_token    text,
  p_user_ids uuid[],
  p_minutes  int,
  p_reason   text default ''
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  ids   uuid[];
  uid   uuid;
  until_ts timestamptz;
  cnt   int := 0;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  ids := coalesce(p_user_ids, '{}')::uuid[];
  if array_length(ids, 1) is null then
    return jsonb_build_object('ok', false, 'error', '请先勾选要禁言的人');
  end if;
  if array[aid] <@ ids then
    return jsonb_build_object('ok', false, 'error', '不能禁言自己');
  end if;

  until_ts := case when p_minutes is null then null else now() + (p_minutes || ' minutes')::interval end;

  foreach uid in array ids loop
    insert into public.app_mutes (user_id, until, reason)
    values (uid, until_ts, left(coalesce(p_reason, ''), 500))
    on conflict (user_id) do update
      set until = excluded.until,
          reason = excluded.reason,
          created_at = now();
    cnt := cnt + 1;
  end loop;

  return jsonb_build_object('ok', true, 'count', cnt);
end;
$$;

create or replace function public.api_admin_unmute(
  p_token    text,
  p_user_ids uuid[]
)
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
  if array_length(ids, 1) is null then
    return jsonb_build_object('ok', false, 'error', '请先勾选要解除的人');
  end if;

  delete from public.app_mutes where user_id = any(ids);
  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 5. 反馈：加防刷空行（字数和条数不变）
-- ------------------------------------------------------------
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
  err   text;
  rid   uuid;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  err := public._forum_body_check(p_body, 500, '反馈');
  if err is not null then
    return jsonb_build_object('ok', false, 'error', err);
  end if;
  body := trim(coalesce(p_body, ''));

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

-- ------------------------------------------------------------
-- 6. 权限
-- ------------------------------------------------------------
do $$
declare
  f text;
begin
  foreach f in array array[
    'api_forum_list(text)', 'api_forum_replies(text,uuid)', 'api_forum_post(text,text)',
    'api_forum_reply(text,uuid,text)',
    'api_admin_forum_delete(text,uuid)', 'api_admin_forum_reply_delete(text,uuid)',
    'api_admin_users_for_mute(text)', 'api_admin_mute_users(text,uuid[],int,text)',
    'api_admin_unmute(text,uuid[])',
    'api_feedback_add(text,text)'
  ] loop
    execute format('revoke all on function public.%s from public', f);
    execute format('grant execute on function public.%s to anon, authenticated', f);
  end loop;
end $$;

select '✅ v15 论坛 / 禁言 / 反馈防刷 已就绪' as result;


-- ==================== [0016] v16_象棋登录隔离.sql ====================

-- ============================================================
-- v16：象棋平台登录与班级平台隔离
--   ※ 象棋登录不再调用 api_login：不写 last_login_at、不写 login_count，
--     班级平台管理端的「最后登录」不受影响。
-- 用法：在 v15 之后整段粘贴 → Run。可重复执行。
-- ============================================================

create or replace function public.api_xq_login(p_username text, p_password text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  b    public.app_bans;
  tok  text;
begin
  if coalesce(trim(p_username), '') = '' or coalesce(p_password, '') = '' then
    return jsonb_build_object('ok', false, 'error', '请输入登录名和密码');
  end if;

  select * into u from public.app_users where username = lower(trim(p_username));

  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录名或密码不正确');
  end if;

  -- 已在班级平台被锁的账号，象棋这边也不放行（只读，不改计数）
  if u.locked_until is not null and u.locked_until > now() then
    return jsonb_build_object('ok', false, 'error', '密码错误次数过多，请稍后再试');
  end if;

  if extensions.crypt(p_password, u.password_hash) <> u.password_hash then
    return jsonb_build_object('ok', false, 'error', '登录名或密码不正确');
  end if;

  if u.status <> 'active' then
    return jsonb_build_object('ok', false, 'error', '这个账号已被停用，请联系管理员');
  end if;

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

  delete from public.app_sessions where expires_at < now();

  tok := encode(extensions.gen_random_bytes(32), 'hex');
  insert into public.app_sessions (token, user_id, expires_at)
  values (tok, u.id, now() + interval '12 hours');

  -- 注意：这里不更新 last_login_at / login_count，管理端看不到这次登录
  return jsonb_build_object('ok', true, 'token', tok, 'profile', public._profile_json(u));
end;
$$;

revoke all on function public.api_xq_login(text, text) from public;
grant execute on function public.api_xq_login(text, text) to anon, authenticated;

select '✅ v16 象棋登录已与班级平台隔离' as result;


-- ==================== [0017] v17_修复广告设置.sql ====================

-- ============================================================
-- v17：修复广告设置（管理端广告空白 / 保存报错）
--   线上数据库里这两个函数被旧版覆盖过：
--     · api_get_boot_info 不返回 ad_* 字段 → 管理端广告区空白
--     · api_admin_save_setting 不认 ad_* 键 → 保存报“不认识的设置项”
--   本文件用 广告改版.sql 里的正确版本重新覆盖回来。
-- 用法：整段粘贴 → Run。以后广告再出问题，重跑本文件即可。
-- ============================================================

create or replace function public.api_admin_save_setting(p_token text, p_key text, p_value text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid    uuid;
  k      text;
  v      text;
  maxlen int;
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
               'ad2_content', 'ad2_seconds', 'ad2_on', 'ad2_mode') then
    return jsonb_build_object('ok', false, 'error', '不认识的设置项：' || k);
  end if;

  if k = 'platform_status' then
    v := trim(v);
    if v not in ('run', 'update', 'down') then
      return jsonb_build_object('ok', false, 'error', '状态只能是 run / update / down');
    end if;
  end if;

  if k in ('ad_seconds', 'ad2_seconds') then
    v := trim(v);
    if v !~ '^[0-9]{1,3}$' then
      return jsonb_build_object('ok', false, 'error', '秒数填 1–999 的整数');
    end if;
    if v::int < 1 then
      return jsonb_build_object('ok', false, 'error', '秒数至少 1 秒');
    end if;
  end if;

  maxlen := case
              when k = 'sponsors' then 2000
              when k = 'changelog' then 3000
              when k = 'ad_price' then 3000
              when k in ('ad_content', 'ad2_content', 'appreciation') then 900000
              else 500
            end;

  if length(v) > maxlen then
    return jsonb_build_object('ok', false, 'error', '内容太长了');
  end if;

  insert into public.app_settings (key, value, updated_at)
  values (k, v, now())
  on conflict (key) do update set value = excluded.value, updated_at = now();

  return jsonb_build_object('ok', true);
end;
$$;

create or replace function public.api_get_boot_info()
returns jsonb
language sql
security definer
set search_path = public, extensions
stable
as $$
  select jsonb_build_object(
    'ok', true,
    'status',       coalesce((select value from public.app_settings where key = 'platform_status'), 'run'),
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
  );
$$;

revoke all on function public.api_admin_save_setting(text, text, text) from public;
revoke all on function public.api_get_boot_info() from public;
grant execute on function public.api_admin_save_setting(text, text, text) to anon, authenticated;
grant execute on function public.api_get_boot_info() to anon, authenticated;

select '✅ v17 广告设置已修复（管理端广告区会有内容，保存可用）' as result;


-- ==================== [0018] v18_邮件与论坛已读.sql ====================

-- ============================================================
-- v18：邮箱列表显示收件人 + 论坛「已读」功能
-- 用法：在 v17 之后整段粘贴 → Run。可重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 1. 管理端邮箱列表：指定邮件带上收件人名字
-- ------------------------------------------------------------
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
           (select count(*) from public.app_mail_replies r where r.mail_id = m.id) as reply_count,
           case when m.to_all then '[]'::jsonb else coalesce((
             select jsonb_agg(coalesce(u.display_name, u.username) order by coalesce(u.display_name, u.username))
               from public.app_mail_targets t
               join public.app_users u on u.id = t.user_id
              where t.mail_id = m.id
           ), '[]'::jsonb) end as targets
      from public.app_mails m
     order by m.created_at desc
     limit 100
  ) x;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

-- ------------------------------------------------------------
-- 2. 论坛已读
-- ------------------------------------------------------------
create table if not exists public.app_forum_reads (
  post_id    uuid        not null references public.app_forum_posts(id) on delete cascade,
  user_id    uuid        not null references public.app_users(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (post_id, user_id)
);

alter table public.app_forum_reads enable row level security;
revoke all on public.app_forum_reads from anon, authenticated;

-- 标记已读（管理员不算，也不会被记录）
create or replace function public.api_forum_read(p_token text, p_post_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u   public.app_users;
  out_names jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if u.role <> 'admin' and exists (select 1 from public.app_forum_posts where id = p_post_id) then
    insert into public.app_forum_reads (post_id, user_id)
    values (p_post_id, u.id)
    on conflict do nothing;
  end if;

  select coalesce(jsonb_agg(coalesce(ru.display_name, ru.username) order by r.created_at), '[]'::jsonb)
    into out_names
    from public.app_forum_reads r
    join public.app_users ru on ru.id = r.user_id
   where r.post_id = p_post_id
     and ru.role <> 'admin';

  return jsonb_build_object('ok', true, 'readers', out_names);
end;
$$;

-- 帖子列表带上「谁已读」（管理员排除）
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

-- ------------------------------------------------------------
-- 3. 权限
-- ------------------------------------------------------------
revoke all on function public.api_admin_mail_list(text) from public;
revoke all on function public.api_forum_read(text, uuid) from public;
revoke all on function public.api_forum_list(text) from public;

grant execute on function public.api_admin_mail_list(text) to anon, authenticated;
grant execute on function public.api_forum_read(text, uuid) to anon, authenticated;
grant execute on function public.api_forum_list(text) to anon, authenticated;

select '✅ v18 邮件收件人 + 论坛已读 已就绪' as result;


-- ==================== [0019] v19_论坛批量已读.sql ====================

-- ============================================================
-- v19：论坛「看见即已读」（批量）+ 配合右上角「发帖」
-- 用法：在 v18 之后整段粘贴 → Run。可重复执行。
-- ============================================================

-- 批量标记已读：打开论坛列表时一次标记所有看到的帖子
create or replace function public.api_forum_read_many(p_token text, p_ids uuid[])
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  ids  uuid[];
  pid  uuid;
  out  jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  ids := coalesce(p_ids, '{}')::uuid[];

  -- 管理员不算已读，也不记录
  if u.role <> 'admin' and array_length(ids, 1) is not null then
    foreach pid in array ids loop
      if exists (select 1 from public.app_forum_posts where id = pid) then
        insert into public.app_forum_reads (post_id, user_id)
        values (pid, u.id)
        on conflict do nothing;
      end if;
    end loop;
  end if;

  select coalesce(jsonb_object_agg(t.pid::text, t.names), '{}'::jsonb)
    into out
    from (
      select p.id as pid,
             coalesce((
               select jsonb_agg(x.nm order by x.cr)
                 from (
                   select coalesce(ru.display_name, ru.username) as nm, rd.created_at as cr
                     from public.app_forum_reads rd
                     join public.app_users ru on ru.id = rd.user_id
                    where rd.post_id = p.id and ru.role <> 'admin'
                 ) x
             ), '[]'::jsonb) as names
        from public.app_forum_posts p
       where p.id = any(ids)
    ) t;

  return jsonb_build_object('ok', true, 'readers', out);
end;
$$;

revoke all on function public.api_forum_read_many(text, uuid[]) from public;
grant execute on function public.api_forum_read_many(text, uuid[]) to anon, authenticated;

select '✅ v19 论坛批量已读 已就绪' as result;


-- ==================== [0020] v20_修复魔方类别.sql ====================

-- ============================================================
-- v20：修复「魔方教程类别不可用」
--   线上 api_admin_cube_save_tutorial 还写着「只能选二阶…全阶」的白名单，
--   所以金字塔/镜面/五魔方存不进去。改成按 app_cube_types 表校验。
-- 用法：在 v19 之后整段粘贴 → Run。可重复执行。
-- ============================================================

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

revoke all on function public.api_admin_cube_save_tutorial(text, uuid, text, text, text, boolean) from public;
grant execute on function public.api_admin_cube_save_tutorial(text, uuid, text, text, text, boolean) to anon, authenticated;

select '✅ v20 魔方类别校验已改为按类别表' as result;


-- ==================== [0021] v21_资料与勋章.sql ====================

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


-- ==================== [0022] v22_找人_已读_状态.sql ====================

-- ============================================================
-- v22：按用户名找人 + 已读名单可点 + 封禁/禁言状态显示
-- 用法：在 v21 之后整段粘贴 → Run。可重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 1. 按用户名精确找一个人（左下角搜索框用）
-- ------------------------------------------------------------
create or replace function public.api_find_user(p_token text, p_name text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  me  public.app_users;
  u   public.app_users;
  kw  text;
begin
  me := public._session_user(p_token);
  if me.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  kw := lower(trim(coalesce(p_name, '')));
  if kw = '' then
    return jsonb_build_object('ok', false, 'error', '请输入用户名');
  end if;

  select * into u from public.app_users where username = kw;
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '没有这个用户');
  end if;

  return jsonb_build_object('ok', true, 'user_id', u.id, 'name', coalesce(u.display_name, u.username));
end;
$$;

-- ------------------------------------------------------------
-- 2. 用户资料：补上封禁 / 禁言状态
-- ------------------------------------------------------------
create or replace function public.api_user_profile(p_token text, p_user_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  me   public.app_users;
  u    public.app_users;
  ban  public.app_bans;
  mu   timestamptz;
  mr   text;
  found boolean := false;
  muted boolean := false;
  muted_forever boolean := false;
begin
  me := public._session_user(p_token);
  if me.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into u from public.app_users where id = p_user_id;
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '这个人已经不存在了');
  end if;

  delete from public.app_bans where until is not null and until <= now();

  select * into ban from public.app_bans where user_id = u.id;

  select true, m.until, m.reason into found, mu, mr
    from public.app_mutes m where m.user_id = u.id;

  if coalesce(found, false) then
    if mu is null then            -- 永久禁言
      muted := true; muted_forever := true;
    elsif mu > now() then
      muted := true; muted_forever := false;
    end if;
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
      'is_me', u.id = me.id,
      'banned', ban.user_id is not null,
      'banned_forever', ban.user_id is not null and ban.until is null,
      'muted', muted,
      'muted_forever', muted_forever
    ),
    'medals', public._medals_of(u.id)
  );
end;
$$;

-- ------------------------------------------------------------
-- 3. 论坛列表：作者状态 + 已读名单带 id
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

  delete from public.app_bans where until is not null and until <= now();
  delete from public.app_mutes where until is not null and until <= now();

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', p.id,
           'body', p.body,
           'user_id', p.user_id,
           'author', coalesce(au.display_name, au.username),
           'author_role', au.role,
           'author_banned', (b.user_id is not null),
           'author_banned_forever', (b.user_id is not null and b.until is null),
           'author_muted', (mt.user_id is not null),
           'author_muted_forever', (mt.user_id is not null and mt.until is null),
           'is_mine', p.user_id = u.id,
           'created_at', to_char(p.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI'),
           'reply_count', (select count(*) from public.app_forum_replies r where r.post_id = p.id),
           'readers', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', ru.id,
                      'name', coalesce(ru.display_name, ru.username)
                    ) order by rd.created_at)
               from public.app_forum_reads rd
               join public.app_users ru on ru.id = rd.user_id
              where rd.post_id = p.id and ru.role <> 'admin'
           ), '[]'::jsonb)
         ) order by p.created_at desc), '[]'::jsonb)
    into rows
    from public.app_forum_posts p
    join public.app_users au on au.id = p.user_id
    left join public.app_bans b on b.user_id = p.user_id
    left join public.app_mutes mt on mt.user_id = p.user_id;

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

-- ------------------------------------------------------------
-- 4. 跟评列表：作者状态 + id
-- ------------------------------------------------------------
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

  delete from public.app_bans where until is not null and until <= now();
  delete from public.app_mutes where until is not null and until <= now();

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', r.id,
           'body', r.body,
           'user_id', r.user_id,
           'author', coalesce(au.display_name, au.username),
           'author_role', au.role,
           'author_banned', (b.user_id is not null),
           'author_banned_forever', (b.user_id is not null and b.until is null),
           'author_muted', (mt.user_id is not null),
           'author_muted_forever', (mt.user_id is not null and mt.until is null),
           'is_mine', r.user_id = u.id,
           'created_at', to_char(r.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
         ) order by r.created_at), '[]'::jsonb)
    into rows
    from public.app_forum_replies r
    join public.app_users au on au.id = r.user_id
    left join public.app_bans b on b.user_id = r.user_id
    left join public.app_mutes mt on mt.user_id = r.user_id
   where r.post_id = p_post_id;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

revoke all on function public.api_find_user(text, text) from public;
revoke all on function public.api_user_profile(text, uuid) from public;
revoke all on function public.api_forum_list(text) from public;
revoke all on function public.api_forum_replies(text, uuid) from public;

grant execute on function public.api_find_user(text, text) to anon, authenticated;
grant execute on function public.api_user_profile(text, uuid) to anon, authenticated;
grant execute on function public.api_forum_list(text) to anon, authenticated;
grant execute on function public.api_forum_replies(text, uuid) to anon, authenticated;

select '✅ v22 找人 / 已读可点 / 状态显示 已就绪' as result;


-- ==================== [0023] v23_加盟商与搜索.sql ====================

-- ============================================================
-- v23：加盟商平台 + 搜索改为按用户名模糊找
-- 用法：在 v22 之后整段粘贴 → Run。可重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 1. 加盟商
--    status: run 运行 / soon 即将上架 / off 已停运
-- ------------------------------------------------------------
create table if not exists public.app_vendors (
  id         uuid        primary key default gen_random_uuid(),
  name       text        not null,
  sub        text        not null default '',
  url        text        not null default '',
  status     text        not null default 'run' check (status in ('run', 'soon', 'off')),
  sort       int         not null default 100,
  created_at timestamptz not null default now()
);

alter table public.app_vendors enable row level security;
revoke all on public.app_vendors from anon, authenticated;

-- 加盟商条目由管理员在后台维护；这里不预置任何站点。

create or replace function public.api_vendors(p_token text)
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
           'id', v.id,
           'name', v.name,
           'sub', v.sub,
           'url', v.url,
           'status', v.status
         ) order by v.sort, v.created_at), '[]'::jsonb)
    into rows
    from public.app_vendors v;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

create or replace function public.api_admin_vendor_save(
  p_token  text,
  p_id     uuid,
  p_name   text,
  p_sub    text,
  p_url    text,
  p_status text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid  uuid;
  nm   text;
  st   text;
  ur   text;
  vid  uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  nm := trim(coalesce(p_name, ''));
  st := trim(coalesce(p_status, 'run'));
  ur := trim(coalesce(p_url, ''));

  if nm = '' then
    return jsonb_build_object('ok', false, 'error', '请填写加盟商名称');
  end if;
  if length(nm) > 20 then
    return jsonb_build_object('ok', false, 'error', '名称最多 20 个字');
  end if;
  if st not in ('run', 'soon', 'off') then
    return jsonb_build_object('ok', false, 'error', '状态只能是 运行 / 即将上架 / 已停运');
  end if;
  if st = 'run' and ur = '' then
    return jsonb_build_object('ok', false, 'error', '运行中的加盟商必须填超链接网址');
  end if;
  if ur <> '' and ur !~* '^https?://' then
    return jsonb_build_object('ok', false, 'error', '网址要以 http:// 或 https:// 开头');
  end if;
  if length(coalesce(p_sub, '')) > 40 then
    return jsonb_build_object('ok', false, 'error', '小字最多 40 个字');
  end if;

  if p_id is null then
    insert into public.app_vendors (name, sub, url, status, sort)
    values (left(nm, 20), coalesce(p_sub, ''), ur, st,
            coalesce((select max(sort) from public.app_vendors), 0) + 10)
    returning id into vid;
  else
    update public.app_vendors
       set name = left(nm, 20), sub = coalesce(p_sub, ''), url = ur, status = st
     where id = p_id
     returning id into vid;
    if vid is null then
      return jsonb_build_object('ok', false, 'error', '这个加盟商已经不存在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', vid);
end;
$$;

create or replace function public.api_admin_vendor_delete(p_token text, p_id uuid)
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
  delete from public.app_vendors where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 2. 找人：只按「用户名」模糊匹配，排除管理员，不匹配登录名
-- ------------------------------------------------------------
drop function if exists public.api_find_user(text, text);

create or replace function public.api_find_user(p_token text, p_name text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  me   public.app_users;
  kw   text;
  rows jsonb;
begin
  me := public._session_user(p_token);
  if me.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  kw := trim(coalesce(p_name, ''));
  if kw = '' then
    return jsonb_build_object('ok', false, 'error', '请输入用户名');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', u.id,
           'name', coalesce(u.display_name, u.username),
           'is_vip', u.role = 'vip'
         ) order by u.display_name), '[]'::jsonb)
    into rows
    from public.app_users u
   where u.role <> 'admin'
     and u.display_name ilike '%' || kw || '%';

  if jsonb_array_length(rows) = 0 then
    return jsonb_build_object('ok', false, 'error', '没有找到这个人');
  end if;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

revoke all on function public.api_vendors(text) from public;
revoke all on function public.api_admin_vendor_save(text, uuid, text, text, text, text) from public;
revoke all on function public.api_admin_vendor_delete(text, uuid) from public;
revoke all on function public.api_find_user(text, text) from public;

grant execute on function public.api_vendors(text) to anon, authenticated;
grant execute on function public.api_admin_vendor_save(text, uuid, text, text, text, text) to anon, authenticated;
grant execute on function public.api_admin_vendor_delete(text, uuid) to anon, authenticated;
grant execute on function public.api_find_user(text, text) to anon, authenticated;

select '✅ v23 加盟商 + 模糊找人 已就绪' as result;


-- ==================== [0024] v24_已读名单修复.sql ====================

-- ============================================================
-- v24：修「已读名单变成纯文本」
--   v19 的 api_forum_read_many 返回的是 ["张三","李四"] 这种字符串，
--   前端拿它刷新那一行，就把带 id 的按钮覆盖成了纯文本。
--   这里改成返回 [{"id":..., "name":...}]，跟 v22 的 api_forum_list 保持一致。
-- 用法：在 v23 之后整段粘贴 → Run。可重复执行。
-- ============================================================

create or replace function public.api_forum_read_many(p_token text, p_ids uuid[])
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  ids  uuid[];
  pid  uuid;
  out  jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  ids := coalesce(p_ids, '{}')::uuid[];

  if u.role <> 'admin' and array_length(ids, 1) is not null then
    foreach pid in array ids loop
      if exists (select 1 from public.app_forum_posts where id = pid) then
        insert into public.app_forum_reads (post_id, user_id)
        values (pid, u.id)
        on conflict do nothing;
      end if;
    end loop;
  end if;

  select coalesce(jsonb_object_agg(t.pid::text, t.names), '{}'::jsonb)
    into out
    from (
      select p.id as pid,
             coalesce((
               select jsonb_agg(jsonb_build_object(
                        'id', ru.id,
                        'name', coalesce(ru.display_name, ru.username)
                      ) order by rd.created_at)
                 from public.app_forum_reads rd
                 join public.app_users ru on ru.id = rd.user_id
                where rd.post_id = p.id and ru.role <> 'admin'
             ), '[]'::jsonb) as names
        from public.app_forum_posts p
       where p.id = any(ids)
    ) t;

  return jsonb_build_object('ok', true, 'readers', out);
end;
$$;

revoke all on function public.api_forum_read_many(text, uuid[]) from public;
grant execute on function public.api_forum_read_many(text, uuid[]) to anon, authenticated;

select '✅ v24 已读名单统一返回 {id,name}，不会再被刷成纯文本' as result;


-- ==================== [0025] v25_通用外部登录.sql ====================

-- ============================================================
-- v25：通用「外部平台登录」接口 api_ext_login
--   象棋、音乐这些加盟商平台都用它登录：
--   走班级平台同一套账号密码，但**不写** last_login_at / login_count，
--   管理端的「最后登录」不会被这些平台刷掉。
-- 用法：整段粘贴 → Run。可重复执行。（可选：不跑也能用，前端会自动退回 api_xq_login）
-- ============================================================

create or replace function public.api_ext_login(p_username text, p_password text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  b    public.app_bans;
  tok  text;
begin
  if coalesce(trim(p_username), '') = '' or coalesce(p_password, '') = '' then
    return jsonb_build_object('ok', false, 'error', '请输入登录名和密码');
  end if;

  select * into u from public.app_users where username = lower(trim(p_username));
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录名或密码不正确');
  end if;

  if u.locked_until is not null and u.locked_until > now() then
    return jsonb_build_object('ok', false, 'error', '密码错误次数过多，请稍后再试');
  end if;

  if extensions.crypt(p_password, u.password_hash) <> u.password_hash then
    return jsonb_build_object('ok', false, 'error', '登录名或密码不正确');
  end if;

  if u.status <> 'active' then
    return jsonb_build_object('ok', false, 'error', '这个账号已被停用，请联系管理员');
  end if;

  delete from public.app_bans where until is not null and until <= now();
  select * into b from public.app_bans where user_id = u.id;
  if b.user_id is not null then
    return jsonb_build_object('ok', false, 'banned', true, 'error', '账号已被封禁',
                              'until', b.until, 'reason', coalesce(b.reason, ''));
  end if;

  delete from public.app_sessions where expires_at < now();

  tok := encode(extensions.gen_random_bytes(32), 'hex');
  insert into public.app_sessions (token, user_id, expires_at)
  values (tok, u.id, now() + interval '12 hours');

  -- 注意：不更新 last_login_at / login_count
  return jsonb_build_object('ok', true, 'token', tok, 'profile', public._profile_json(u));
end;
$$;

revoke all on function public.api_ext_login(text, text) from public;
grant execute on function public.api_ext_login(text, text) to anon, authenticated;

select '✅ v25 通用外部登录已就绪（象棋 / 音乐等加盟商平台共用）' as result;


-- ==================== [0026] v26_防攻击.sql ====================

-- ============================================================
-- v26：防攻击（限流 + 自动停服 + 攻击日志）
--   规则：
--     · 每个 IP 每分钟超过 60 次 → 直接拒绝这个 IP
--     · 全站每分钟超过 120 次 → 自动把平台切成「停服」，只有管理员能进
--     · 停服后只能管理员到「平台状态」里手动改回「运行」
--     · 每次触发都记一条日志（时间 / IP / 次数）
--   用法：整段粘贴 → Run。可重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 1. 计数与日志表
-- ------------------------------------------------------------
create table if not exists public.app_rate (
  bucket    text        not null,
  minute_ts timestamptz not null,
  cnt       int         not null default 0,
  primary key (bucket, minute_ts)
);

create table if not exists public.app_attack_log (
  id         bigserial   primary key,
  ip         text        not null default '',
  kind       text        not null default '',     -- login / boot / ...
  cnt        int         not null default 0,
  note       text        not null default '',
  created_at timestamptz not null default now()
);
create index if not exists app_attack_log_time_idx on public.app_attack_log (created_at desc);

alter table public.app_rate       enable row level security;
alter table public.app_attack_log enable row level security;
revoke all on public.app_rate       from anon, authenticated;
revoke all on public.app_attack_log from anon, authenticated;

-- ------------------------------------------------------------
-- 2. 取客户端 IP（PostgREST 会把请求头放在 request.headers 里）
-- ------------------------------------------------------------
create or replace function public._client_ip()
returns text
language plpgsql
stable
as $$
declare
  hdr text;
  ip  text;
begin
  hdr := current_setting('request.headers', true);
  if hdr is null or hdr = '' then
    return 'local';
  end if;
  begin
    ip := (hdr::json ->> 'x-forwarded-for');
  exception when others then
    ip := null;
  end;
  if ip is null or ip = '' then
    ip := coalesce((hdr::json ->> 'x-real-ip'), 'unknown');
  end if;
  ip := split_part(ip, ',', 1);
  return trim(ip);
end;
$$;

revoke all on function public._client_ip() from public, anon, authenticated;

-- ------------------------------------------------------------
-- 3. 限流检查：返回 null 表示放行，返回文字表示拒绝
-- ------------------------------------------------------------
create or replace function public._guard_ok(p_kind text)
returns text
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  ip       text;
  mnt      timestamptz;
  ip_cnt   int;
  all_cnt  int;
  st       text;
  lim_ip   int := 60;      -- 单 IP 每分钟
  lim_all  int := 120;     -- 全站每分钟
begin
  mnt := date_trunc('minute', now());
  ip  := public._client_ip();

  -- 已停服：直接挡（管理员另外走 api_login 里的判断）
  st := coalesce((select value from public.app_settings where key = 'platform_status'), 'run');
  if st = 'down' then
    return '系统已停服，暂停使用';
  end if;

  -- 清掉 10 分钟前的计数，表不会涨
  delete from public.app_rate where minute_ts < now() - interval '10 minutes';

  insert into public.app_rate (bucket, minute_ts, cnt) values ('ip:' || ip, mnt, 1)
  on conflict (bucket, minute_ts) do update set cnt = public.app_rate.cnt + 1
  returning cnt into ip_cnt;

  insert into public.app_rate (bucket, minute_ts, cnt) values ('__all__', mnt, 1)
  on conflict (bucket, minute_ts) do update set cnt = public.app_rate.cnt + 1
  returning cnt into all_cnt;

  -- 单 IP 超限
  if ip_cnt > lim_ip then
    insert into public.app_attack_log (ip, kind, cnt, note)
    values (ip, p_kind, ip_cnt, '单个 IP 超过 ' || lim_ip || ' 次/分钟，已拦截');
    return '请求太频繁了，请稍后再试';
  end if;

  -- 全站超限 → 自动停服
  if all_cnt > lim_all then
    insert into public.app_attack_log (ip, kind, cnt, note)
    values (ip, p_kind, all_cnt, '全站超过 ' || lim_all || ' 次/分钟，已自动停服');

    insert into public.app_settings (key, value, updated_at)
    values ('platform_status', 'down', now())
    on conflict (key) do update set value = 'down', updated_at = now();

    return '访问量异常，系统已自动停服';
  end if;

  return null;
end;
$$;

revoke all on function public._guard_ok(text) from public, anon, authenticated;

-- ------------------------------------------------------------
-- 4. 把检查接进登录和开机信息（这两个是爬虫最爱打的）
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
  v_guard text;
begin
  v_guard := public._guard_ok('login');
  if v_guard is not null then
    return jsonb_build_object('ok', false, 'error', v_guard);
  end if;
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

-- ------------------------------------------------------------
-- 5. 管理端：看日志 / 清日志
-- ------------------------------------------------------------
create or replace function public.api_admin_attack_log(p_token text)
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
           'id', l.id,
           'ip', l.ip,
           'kind', case l.kind when 'login' then '登录' when 'boot' then '打开页面' else l.kind end,
           'cnt', l.cnt,
           'note', l.note,
           'at', to_char(l.created_at at time zone 'Asia/Shanghai', 'MM-DD HH24:MI')
         ) order by l.created_at desc), '[]'::jsonb)
    into rows
    from (select * from public.app_attack_log order by created_at desc limit 50) l;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

create or replace function public.api_admin_clear_attack_log(p_token text)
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
  delete from public.app_attack_log where id is not null;
  return jsonb_build_object('ok', true);
end;
$$;

revoke all on function public.api_admin_attack_log(text) from public;
revoke all on function public.api_admin_clear_attack_log(text) from public;
grant execute on function public.api_admin_attack_log(text) to anon, authenticated;
grant execute on function public.api_admin_clear_attack_log(text) to anon, authenticated;

select '✅ v26 限流 + 自动停服 + 攻击日志 已就绪（120 次/分钟触发）' as result;


-- ==================== [0027] v27_食堂与论坛分类.sql ====================

-- ============================================================
-- v27：本周食堂菜单 + 论坛分类（类贴吧）+ 类别申请
-- 用法：在 v26 之后整段粘贴 → Run。可重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 1. 食堂菜单（存 app_settings，支持图片）
-- ------------------------------------------------------------
create or replace function public.api_canteen_get(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  v text;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v := coalesce((select value from public.app_settings where key = 'canteen_menu'), '');
  return jsonb_build_object('ok', true, 'content', v);
end;
$$;

create or replace function public.api_admin_canteen_save(p_token text, p_content text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
  v   text;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v := coalesce(p_content, '');
  if length(v) > 900000 then
    return jsonb_build_object('ok', false, 'error', '内容太大了，请少放几张图');
  end if;

  insert into public.app_settings (key, value, updated_at)
  values ('canteen_menu', v, now())
  on conflict (key) do update set value = excluded.value, updated_at = now();

  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 2. 论坛分类
--    status: approved 已通过 / pending 待审核 / rejected 已拒绝
--    created_by 为空 = 官方创建
-- ------------------------------------------------------------
create table if not exists public.app_forum_cats (
  id         uuid        primary key default gen_random_uuid(),
  name       text        not null,
  sub        text        not null default '',
  status     text        not null default 'approved'
             check (status in ('approved', 'pending', 'rejected')),
  created_by uuid        references public.app_users(id) on delete set null,
  created_at timestamptz not null default now(),
  decided_at timestamptz
);

alter table public.app_forum_cats enable row level security;
revoke all on public.app_forum_cats from anon, authenticated;

alter table public.app_forum_posts add column if not exists cat_id uuid
  references public.app_forum_cats(id) on delete set null;
create index if not exists app_forum_posts_cat_idx on public.app_forum_posts (cat_id);

-- 类别列表（已通过的，带帖子数）
create or replace function public.api_forum_cats(p_token text)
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
           'id', c.id,
           'name', c.name,
           'sub', c.sub,
           'official', c.created_by is null,
           'creator', case when c.created_by is null then '官方'
                           else coalesce(cu.display_name, cu.username) end,
           'post_count', (select count(*) from public.app_forum_posts p where p.cat_id = c.id)
         ) order by c.created_at), '[]'::jsonb)
    into rows
    from public.app_forum_cats c
    left join public.app_users cu on cu.id = c.created_by
   where c.status = 'approved';

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

-- 我的申请（含已拒绝）
create or replace function public.api_forum_my_cats(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  rows jsonb;
  used int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', c.id, 'name', c.name, 'sub', c.sub, 'status', c.status,
           'at', to_char(c.created_at at time zone 'Asia/Shanghai', 'MM-DD HH24:MI')
         ) order by c.created_at desc), '[]'::jsonb)
    into rows
    from public.app_forum_cats c
   where c.created_by = u.id;

  select count(*) into used from public.app_forum_cats
   where created_by = u.id and created_at > now() - interval '7 days';

  return jsonb_build_object('ok', true, 'items', rows, 'used', used, 'limit', 2);
end;
$$;

-- 申请新增类别（7 天 2 个）
create or replace function public.api_forum_cat_apply(p_token text, p_name text, p_sub text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  nm    text;
  used  int;
  newid uuid;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  nm := trim(coalesce(p_name, ''));
  if nm = '' then
    return jsonb_build_object('ok', false, 'error', '请填写类别名称');
  end if;
  if length(nm) > 12 then
    return jsonb_build_object('ok', false, 'error', '类别名称最多 12 个字');
  end if;
  if length(coalesce(p_sub, '')) > 40 then
    return jsonb_build_object('ok', false, 'error', '小字最多 40 个字');
  end if;

  if exists (select 1 from public.app_forum_cats where name = nm) then
    return jsonb_build_object('ok', false, 'error', '已经有同名类别了');
  end if;

  select count(*) into used from public.app_forum_cats
   where created_by = u.id and created_at > now() - interval '7 days';
  if used >= 2 then
    return jsonb_build_object('ok', false, 'error', '7 天内最多申请 2 个类别，过几天再来吧');
  end if;

  insert into public.app_forum_cats (name, sub, status, created_by)
  values (left(nm, 12), coalesce(p_sub, ''), 'pending', u.id)
  returning id into newid;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

-- 管理端：所有类别（含待审核）
create or replace function public.api_admin_forum_cats(p_token text)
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
           'id', c.id,
           'name', c.name,
           'sub', c.sub,
           'status', c.status,
           'official', c.created_by is null,
           'creator', case when c.created_by is null then '官方'
                           else coalesce(cu.display_name, cu.username) end,
           'post_count', (select count(*) from public.app_forum_posts p where p.cat_id = c.id),
           'at', to_char(c.created_at at time zone 'Asia/Shanghai', 'MM-DD HH24:MI')
         ) order by (c.status = 'pending') desc, c.created_at desc), '[]'::jsonb)
    into rows
    from public.app_forum_cats c
    left join public.app_users cu on cu.id = c.created_by;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

-- 管理端：新建 / 修改（官方类别）
create or replace function public.api_admin_forum_cat_save(
  p_token text, p_id uuid, p_name text, p_sub text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid  uuid;
  nm   text;
  cid  uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  nm := trim(coalesce(p_name, ''));
  if nm = '' then
    return jsonb_build_object('ok', false, 'error', '请填写类别名称');
  end if;
  if length(nm) > 12 then
    return jsonb_build_object('ok', false, 'error', '类别名称最多 12 个字');
  end if;

  if exists (select 1 from public.app_forum_cats where name = nm and (p_id is null or id <> p_id)) then
    return jsonb_build_object('ok', false, 'error', '已经有同名类别了');
  end if;

  if p_id is null then
    insert into public.app_forum_cats (name, sub, status, created_by)
    values (left(nm, 12), coalesce(p_sub, ''), 'approved', null)
    returning id into cid;
  else
    update public.app_forum_cats
       set name = left(nm, 12), sub = coalesce(p_sub, ''), status = 'approved'
     where id = p_id
     returning id into cid;
    if cid is null then
      return jsonb_build_object('ok', false, 'error', '这个类别不存在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', cid);
end;
$$;

-- 管理端：同意 / 拒绝（拒绝保留，申请人能看到）
create or replace function public.api_admin_forum_cat_decide(p_token text, p_id uuid, p_approve boolean)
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

  update public.app_forum_cats
     set status = case when p_approve then 'approved' else 'rejected' end,
         decided_at = now()
   where id = p_id;

  if not found then
    return jsonb_build_object('ok', false, 'error', '这个类别不存在了');
  end if;

  return jsonb_build_object('ok', true, 'status', case when p_approve then 'approved' else 'rejected' end);
end;
$$;

create or replace function public.api_admin_forum_cat_delete(p_token text, p_id uuid)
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
  delete from public.app_forum_cats where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 3. 论坛列表：按类别筛选
--    p_scope: 'all' 全部 / 'public' 公共 / 类别 id
-- ------------------------------------------------------------
drop function if exists public.api_forum_list(text);

create or replace function public.api_forum_list(p_token text, p_scope text default 'all')
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  rows  jsonb;
  lim   int;
  used  int;
  sc    text;
  cid   uuid;
  cat   public.app_forum_cats;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  sc := coalesce(nullif(trim(p_scope), ''), 'all');
  if sc not in ('all', 'public') then
    begin
      cid := sc::uuid;
    exception when others then
      cid := null;
      sc := 'all';
    end;
  end if;

  if sc not in ('all', 'public') and cid is not null then
    select * into cat from public.app_forum_cats where id = cid and status = 'approved';
    if cat.id is null then
      return jsonb_build_object('ok', false, 'error', '这个类别不存在了');
    end if;
  end if;

  delete from public.app_bans  where until is not null and until <= now();
  delete from public.app_mutes where until is not null and until <= now();

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', p.id,
           'body', p.body,
           'user_id', p.user_id,
           'cat_id', p.cat_id,
           'cat_name', ct.name,
           'author', coalesce(au.display_name, au.username),
           'author_role', au.role,
           'author_banned', (b.user_id is not null),
           'author_banned_forever', (b.user_id is not null and b.until is null),
           'author_muted', (mt.user_id is not null),
           'author_muted_forever', (mt.user_id is not null and mt.until is null),
           'is_mine', p.user_id = u.id,
           'created_at', to_char(p.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI'),
           'reply_count', (select count(*) from public.app_forum_replies r where r.post_id = p.id),
           'readers', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', ru.id,
                      'name', coalesce(ru.display_name, ru.username)
                    ) order by rd.created_at)
               from public.app_forum_reads rd
               join public.app_users ru on ru.id = rd.user_id
              where rd.post_id = p.id and ru.role <> 'admin'
           ), '[]'::jsonb)
         ) order by p.created_at desc), '[]'::jsonb)
    into rows
    from public.app_forum_posts p
    join public.app_users au on au.id = p.user_id
    left join public.app_forum_cats ct on ct.id = p.cat_id
    left join public.app_bans b on b.user_id = p.user_id
    left join public.app_mutes mt on mt.user_id = p.user_id
   where (sc = 'all')
      or (sc = 'public' and p.cat_id is null)
      or (cid is not null and p.cat_id = cid);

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
    'muted', public._mute_msg(u.id),
    'scope', case when cid is not null then cid::text else sc end,
    'cat', case when cat.id is not null then jsonb_build_object(
             'id', cat.id, 'name', cat.name, 'sub', cat.sub,
             'official', cat.created_by is null,
             'creator', case when cat.created_by is null then '官方'
                             else (select coalesce(display_name, username) from public.app_users where id = cat.created_by) end
           ) else null end
  );
end;
$$;

-- 发帖带类别
drop function if exists public.api_forum_post(text, text);

create or replace function public.api_forum_post(p_token text, p_body text, p_cat_id uuid default null)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  err   text;
  lim   int;
  used  int;
  muted text;
  newid uuid;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  muted := public._mute_msg(u.id);
  if muted is not null then
    return jsonb_build_object('ok', false, 'error', muted);
  end if;

  if p_cat_id is not null
     and not exists (select 1 from public.app_forum_cats where id = p_cat_id and status = 'approved') then
    return jsonb_build_object('ok', false, 'error', '这个类别不存在了');
  end if;

  err := public._forum_body_check(p_body, 200, '帖子');
  if err is not null then
    return jsonb_build_object('ok', false, 'error', err);
  end if;

  lim := case when u.role = 'vip' then 5 else 3 end;
  select count(*) into used
    from public.app_forum_posts
   where user_id = u.id
     and (created_at at time zone 'Asia/Shanghai')::date
         = (now() at time zone 'Asia/Shanghai')::date;

  if used >= lim then
    return jsonb_build_object('ok', false, 'error', '今天已经发了 ' || lim || ' 条，明天再来吧');
  end if;

  insert into public.app_forum_posts (user_id, body, cat_id)
  values (u.id, trim(p_body), p_cat_id)
  returning id into newid;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

-- ------------------------------------------------------------
-- 4. 权限
-- ------------------------------------------------------------
do $$
declare
  f text;
begin
  foreach f in array array[
    'api_canteen_get(text)', 'api_admin_canteen_save(text,text)',
    'api_forum_cats(text)', 'api_forum_my_cats(text)', 'api_forum_cat_apply(text,text,text)',
    'api_admin_forum_cats(text)', 'api_admin_forum_cat_save(text,uuid,text,text)',
    'api_admin_forum_cat_decide(text,uuid,boolean)', 'api_admin_forum_cat_delete(text,uuid)',
    'api_forum_list(text,text)', 'api_forum_post(text,text,uuid)'
  ] loop
    execute format('revoke all on function public.%s from public', f);
    execute format('grant execute on function public.%s to anon, authenticated', f);
  end loop;
end $$;

select '✅ v27 食堂菜单 + 论坛分类 已就绪' as result;


-- ==================== [0028] v28_热点投稿与点赞.sql ====================

-- ============================================================
-- v28：公告小字 + 学生投稿热点 + 论坛点赞 + 免广告白名单
-- 用法：在 v27 之后整段粘贴 → Run。可重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 1. 公告加「小字」
-- ------------------------------------------------------------
alter table public.app_announcements add column if not exists sub text not null default '';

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
    select id, title, coalesce(sub, '') as sub, content, pinned, author, created_at, updated_at
      from public.app_announcements
     order by pinned desc, created_at desc
     limit 100
  ) x;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

drop function if exists public.api_admin_save_announcement(text, uuid, text, text, boolean);

create or replace function public.api_admin_save_announcement(
  p_token   text,
  p_id      uuid,
  p_title   text,
  p_content text,
  p_sub     text default '',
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
  sb    text;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if coalesce(trim(p_title), '') = '' or coalesce(trim(p_content), '') = '' then
    return jsonb_build_object('ok', false, 'error', '标题和正文都不能为空');
  end if;

  sb := trim(coalesce(p_sub, ''));
  if length(sb) > 40 then
    return jsonb_build_object('ok', false, 'error', '小字最多 40 个字');
  end if;

  select * into me from public.app_users where id = aid;

  if p_id is null then
    insert into public.app_announcements (title, sub, content, pinned, author)
    values (trim(p_title), sb, trim(p_content), coalesce(p_pinned, false), me.display_name)
    returning id into newid;
  else
    update public.app_announcements
       set title = trim(p_title),
           sub = sb,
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

-- ------------------------------------------------------------
-- 2. 学生投稿热点（每周 3 次，需审核）
-- ------------------------------------------------------------
create table if not exists public.app_news_applies (
  id         uuid        primary key default gen_random_uuid(),
  user_id    uuid        not null references public.app_users(id) on delete cascade,
  title      text        not null,
  sub        text        not null default '',
  content    text        not null default '',
  status     text        not null default 'pending' check (status in ('pending', 'approved', 'rejected')),
  created_at timestamptz not null default now(),
  decided_at timestamptz
);
create index if not exists app_news_applies_idx on public.app_news_applies (status, created_at desc);

alter table public.app_news_applies enable row level security;
revoke all on public.app_news_applies from anon, authenticated;

create or replace function public.api_news_apply(
  p_token   text,
  p_title   text,
  p_sub     text,
  p_content text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  tt    text;
  sb    text;
  used  int;
  newid uuid;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  tt := trim(coalesce(p_title, ''));
  sb := trim(coalesce(p_sub, ''));

  if tt = '' then
    return jsonb_build_object('ok', false, 'error', '标题不能为空');
  end if;
  if length(tt) > 40 then
    return jsonb_build_object('ok', false, 'error', '标题最多 40 个字');
  end if;
  if length(sb) > 40 then
    return jsonb_build_object('ok', false, 'error', '小字最多 40 个字');
  end if;
  if length(coalesce(p_content, '')) > 2000 then
    return jsonb_build_object('ok', false, 'error', '正文最多 2000 字');
  end if;

  select count(*) into used from public.app_news_applies
   where user_id = u.id and created_at > now() - interval '7 days';
  if used >= 3 then
    return jsonb_build_object('ok', false, 'error', '7 天内最多投稿 3 次，下周再来吧');
  end if;

  insert into public.app_news_applies (user_id, title, sub, content)
  values (u.id, left(tt, 40), left(sb, 40), coalesce(p_content, ''))
  returning id into newid;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

create or replace function public.api_news_my_applies(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  rows jsonb;
  used int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', a.id, 'title', a.title, 'sub', a.sub, 'status', a.status,
           'at', to_char(a.created_at at time zone 'Asia/Shanghai', 'MM-DD HH24:MI')
         ) order by a.created_at desc), '[]'::jsonb)
    into rows
    from public.app_news_applies a where a.user_id = u.id;

  select count(*) into used from public.app_news_applies
   where user_id = u.id and created_at > now() - interval '7 days';

  return jsonb_build_object('ok', true, 'items', rows, 'used', used, 'limit', 3);
end;
$$;

create or replace function public.api_admin_news_applies(p_token text)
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
           'id', a.id, 'title', a.title, 'sub', a.sub, 'content', a.content, 'status', a.status,
           'who', coalesce(u.display_name, u.username), 'login', u.username,
           'at', to_char(a.created_at at time zone 'Asia/Shanghai', 'MM-DD HH24:MI')
         ) order by (a.status = 'pending') desc, a.created_at desc), '[]'::jsonb)
    into rows
    from public.app_news_applies a
    join public.app_users u on u.id = a.user_id;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

-- 同意 → 直接进班级热点；拒绝 → 保留记录
create or replace function public.api_admin_news_decide(p_token text, p_id uuid, p_approve boolean)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
  a   public.app_news_applies;
  who public.app_users;
  newid uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into a from public.app_news_applies where id = p_id;
  if a.id is null then
    return jsonb_build_object('ok', false, 'error', '这条投稿不存在了');
  end if;

  if p_approve then
    select * into who from public.app_users where id = a.user_id;

    insert into public.app_announcements (title, sub, content, pinned, author)
    values (a.title, a.sub,
            case when trim(a.content) = '' then a.title else a.content end,
            false, coalesce(who.display_name, who.username))
    returning id into newid;

    update public.app_news_applies
       set status = 'approved', decided_at = now()
     where id = p_id;
  else
    update public.app_news_applies
       set status = 'rejected', decided_at = now()
     where id = p_id;
  end if;

  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 3. 论坛点赞
-- ------------------------------------------------------------
create table if not exists public.app_forum_likes (
  post_id    uuid        not null references public.app_forum_posts(id) on delete cascade,
  user_id    uuid        not null references public.app_users(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (post_id, user_id)
);

alter table public.app_forum_likes enable row level security;
revoke all on public.app_forum_likes from anon, authenticated;

create or replace function public.api_forum_like(p_token text, p_post_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  liked boolean;
  cnt   int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if not exists (select 1 from public.app_forum_posts where id = p_post_id) then
    return jsonb_build_object('ok', false, 'error', '这条帖子已经不存在了');
  end if;

  if exists (select 1 from public.app_forum_likes where post_id = p_post_id and user_id = u.id) then
    delete from public.app_forum_likes where post_id = p_post_id and user_id = u.id;
    liked := false;
  else
    insert into public.app_forum_likes (post_id, user_id) values (p_post_id, u.id);
    liked := true;
  end if;

  select count(*) into cnt from public.app_forum_likes where post_id = p_post_id;
  return jsonb_build_object('ok', true, 'liked', liked, 'count', cnt);
end;
$$;

-- 谁赞了我的帖子（论坛右上角的消息）
create or replace function public.api_forum_my_likes(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  rows jsonb;
  cnt  int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'post_id', l.post_id,
           'post_body', left(p.body, 40),
           'from_id', l.user_id,
           'from_name', coalesce(fu.display_name, fu.username),
           'at', to_char(l.created_at at time zone 'Asia/Shanghai', 'MM-DD HH24:MI')
         ) order by l.created_at desc), '[]'::jsonb)
    into rows
    from public.app_forum_likes l
    join public.app_forum_posts p on p.id = l.post_id
    join public.app_users fu on fu.id = l.user_id
   where p.user_id = u.id;

  select count(*) into cnt
    from public.app_forum_likes l
    join public.app_forum_posts p on p.id = l.post_id
   where p.user_id = u.id;

  return jsonb_build_object('ok', true, 'items', rows, 'total', cnt);
end;
$$;

-- 帖子列表带点赞数 / 我是否赞过
create or replace function public.api_forum_list(p_token text, p_scope text default 'all')
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  rows  jsonb;
  lim   int;
  used  int;
  sc    text;
  cid   uuid;
  cat   public.app_forum_cats;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  sc := coalesce(nullif(trim(p_scope), ''), 'all');
  if sc not in ('all', 'public') then
    begin
      cid := sc::uuid;
    exception when others then
      cid := null;
      sc := 'all';
    end;
  end if;

  if sc not in ('all', 'public') and cid is not null then
    select * into cat from public.app_forum_cats where id = cid and status = 'approved';
    if cat.id is null then
      return jsonb_build_object('ok', false, 'error', '这个类别不存在了');
    end if;
  end if;

  delete from public.app_bans  where until is not null and until <= now();
  delete from public.app_mutes where until is not null and until <= now();

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', p.id,
           'body', p.body,
           'user_id', p.user_id,
           'cat_id', p.cat_id,
           'cat_name', ct.name,
           'author', coalesce(au.display_name, au.username),
           'author_role', au.role,
           'author_banned', (b.user_id is not null),
           'author_banned_forever', (b.user_id is not null and b.until is null),
           'author_muted', (mt.user_id is not null),
           'author_muted_forever', (mt.user_id is not null and mt.until is null),
           'is_mine', p.user_id = u.id,
           'created_at', to_char(p.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI'),
           'reply_count', (select count(*) from public.app_forum_replies r where r.post_id = p.id),
           'like_count', (select count(*) from public.app_forum_likes lk where lk.post_id = p.id),
           'liked', exists (select 1 from public.app_forum_likes lk where lk.post_id = p.id and lk.user_id = u.id),
           'readers', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', ru.id,
                      'name', coalesce(ru.display_name, ru.username)
                    ) order by rd.created_at)
               from public.app_forum_reads rd
               join public.app_users ru on ru.id = rd.user_id
              where rd.post_id = p.id and ru.role <> 'admin'
           ), '[]'::jsonb)
         ) order by p.created_at desc), '[]'::jsonb)
    into rows
    from public.app_forum_posts p
    join public.app_users au on au.id = p.user_id
    left join public.app_forum_cats ct on ct.id = p.cat_id
    left join public.app_bans b on b.user_id = p.user_id
    left join public.app_mutes mt on mt.user_id = p.user_id
   where (sc = 'all')
      or (sc = 'public' and p.cat_id is null)
      or (cid is not null and p.cat_id = cid);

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
    'muted', public._mute_msg(u.id),
    'scope', case when cid is not null then cid::text else sc end,
    'cat', case when cat.id is not null then jsonb_build_object(
             'id', cat.id, 'name', cat.name, 'sub', cat.sub,
             'official', cat.created_by is null,
             'creator', case when cat.created_by is null then '官方'
                             else (select coalesce(display_name, username) from public.app_users where id = cat.created_by) end
           ) else null end
  );
end;
$$;

-- ------------------------------------------------------------
-- 4. 免广告白名单
-- ------------------------------------------------------------
alter table public.app_users add column if not exists ad_free_login boolean not null default false;
alter table public.app_users add column if not exists ad_free_grid  boolean not null default false;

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
    'bio_set_at',    u.bio_set_at,
    'ad_free_login', u.ad_free_login,
    'ad_free_grid',  u.ad_free_grid
  );
$$;

create or replace function public.api_admin_ad_free_list(p_token text)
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
           'id', u.id,
           'name', coalesce(u.display_name, u.username),
           'username', u.username,
           'role', u.role,
           'login_free', u.ad_free_login,
           'grid_free', u.ad_free_grid
         ) order by u.created_at), '[]'::jsonb)
    into rows
    from public.app_users u;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

create or replace function public.api_admin_set_ad_free(
  p_token  text,
  p_user_id uuid,
  p_login  boolean,
  p_grid   boolean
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

  update public.app_users
     set ad_free_login = coalesce(p_login, false),
         ad_free_grid  = coalesce(p_grid, false)
   where id = p_user_id;

  if not found then
    return jsonb_build_object('ok', false, 'error', '这个账号不存在了');
  end if;

  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 5. 权限
-- ------------------------------------------------------------
do $$
declare
  f text;
begin
  foreach f in array array[
    'api_list_announcements(text)',
    'api_admin_save_announcement(text,uuid,text,text,text,boolean)',
    'api_news_apply(text,text,text,text)', 'api_news_my_applies(text)',
    'api_admin_news_applies(text)', 'api_admin_news_decide(text,uuid,boolean)',
    'api_forum_like(text,uuid)', 'api_forum_my_likes(text)',
    'api_forum_list(text,text)',
    'api_admin_ad_free_list(text)', 'api_admin_set_ad_free(text,uuid,boolean,boolean)'
  ] loop
    execute format('revoke all on function public.%s from public', f);
    execute format('grant execute on function public.%s to anon, authenticated', f);
  end loop;
end $$;

select '✅ v28 公告小字 + 投稿热点 + 点赞 + 免广告 已就绪' as result;


-- ==================== [0029] v29_App免登录.sql ====================

-- ============================================================
-- v29：App 免登录（30 天滑动续期）
-- ------------------------------------------------------------
-- 做的事：
--   1) 把登录逻辑收进 _login_core(登录名, 密码, 有效天数)，只维护一份
--   2) api_login 保持 7 天（网页版行为不变）
--   3) api_login_keep 30 天（App 用）
--   4) api_resume 静默续期：校验 token，把有效期再推到 30 天后，返回 profile
-- 全部可以重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 1. 登录内核
-- ------------------------------------------------------------
create or replace function public._login_core(p_username text, p_password text, p_days int)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u        public.app_users;
  b        public.app_bans;
  tok      text;
  fails    int;
  wait_min int;
  st       text;
  v_guard  text;
begin
  v_guard := public._guard_ok('login');
  if v_guard is not null then
    return jsonb_build_object('ok', false, 'error', v_guard);
  end if;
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
  values (tok, u.id, now() + (greatest(coalesce(p_days, 7), 1) || ' days')::interval);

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
-- 2. 网页版登录：仍是 7 天
-- ------------------------------------------------------------
create or replace function public.api_login(p_username text, p_password text)
returns jsonb
language sql
security definer
set search_path = public, extensions
as $$
  select public._login_core(p_username, p_password, 7);
$$;

-- ------------------------------------------------------------
-- 3. App 登录：30 天
-- ------------------------------------------------------------
create or replace function public.api_login_keep(p_username text, p_password text)
returns jsonb
language sql
security definer
set search_path = public, extensions
as $$
  select public._login_core(p_username, p_password, 30);
$$;

-- ------------------------------------------------------------
-- 4. 静默续期：App 每次启动调用，有效期往后推 30 天
-- ------------------------------------------------------------
create or replace function public.api_resume(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  s  public.app_sessions;
  u  public.app_users;
  st text;
begin
  if coalesce(p_token, '') = '' then
    return jsonb_build_object('ok', false, 'error', '登录状态已失效');
  end if;

  select * into s from public.app_sessions
   where token = p_token and expires_at > now();

  if s.token is null then
    return jsonb_build_object('ok', false, 'error', '登录状态已失效');
  end if;

  select * into u from public.app_users where id = s.user_id;
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '这个账号已不存在');
  end if;

  if u.status <> 'active' then
    return jsonb_build_object('ok', false, 'error', '这个账号已被停用，请联系管理员');
  end if;

  delete from public.app_bans where until is not null and until <= now();
  if exists (select 1 from public.app_bans where user_id = u.id) then
    return jsonb_build_object('ok', false, 'banned', true, 'error', '账号已被封禁');
  end if;

  if u.role <> 'admin' then
    st := coalesce(public._setting('platform_status'), 'run');
    if st = 'update' then
      return jsonb_build_object('ok', false, 'error', '系统正在更新中，请稍后再试');
    end if;
    if st = 'down' then
      return jsonb_build_object('ok', false, 'error', '系统已停服，请稍后再试');
    end if;
  end if;

  -- 滑动续期：每次打开都往后推 30 天
  update public.app_sessions
     set expires_at = now() + interval '30 days'
   where token = p_token;

  return jsonb_build_object('ok', true, 'token', p_token, 'profile', public._profile_json(u));
end;
$$;

-- ------------------------------------------------------------
-- 5. 权限
-- ------------------------------------------------------------
revoke all on function public._login_core(text, text, int) from public, anon, authenticated;
revoke all on function public.api_login(text, text)         from public;
revoke all on function public.api_login_keep(text, text)    from public;
revoke all on function public.api_resume(text)              from public;

grant execute on function public.api_login(text, text)      to anon, authenticated;
grant execute on function public.api_login_keep(text, text) to anon, authenticated;
grant execute on function public.api_resume(text)           to anon, authenticated;


-- ==================== [0030] v30_毛玻璃导航.sql ====================

-- ============================================================
-- v30：会员方案可勾选「毛玻璃悬空导航」
-- ------------------------------------------------------------
-- 用途：不是所有会员都有毛玻璃悬空底栏，而是方案里勾了才给。
--   1) 方案表加一列 glass_nav
--   2) 建/改方案时可以带上这个开关
--   3) 会员页接口返回 glass_nav，前端据此决定底栏样式
--   4) 登录资料里带上 glass_nav，登录后立刻生效
-- 可重复执行。
-- ============================================================

alter table public.app_member_plans
  add column if not exists glass_nav boolean not null default false;

-- ------------------------------------------------------------
-- 1. 建 / 改方案（签名多了一个 p_glass，所以先删旧的）
-- ------------------------------------------------------------
drop function if exists public.api_admin_member_plan_save(text, uuid, text);

create or replace function public.api_admin_member_plan_save(
  p_token text,
  p_id    uuid,
  p_name  text,
  p_glass boolean default false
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
    return jsonb_build_object('ok', false, 'error', '请填写方案名称');
  end if;
  if length(nm) > 30 then
    return jsonb_build_object('ok', false, 'error', '方案名称最多 30 个字');
  end if;

  if p_id is null then
    insert into public.app_member_plans (name, sort, glass_nav)
    values (nm, coalesce((select max(sort) from public.app_member_plans), 0) + 10,
            coalesce(p_glass, false))
    returning id into newid;
  else
    update public.app_member_plans
       set name = nm, glass_nav = coalesce(p_glass, false)
     where id = p_id
     returning id into newid;
    if newid is null then
      return jsonb_build_object('ok', false, 'error', '这个方案已经不存在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', newid, 'glass_nav', coalesce(p_glass, false));
end;
$$;

revoke all on function public.api_admin_member_plan_save(text, uuid, text, boolean) from public;
grant execute on function public.api_admin_member_plan_save(text, uuid, text, boolean) to anon, authenticated;

-- ------------------------------------------------------------
-- 2. 会员页：方案带回 glass_nav，另给我的方案是否带玻璃
-- ------------------------------------------------------------
create or replace function public.api_member_page(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  rows  jsonb;
  myg   boolean;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id',    p.id,
           'name',  p.name,
           'sort',  p.sort,
           'glass_nav', coalesce(p.glass_nav, false),
           'users', (select count(*) from public.app_users x where x.member_plan_id = p.id),
           'members', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', x.id,
                      'name', coalesce(x.display_name, x.username),
                      'username', x.username
                    ) order by coalesce(x.display_name, x.username))
               from public.app_users x where x.member_plan_id = p.id
           ), '[]'::jsonb),
           'items', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', c.id, 'title', c.title, 'content', c.content
                    ) order by c.created_at)
               from public.app_member_cards c where c.plan_id = p.id
           ), '[]'::jsonb)
         ) order by p.sort, p.created_at), '[]'::jsonb)
    into rows
    from public.app_member_plans p;

  select coalesce(p.glass_nav, false) into myg
    from public.app_member_plans p where p.id = u.member_plan_id;

  return jsonb_build_object(
    'ok', true,
    'plans', rows,
    'my_plan_id', u.member_plan_id,
    'my_glass', coalesce(myg, false)
  );
end;
$$;

revoke all on function public.api_member_page(text) from public;
grant execute on function public.api_member_page(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 3. 登录资料里带上 glass_nav（登录 / 免登录续期都立刻生效）
-- ------------------------------------------------------------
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
    'glass_nav',        coalesce((select p.glass_nav from public.app_member_plans p where p.id = u.member_plan_id), false),
    'gender',        u.gender,
    'gender_set_at', u.gender_set_at,
    'birth_year',    u.birth_year,
    'birth_month',   u.birth_month,
    'birth_day',     u.birth_day,
    'birthday_set_at', u.birthday_set_at,
    'bio',           u.bio,
    'bio_set_at',    u.bio_set_at,
    'ad_free_login', u.ad_free_login,
    'ad_free_grid',  u.ad_free_grid
  );
$$;


-- ==================== [0031] v31_资料提示.sql ====================

-- ============================================================
-- v31：新用户资料提示
-- ------------------------------------------------------------
-- 用途：性别 / 生日 / 个性签名三项都没填的账号，进站时弹一次「完善资料」。
--   点了右上角 X 之后，记一个标记，这个账号以后不再弹。
--   只要填了任意一项，就不弹。
-- 可重复执行。
-- ============================================================

alter table public.app_users
  add column if not exists profile_prompted boolean not null default false;

-- ------------------------------------------------------------
-- 1. 记下「已经提示过了，不再弹」
-- ------------------------------------------------------------
create or replace function public.api_profile_prompted(p_token text)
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

  update public.app_users
     set profile_prompted = true
   where id = u.id;

  return jsonb_build_object('ok', true);
end;
$$;

revoke all on function public.api_profile_prompted(text) from public;
grant execute on function public.api_profile_prompted(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 2. 登录资料里带上 profile_prompted
-- ------------------------------------------------------------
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
    'glass_nav',        coalesce((select p.glass_nav from public.app_member_plans p where p.id = u.member_plan_id), false),
    'gender',        u.gender,
    'gender_set_at', u.gender_set_at,
    'birth_year',    u.birth_year,
    'birth_month',   u.birth_month,
    'birth_day',     u.birth_day,
    'birthday_set_at', u.birthday_set_at,
    'bio',           u.bio,
    'bio_set_at',    u.bio_set_at,
    'profile_prompted', coalesce(u.profile_prompted, false),
    'ad_free_login', u.ad_free_login,
    'ad_free_grid',  u.ad_free_grid
  );
$$;


-- ==================== [0032] v32_排行榜与分页状态.sql ====================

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


-- ==================== [0033] v33_作业与会员开关.sql ====================

-- ============================================================
-- v33：作业模块 + 会员方案新开关 + 会员页状态
-- ------------------------------------------------------------
-- 1) 会员方案加两列：
--      can_view_homework  勾了才能看「更多 → 作业」
--      black_orange       勾了才出现「黑橙」主题
-- 2) 建/改方案可以带这两个开关；会员页、登录资料都带回前端
-- 3) 作业：总名称 → 分支（名字 + 文字/图片），跟魔方调试一个路子，
--    但没有收费档，权限只看会员方案上的「查看作业」
-- 4) 平台状态多一个「会员」：运行 / 停运 / 隐藏
-- 5) 配色白名单加 heicheng（黑橙）
-- 全部可重复执行，旧数据不受影响（新列默认 false）。
-- ============================================================

-- ------------------------------------------------------------
-- 0. 会员方案加列
-- ------------------------------------------------------------
alter table public.app_member_plans
  add column if not exists can_view_homework boolean not null default false;
alter table public.app_member_plans
  add column if not exists black_orange boolean not null default false;

-- ------------------------------------------------------------
-- 1. 建 / 改方案（多两个开关，先删旧的 4 参数版本）
-- ------------------------------------------------------------
drop function if exists public.api_admin_member_plan_save(text, uuid, text, boolean);

create or replace function public.api_admin_member_plan_save(
  p_token        text,
  p_id           uuid,
  p_name         text,
  p_glass        boolean default false,
  p_homework     boolean default false,
  p_black_orange boolean default false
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
    return jsonb_build_object('ok', false, 'error', '请填写方案名称');
  end if;
  if length(nm) > 30 then
    return jsonb_build_object('ok', false, 'error', '方案名称最多 30 个字');
  end if;

  if p_id is null then
    insert into public.app_member_plans (name, sort, glass_nav, can_view_homework, black_orange)
    values (nm,
            coalesce((select max(sort) from public.app_member_plans), 0) + 10,
            coalesce(p_glass, false),
            coalesce(p_homework, false),
            coalesce(p_black_orange, false))
    returning id into newid;
  else
    update public.app_member_plans
       set name              = nm,
           glass_nav         = coalesce(p_glass, false),
           can_view_homework = coalesce(p_homework, false),
           black_orange      = coalesce(p_black_orange, false)
     where id = p_id
     returning id into newid;
    if newid is null then
      return jsonb_build_object('ok', false, 'error', '这个方案已经不存在了');
    end if;
  end if;

  return jsonb_build_object(
    'ok', true,
    'id', newid,
    'glass_nav', coalesce(p_glass, false),
    'can_view_homework', coalesce(p_homework, false),
    'black_orange', coalesce(p_black_orange, false)
  );
end;
$$;

revoke all on function public.api_admin_member_plan_save(text, uuid, text, boolean, boolean, boolean) from public;
grant execute on function public.api_admin_member_plan_save(text, uuid, text, boolean, boolean, boolean) to anon, authenticated;

-- ------------------------------------------------------------
-- 2. 会员页：方案带回两个开关；我的方案是否带
-- ------------------------------------------------------------
create or replace function public.api_member_page(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u      public.app_users;
  rows   jsonb;
  myg    boolean;
  myhw   boolean;
  mybo   boolean;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id',    p.id,
           'name',  p.name,
           'sort',  p.sort,
           'glass_nav', coalesce(p.glass_nav, false),
           'can_view_homework', coalesce(p.can_view_homework, false),
           'black_orange', coalesce(p.black_orange, false),
           'users', (select count(*) from public.app_users x where x.member_plan_id = p.id),
           'members', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', x.id,
                      'name', coalesce(x.display_name, x.username),
                      'username', x.username
                    ) order by coalesce(x.display_name, x.username))
               from public.app_users x where x.member_plan_id = p.id
           ), '[]'::jsonb),
           'items', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', c.id, 'title', c.title, 'content', c.content
                    ) order by c.created_at)
               from public.app_member_cards c where c.plan_id = p.id
           ), '[]'::jsonb)
         ) order by p.sort, p.created_at), '[]'::jsonb)
    into rows
    from public.app_member_plans p;

  select coalesce(p.glass_nav, false),
         coalesce(p.can_view_homework, false),
         coalesce(p.black_orange, false)
    into myg, myhw, mybo
    from public.app_member_plans p where p.id = u.member_plan_id;

  return jsonb_build_object(
    'ok', true,
    'plans', rows,
    'my_plan_id', u.member_plan_id,
    'my_glass', coalesce(myg, false),
    'my_homework', coalesce(myhw, false),
    'my_black_orange', coalesce(mybo, false)
  );
end;
$$;

revoke all on function public.api_member_page(text) from public;
grant execute on function public.api_member_page(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 3. 登录资料：带上两个开关（登录 / 免登录续期都立刻生效）
-- ------------------------------------------------------------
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
    'glass_nav',        coalesce((select p.glass_nav from public.app_member_plans p where p.id = u.member_plan_id), false),
    'can_view_homework', coalesce((select p.can_view_homework from public.app_member_plans p where p.id = u.member_plan_id), false),
    'black_orange',      coalesce((select p.black_orange from public.app_member_plans p where p.id = u.member_plan_id), false),
    'gender',        u.gender,
    'gender_set_at', u.gender_set_at,
    'birth_year',    u.birth_year,
    'birth_month',   u.birth_month,
    'birth_day',     u.birth_day,
    'birthday_set_at', u.birthday_set_at,
    'bio',           u.bio,
    'bio_set_at',    u.bio_set_at,
    'ad_free_login', u.ad_free_login,
    'ad_free_grid',  u.ad_free_grid
  );
$$;

-- ------------------------------------------------------------
-- 4. 配色白名单加 heicheng（黑橙）
-- ------------------------------------------------------------
alter table public.app_users drop constraint if exists app_users_theme_chk;
alter table public.app_users
  add constraint app_users_theme_chk
  check (theme in ('red', 'wujin', 'danxia', 'tianlan', 'hantan', 'heicheng'));

create or replace function public.api_set_prefs(
  p_token text,
  p_theme text,
  p_snow  text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u  public.app_users;
  th text;
  sn text;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if u.role not in ('vip', 'admin') then
    return jsonb_build_object('ok', false, 'error', '专属配色只有高级用户能用');
  end if;

  th := trim(coalesce(p_theme, 'red'));
  if th not in ('red', 'wujin', 'danxia', 'tianlan', 'hantan', 'heicheng') then
    return jsonb_build_object('ok', false, 'error', '不认识的配色');
  end if;

  sn := u.snow_bg;
  if p_snow is not null then
    if trim(p_snow) not in ('', '1', '2') then
      return jsonb_build_object('ok', false, 'error', '雪山图只能选 1 或 2');
    end if;
    sn := trim(p_snow);
  end if;

  update public.app_users
     set theme = th, snow_bg = sn
   where id = u.id;

  return jsonb_build_object('ok', true);
end;
$$;

revoke all on function public.api_set_prefs(text, text, text) from public;
grant execute on function public.api_set_prefs(text, text, text) to anon, authenticated;

-- ------------------------------------------------------------
-- 5. 作业：总名称 → 分支
-- ------------------------------------------------------------
create table if not exists public.app_hw_projects (
  id         uuid primary key default gen_random_uuid(),
  name       text not null,
  sort       int  not null default 0,
  created_at timestamptz not null default now()
);

create table if not exists public.app_hw_branches (
  id         uuid primary key default gen_random_uuid(),
  project_id uuid not null references public.app_hw_projects(id) on delete cascade,
  name       text not null,
  content    text not null default '',
  sort       int  not null default 0,
  created_at timestamptz not null default now()
);

create index if not exists app_hw_branches_pid_idx on public.app_hw_branches (project_id);

alter table public.app_hw_projects enable row level security;
alter table public.app_hw_branches enable row level security;
revoke all on public.app_hw_projects  from anon, authenticated;
revoke all on public.app_hw_branches  from anon, authenticated;

-- 谁能看作业：管理员，或者会员方案里勾了「查看作业」
create or replace function public._hw_allowed(u public.app_users)
returns boolean
language sql
stable
as $$
  select coalesce(u.role = 'admin', false)
      or coalesce((
           select p.can_view_homework
             from public.app_member_plans p
            where p.id = u.member_plan_id
         ), false);
$$;

-- 用户端：作业列表
create or replace function public.api_hw_list(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  okv  boolean;
  rows jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  okv := coalesce(public._hw_allowed(u), false);
  if not okv then
    return jsonb_build_object('ok', true, 'allowed', false, 'items', '[]'::jsonb);
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', p.id,
           'name', p.name,
           'branch_count', (select count(*) from public.app_hw_branches b where b.project_id = p.id)
         ) order by p.sort, p.created_at), '[]'::jsonb)
    into rows
    from public.app_hw_projects p;

  return jsonb_build_object('ok', true, 'allowed', true, 'items', rows);
end;
$$;

revoke all on function public.api_hw_list(text) from public;
grant execute on function public.api_hw_list(text) to anon, authenticated;

-- 用户端：某个作业下面有哪些分支
create or replace function public.api_hw_detail(p_token text, p_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  p    public.app_hw_projects;
  rows jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if not coalesce(public._hw_allowed(u), false) then
    return jsonb_build_object('ok', false, 'error', '你还不能看作业，请联系管理员开通');
  end if;

  select * into p from public.app_hw_projects where id = p_id;
  if p.id is null then
    return jsonb_build_object('ok', false, 'error', '这份作业已经删掉了');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', b.id, 'name', b.name, 'content', b.content
         ) order by b.sort, b.created_at), '[]'::jsonb)
    into rows
    from public.app_hw_branches b where b.project_id = p.id;

  return jsonb_build_object(
    'ok', true,
    'project', jsonb_build_object('id', p.id, 'name', p.name),
    'branches', rows
  );
end;
$$;

revoke all on function public.api_hw_detail(text, uuid) from public;
grant execute on function public.api_hw_detail(text, uuid) to anon, authenticated;

-- 管理端：全部（总名称 + 分支）
create or replace function public.api_admin_hw_overview(p_token text)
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
           'id', p.id,
           'name', p.name,
           'branches', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', b.id, 'name', b.name, 'content', b.content
                    ) order by b.sort, b.created_at)
               from public.app_hw_branches b where b.project_id = p.id
           ), '[]'::jsonb)
         ) order by p.sort, p.created_at), '[]'::jsonb)
    into rows
    from public.app_hw_projects p;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

revoke all on function public.api_admin_hw_overview(text) from public;
grant execute on function public.api_admin_hw_overview(text) to anon, authenticated;

-- 管理端：建 / 改总名称
create or replace function public.api_admin_hw_save_project(p_token text, p_id uuid, p_name text)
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
    return jsonb_build_object('ok', false, 'error', '请填作业名称');
  end if;
  if length(nm) > 40 then
    return jsonb_build_object('ok', false, 'error', '名称最多 40 个字');
  end if;

  if p_id is null then
    insert into public.app_hw_projects (name, sort)
    values (nm, coalesce((select max(sort) from public.app_hw_projects), 0) + 10)
    returning id into newid;
  else
    update public.app_hw_projects set name = nm where id = p_id returning id into newid;
    if newid is null then
      return jsonb_build_object('ok', false, 'error', '这份作业已经不存在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

revoke all on function public.api_admin_hw_save_project(text, uuid, text) from public;
grant execute on function public.api_admin_hw_save_project(text, uuid, text) to anon, authenticated;

-- 管理端：删总名称（分支一起删）
create or replace function public.api_admin_hw_delete_project(p_token text, p_id uuid)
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

  delete from public.app_hw_projects where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

revoke all on function public.api_admin_hw_delete_project(text, uuid) from public;
grant execute on function public.api_admin_hw_delete_project(text, uuid) to anon, authenticated;

-- 管理端：建 / 改分支
create or replace function public.api_admin_hw_save_branch(
  p_token      text,
  p_id         uuid,
  p_project_id uuid,
  p_name       text,
  p_content    text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid    uuid;
  nm     text;
  newid  uuid;
  pid    uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  nm := trim(coalesce(p_name, ''));
  if nm = '' then
    return jsonb_build_object('ok', false, 'error', '请填分支名称');
  end if;
  if length(nm) > 40 then
    return jsonb_build_object('ok', false, 'error', '分支名称最多 40 个字');
  end if;

  if p_id is null then
    if p_project_id is null then
      return jsonb_build_object('ok', false, 'error', '不知道该放到哪份作业下面');
    end if;
    insert into public.app_hw_branches (project_id, name, content, sort)
    values (p_project_id, nm, coalesce(p_content, ''),
            coalesce((select max(sort) from public.app_hw_branches where project_id = p_project_id), 0) + 10)
    returning id into newid;
  else
    update public.app_hw_branches
       set name = nm,
           content = coalesce(p_content, '')
     where id = p_id
     returning id, project_id into newid, pid;
    if newid is null then
      return jsonb_build_object('ok', false, 'error', '这个分支已经不存在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

revoke all on function public.api_admin_hw_save_branch(text, uuid, uuid, text, text) from public;
grant execute on function public.api_admin_hw_save_branch(text, uuid, uuid, text, text) to anon, authenticated;

-- 管理端：删分支
create or replace function public.api_admin_hw_delete_branch(p_token text, p_id uuid)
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

  delete from public.app_hw_branches where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

revoke all on function public.api_admin_hw_delete_branch(text, uuid) from public;
grant execute on function public.api_admin_hw_delete_branch(text, uuid) to anon, authenticated;

-- ------------------------------------------------------------
-- 6. 保存设置：多认一个 status_member，且它允许 hidden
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
               'status_search', 'status_class', 'status_forum', 'status_rank',
               'status_more', 'status_member') then
    return jsonb_build_object('ok', false, 'error', '不认识的设置项：' || k);
  end if;

  if k = 'status_member' then
    if v not in ('run', 'down', 'hidden') then
      return jsonb_build_object('ok', false, 'error', '会员页状态只能是 run / down / hidden');
    end if;
  elsif k like 'status_%' or k = 'platform_status' then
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
-- 7. 启动信息带 status_member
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
        'status_member', coalesce((select value from public.app_settings where key = 'status_member'), 'run'),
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

revoke all on function public.api_get_boot_info() from public;
grant execute on function public.api_get_boot_info() to anon, authenticated;

-- ------------------------------------------------------------
-- 8. 站内信已读：已读的就不再出现（登录弹窗也只算未读）
-- ------------------------------------------------------------
create table if not exists public.app_mail_reads (
  mail_id uuid not null references public.app_mails(id) on delete cascade,
  user_id uuid not null references public.app_users(id) on delete cascade,
  read_at timestamptz not null default now(),
  primary key (mail_id, user_id)
);
alter table public.app_mail_reads enable row level security;
revoke all on public.app_mail_reads from anon, authenticated;

drop function if exists public.api_list_mails(text);

create or replace function public.api_list_mails(p_token text, p_unread_only boolean default false)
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
           (select count(*) from public.app_mail_replies r where r.mail_id = m.id) as reply_count,
           exists (select 1 from public.app_mail_reads rr
                    where rr.mail_id = m.id and rr.user_id = u.id) as is_read
      from public.app_mails m
     where (m.to_all
            or exists (select 1 from public.app_mail_targets t where t.mail_id = m.id and t.user_id = u.id))
       and not exists (select 1 from public.app_mail_deletes d where d.mail_id = m.id and d.user_id = u.id)
       and (not coalesce(p_unread_only, false)
            or not exists (select 1 from public.app_mail_reads rr
                            where rr.mail_id = m.id and rr.user_id = u.id))
     order by m.created_at desc
     limit 100
  ) x;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

revoke all on function public.api_list_mails(text, boolean) from public;
grant execute on function public.api_list_mails(text, boolean) to anon, authenticated;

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

  /* 打开就算已读：之后信箱和登录弹窗都不再出现它 */
  insert into public.app_mail_reads (mail_id, user_id)
  values (m.id, u.id)
  on conflict (mail_id, user_id) do nothing;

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

revoke all on function public.api_mail_detail(text, uuid) from public;
grant execute on function public.api_mail_detail(text, uuid) to anon, authenticated;


-- ==================== [0034] v34_论坛引用与艾特.sql ====================

-- ============================================================
-- v34：论坛引用 + @ 提醒 + 点赞名单
-- ------------------------------------------------------------
-- 1) 帖子表加三列：引用了哪条、引用正文、引用作者
-- 2) 发帖可以带「引用」和「@ 的人」；被 @ 的人会收到一封站内信
--    （App 的推送就是查未读站内信，所以这里直接复用）
-- 3) 帖子列表带回引用信息和前 3 个点赞的人
-- 4) 新增 api_forum_likers：看完整的点赞名单
-- 可重复执行。
-- ============================================================

alter table public.app_forum_posts add column if not exists quote_id     uuid;
alter table public.app_forum_posts add column if not exists quote_text   text not null default '';
alter table public.app_forum_posts add column if not exists quote_author text not null default '';

-- ------------------------------------------------------------
-- 1. 发帖：支持引用 + @
-- ------------------------------------------------------------
drop function if exists public.api_forum_post(text, text, uuid);

create or replace function public.api_forum_post(
  p_token     text,
  p_body      text,
  p_cat_id    uuid    default null,
  p_quote_id  uuid    default null,
  p_mentions  uuid[]  default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u      public.app_users;
  err    text;
  lim    int;
  used   int;
  muted  text;
  newid  uuid;
  qt     text;
  qa     text;
  mid    uuid;
  one    uuid;
  who    text;
  mcnt   int := 0;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  muted := public._mute_msg(u.id);
  if muted is not null then
    return jsonb_build_object('ok', false, 'error', muted);
  end if;

  if p_cat_id is not null
     and not exists (select 1 from public.app_forum_cats where id = p_cat_id and status = 'approved') then
    return jsonb_build_object('ok', false, 'error', '这个类别不存在了');
  end if;

  err := public._forum_body_check(p_body, 200, '帖子');
  if err is not null then
    return jsonb_build_object('ok', false, 'error', err);
  end if;

  /* 引用：留一份快照，原帖删了也不会变成空白 */
  if p_quote_id is not null then
    select left(p.body, 200), coalesce(au.display_name, au.username)
      into qt, qa
      from public.app_forum_posts p
      join public.app_users au on au.id = p.user_id
     where p.id = p_quote_id;

    if qt is null then
      return jsonb_build_object('ok', false, 'error', '要引用的帖子已经删掉了');
    end if;
  end if;

  lim := case when u.role = 'vip' then 5 else 3 end;
  select count(*) into used
    from public.app_forum_posts
   where user_id = u.id
     and (created_at at time zone 'Asia/Shanghai')::date
         = (now() at time zone 'Asia/Shanghai')::date;

  if used >= lim then
    return jsonb_build_object('ok', false, 'error', '今天已经发了 ' || lim || ' 条，明天再来吧');
  end if;

  insert into public.app_forum_posts (user_id, body, cat_id, quote_id, quote_text, quote_author)
  values (u.id, trim(p_body), p_cat_id, p_quote_id,
          coalesce(qt, ''), coalesce(qa, ''))
  returning id into newid;

  /* @ 提醒：给被 @ 的人发一封站内信（最多 5 个，跳过自己） */
  who := coalesce(u.display_name, u.username);
  if p_mentions is not null then
    for one in select distinct x from unnest(p_mentions) as x loop
      exit when mcnt >= 5;
      if one is not null and one <> u.id
         and exists (select 1 from public.app_users where id = one) then
        insert into public.app_mails (subject, body, allow_reply, to_all, created_by)
        values ('有人 @ 了你',
                who || ' 在论坛里 @ 了你：' || left(trim(p_body), 40),
                false, false, '系统')
        returning id into mid;

        insert into public.app_mail_targets (mail_id, user_id)
        values (mid, one)
        on conflict do nothing;

        mcnt := mcnt + 1;
      end if;
    end loop;
  end if;

  return jsonb_build_object('ok', true, 'id', newid, 'mentioned', mcnt);
end;
$$;

revoke all on function public.api_forum_post(text, text, uuid, uuid, uuid[]) from public;
grant execute on function public.api_forum_post(text, text, uuid, uuid, uuid[]) to anon, authenticated;

-- ------------------------------------------------------------
-- 2. 帖子列表：带回引用 + 前 3 个点赞的人
-- ------------------------------------------------------------
create or replace function public.api_forum_list(p_token text, p_scope text default 'all')
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  rows  jsonb;
  lim   int;
  used  int;
  sc    text;
  cid   uuid;
  cat   public.app_forum_cats;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  sc := coalesce(nullif(trim(p_scope), ''), 'all');
  if sc not in ('all', 'public') then
    begin
      cid := sc::uuid;
    exception when others then
      cid := null;
      sc := 'all';
    end;
  end if;

  if sc not in ('all', 'public') and cid is not null then
    select * into cat from public.app_forum_cats where id = cid and status = 'approved';
    if cat.id is null then
      return jsonb_build_object('ok', false, 'error', '这个类别不存在了');
    end if;
  end if;

  delete from public.app_bans  where until is not null and until <= now();
  delete from public.app_mutes where until is not null and until <= now();

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', p.id,
           'body', p.body,
           'user_id', p.user_id,
           'cat_id', p.cat_id,
           'cat_name', ct.name,
           'author', coalesce(au.display_name, au.username),
           'author_role', au.role,
           'author_banned', (b.user_id is not null),
           'author_banned_forever', (b.user_id is not null and b.until is null),
           'author_muted', (mt.user_id is not null),
           'author_muted_forever', (mt.user_id is not null and mt.until is null),
           'is_mine', p.user_id = u.id,
           'created_at', to_char(p.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI'),
           'quote_id', p.quote_id,
           'quote_text', p.quote_text,
           'quote_author', p.quote_author,
           'reply_count', (select count(*) from public.app_forum_replies r where r.post_id = p.id),
           'like_count', (select count(*) from public.app_forum_likes lk where lk.post_id = p.id),
           'liked', exists (select 1 from public.app_forum_likes lk where lk.post_id = p.id and lk.user_id = u.id),
           'likers', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', lu.id,
                      'name', coalesce(lu.display_name, lu.username)
                    ) order by lk2.created_at desc)
               from (select lk3.user_id, lk3.created_at
                       from public.app_forum_likes lk3
                      where lk3.post_id = p.id
                      order by lk3.created_at desc
                      limit 3) lk2
               join public.app_users lu on lu.id = lk2.user_id
           ), '[]'::jsonb),
           'readers', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', ru.id,
                      'name', coalesce(ru.display_name, ru.username)
                    ) order by rd.created_at)
               from public.app_forum_reads rd
               join public.app_users ru on ru.id = rd.user_id
              where rd.post_id = p.id and ru.role <> 'admin'
           ), '[]'::jsonb)
         ) order by p.created_at desc), '[]'::jsonb)
    into rows
    from public.app_forum_posts p
    join public.app_users au on au.id = p.user_id
    left join public.app_forum_cats ct on ct.id = p.cat_id
    left join public.app_bans b on b.user_id = p.user_id
    left join public.app_mutes mt on mt.user_id = p.user_id
   where (sc = 'all')
      or (sc = 'public' and p.cat_id is null)
      or (cid is not null and p.cat_id = cid);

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
    'muted', public._mute_msg(u.id),
    'scope', case when cid is not null then cid::text else sc end,
    'cat', case when cat.id is not null then jsonb_build_object(
             'id', cat.id, 'name', cat.name, 'sub', cat.sub,
             'official', cat.created_by is null,
             'creator', case when cat.created_by is null then '官方'
                             else (select coalesce(display_name, username) from public.app_users where id = cat.created_by) end
           ) else null end
  );
end;
$$;

revoke all on function public.api_forum_list(text, text) from public;
grant execute on function public.api_forum_list(text, text) to anon, authenticated;

-- ------------------------------------------------------------
-- 3. 点赞名单
-- ------------------------------------------------------------
create or replace function public.api_forum_likers(p_token text, p_post_id uuid)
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
           'id', lu.id,
           'name', coalesce(lu.display_name, lu.username),
           'role', lu.role,
           'created_at', to_char(lk.created_at at time zone 'Asia/Shanghai', 'MM-DD HH24:MI')
         ) order by lk.created_at), '[]'::jsonb)
    into rows
    from public.app_forum_likes lk
    join public.app_users lu on lu.id = lk.user_id
   where lk.post_id = p_post_id;

  return jsonb_build_object('ok', true, 'items', rows, 'count', jsonb_array_length(rows));
end;
$$;

revoke all on function public.api_forum_likers(text, uuid) from public;
grant execute on function public.api_forum_likers(text, uuid) to anon, authenticated;


-- ==================== [0035] v35_附属端.sql ====================

-- ============================================================
-- v35：附属端（staff）——只能管「班级作业」和「食堂菜单」
-- ------------------------------------------------------------
-- 1) app_users.role 允许 'staff'
-- 2) 身份管理可以把人设成「附属端」
-- 3) 新增 _editor_id()：管理员或附属端都算「能编辑」，
--    只给「发/删班级作业」和「保存食堂菜单」这三个接口用
-- 4) 附属端没有会员方案，也不会被当成高级用户
-- 可重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 1. role 约束加上 staff
-- ------------------------------------------------------------
alter table public.app_users drop constraint if exists app_users_role_check;
alter table public.app_users
  add constraint app_users_role_check
  check (role in ('admin', 'user', 'vip', 'staff'));

-- ------------------------------------------------------------
-- 2. 谁能编辑：管理员 + 附属端
-- ------------------------------------------------------------
create or replace function public._editor_id(p_token text)
returns uuid
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return null;
  end if;
  if u.role in ('admin', 'staff') then
    return u.id;
  end if;
  return null;
end;
$$;

revoke all on function public._editor_id(text) from public;
grant execute on function public._editor_id(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 3. 三个接口改成「管理员或附属端」
-- ------------------------------------------------------------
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
  aid := public._editor_id(p_token);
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

create or replace function public.api_admin_delete_homework(p_token text, p_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
begin
  aid := public._editor_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  delete from public.app_homework where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

create or replace function public.api_admin_canteen_save(p_token text, p_content text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
  v   text;
begin
  aid := public._editor_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v := coalesce(p_content, '');
  if length(v) > 900000 then
    return jsonb_build_object('ok', false, 'error', '内容太大了，请少放几张图');
  end if;

  insert into public.app_settings (key, value, updated_at)
  values ('canteen_menu', v, now())
  on conflict (key) do update set value = excluded.value, updated_at = now();

  return jsonb_build_object('ok', true);
end;
$$;

revoke all on function public.api_admin_save_homework(text, text) from public;
revoke all on function public.api_admin_delete_homework(text, uuid) from public;
revoke all on function public.api_admin_canteen_save(text, text) from public;
grant execute on function public.api_admin_save_homework(text, text) to anon, authenticated;
grant execute on function public.api_admin_delete_homework(text, uuid) to anon, authenticated;
grant execute on function public.api_admin_canteen_save(text, text) to anon, authenticated;

-- ------------------------------------------------------------
-- 4. 身份管理：允许设成「附属端」
-- ------------------------------------------------------------
create or replace function public.api_admin_set_role(
  p_token   text,
  p_id      uuid,
  p_role    text,
  p_plan_id uuid default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
  rl  text;
  pl  uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if p_id = aid then
    return jsonb_build_object('ok', false, 'error', '不能改自己的身份');
  end if;

  rl := trim(coalesce(p_role, ''));
  if rl not in ('user', 'vip', 'admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '身份只能是 user / vip / admin / staff');
  end if;

  pl := p_plan_id;
  if rl <> 'vip' then
    pl := null;                                  -- 只有高级用户才有会员方案
  elsif pl is not null and not exists (select 1 from public.app_member_plans where id = pl) then
    return jsonb_build_object('ok', false, 'error', '这个会员方案已经不存在了');
  end if;

  update public.app_users
     set role = rl,
         member_plan_id = pl
   where id = p_id;

  if not found then
    return jsonb_build_object('ok', false, 'error', '这个账号已经不存在了');
  end if;

  return jsonb_build_object('ok', true);
end;
$$;

revoke all on function public.api_admin_set_role(text, uuid, text, uuid) from public;
grant execute on function public.api_admin_set_role(text, uuid, text, uuid) to anon, authenticated;


-- ==================== [0036] v36_VIP兑换券.sql ====================

-- ============================================================
-- v36：VIP 兑换券 + 会员到期 + 管理端删邮件
-- ------------------------------------------------------------
-- 1) app_users 加 vip_until：兑换券按天数叠加到期时间
-- 2) 新表 app_vip_coupons：名称 / 编号 / 方案 / 天数 / 谁建的 / 谁用的
-- 3) 接口：
--      api_admin_coupon_save / list / delete      （管理端）
--      api_coupon_preview / api_coupon_redeem     （用户端，扫码后）
-- 4) 管理端也能删站内信：api_admin_delete_mail
-- 5) 过期的会员按普通用户算（资料 / 作业权限都跟着失效）
-- 可重复执行。
-- ============================================================

alter table public.app_users add column if not exists vip_until timestamptz;

create table if not exists public.app_vip_coupons (
  id          uuid        primary key default gen_random_uuid(),
  name        text        not null,
  code        text        not null unique,
  plan_id     uuid        not null references public.app_member_plans(id) on delete restrict,
  days        int         not null check (days between 1 and 3650),
  created_by  uuid        references public.app_users(id) on delete set null,
  created_at  timestamptz not null default now(),
  redeemed_by uuid        references public.app_users(id) on delete set null,
  redeemed_at timestamptz
);
create index if not exists app_vip_coupons_code_idx on public.app_vip_coupons (code);

alter table public.app_vip_coupons enable row level security;
revoke all on public.app_vip_coupons from anon, authenticated;

-- ------------------------------------------------------------
-- 1. 管理端：建券 / 列表 / 删除
-- ------------------------------------------------------------
create or replace function public.api_admin_coupon_save(
  p_token   text,
  p_name    text,
  p_code    text,
  p_plan_id uuid,
  p_days    int
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  nm    text;
  cd    text;
  newid uuid;
  pl    public.app_member_plans;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  nm := trim(coalesce(p_name, ''));
  if nm = '' then return jsonb_build_object('ok', false, 'error', '请填兑换券名称'); end if;
  if length(nm) > 40 then return jsonb_build_object('ok', false, 'error', '名称最多 40 个字'); end if;

  cd := upper(trim(coalesce(p_code, '')));
  if cd !~ '^[A-Z0-9_-]{4,40}$' then
    return jsonb_build_object('ok', false, 'error', '编号只能是 4-40 位字母、数字、- 或 _');
  end if;

  if p_days is null or p_days < 1 or p_days > 3650 then
    return jsonb_build_object('ok', false, 'error', '天数要在 1-3650 之间');
  end if;

  select * into pl from public.app_member_plans where id = p_plan_id;
  if pl.id is null then
    return jsonb_build_object('ok', false, 'error', '请选择一个会员方案');
  end if;

  if exists (select 1 from public.app_vip_coupons where code = cd) then
    return jsonb_build_object('ok', false, 'error', '这个编号已经用过了，换一个');
  end if;

  insert into public.app_vip_coupons (name, code, plan_id, days, created_by)
  values (nm, cd, p_plan_id, p_days, aid)
  returning id into newid;

  return jsonb_build_object('ok', true, 'id', newid, 'code', cd);
end;
$$;

create or replace function public.api_admin_coupon_list(p_token text)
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
           'id', c.id,
           'name', c.name,
           'code', c.code,
           'days', c.days,
           'plan_id', c.plan_id,
           'plan_name', p.name,
           'used', (c.redeemed_at is not null),
           'used_by', case when c.redeemed_by is null then ''
                           else coalesce((select coalesce(u.display_name, u.username)
                                            from public.app_users u where u.id = c.redeemed_by), '') end,
           'used_at', case when c.redeemed_at is null then ''
                           else to_char(c.redeemed_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI') end,
           'created_at', to_char(c.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
         ) order by c.created_at desc), '[]'::jsonb)
    into rows
    from public.app_vip_coupons c
    join public.app_member_plans p on p.id = c.plan_id;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

create or replace function public.api_admin_coupon_delete(p_token text, p_id uuid)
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

  delete from public.app_vip_coupons where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

revoke all on function public.api_admin_coupon_save(text, text, text, uuid, int) from public;
revoke all on function public.api_admin_coupon_list(text) from public;
revoke all on function public.api_admin_coupon_delete(text, uuid) from public;
grant execute on function public.api_admin_coupon_save(text, text, text, uuid, int) to anon, authenticated;
grant execute on function public.api_admin_coupon_list(text) to anon, authenticated;
grant execute on function public.api_admin_coupon_delete(text, uuid) to anon, authenticated;

-- ------------------------------------------------------------
-- 2. 用户端：预览 / 兑换
-- ------------------------------------------------------------
create or replace function public.api_coupon_preview(p_token text, p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u  public.app_users;
  cd text;
  c  public.app_vip_coupons;
  pl public.app_member_plans;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  cd := upper(trim(coalesce(p_code, '')));
  if cd !~ '^[A-Z0-9_-]{4,40}$' then
    return jsonb_build_object('ok', false, 'error', '这不是有效的兑换券编号');
  end if;

  select * into c from public.app_vip_coupons where code = cd;
  if c.id is null then
    return jsonb_build_object('ok', false, 'error', '没有这张兑换券，请核对编号');
  end if;

  if c.redeemed_at is not null then
    return jsonb_build_object('ok', false, 'error', '这张兑换券已经被用过了');
  end if;

  select * into pl from public.app_member_plans where id = c.plan_id;

  return jsonb_build_object(
    'ok', true,
    'code', c.code,
    'name', c.name,
    'days', c.days,
    'plan_name', coalesce(pl.name, '会员'),
    'plan_id', c.plan_id
  );
end;
$$;

create or replace function public.api_coupon_redeem(p_token text, p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  cd    text;
  c     public.app_vip_coupons;
  pl    public.app_member_plans;
  guard text;
  base  timestamptz;
  until_new timestamptz;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if u.role not in ('user', 'vip') then
    return jsonb_build_object('ok', false, 'error', '这个账号不能兑换');
  end if;

  guard := public._guard_ok('coupon');
  if guard is not null then
    return jsonb_build_object('ok', false, 'error', guard);
  end if;

  cd := upper(trim(coalesce(p_code, '')));
  if cd !~ '^[A-Z0-9_-]{4,40}$' then
    return jsonb_build_object('ok', false, 'error', '这不是有效的兑换券编号');
  end if;

  /* 锁住这一行：两个手机同时点，只有一个能兑换成功 */
  select * into c from public.app_vip_coupons where code = cd for update;
  if c.id is null then
    return jsonb_build_object('ok', false, 'error', '没有这张兑换券，请核对编号');
  end if;
  if c.redeemed_at is not null then
    return jsonb_build_object('ok', false, 'error', '这张兑换券已经被用过了');
  end if;

  select * into pl from public.app_member_plans where id = c.plan_id;

  base := greatest(coalesce(u.vip_until, now()), now());
  until_new := base + (c.days || ' days')::interval;

  update public.app_users
     set role = 'vip',
         member_plan_id = c.plan_id,
         vip_until = until_new
   where id = u.id;

  update public.app_vip_coupons
     set redeemed_by = u.id,
         redeemed_at = now()
   where id = c.id;

  return jsonb_build_object(
    'ok', true,
    'code', c.code,
    'name', c.name,
    'days', c.days,
    'plan_name', coalesce(pl.name, '会员'),
    'vip_until', to_char(until_new at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
  );
end;
$$;

revoke all on function public.api_coupon_preview(text, text) from public;
revoke all on function public.api_coupon_redeem(text, text) from public;
grant execute on function public.api_coupon_preview(text, text) to anon, authenticated;
grant execute on function public.api_coupon_redeem(text, text) to anon, authenticated;

-- ------------------------------------------------------------
-- 3. 登录资料：带 vip_until；过期就当普通用户
-- ------------------------------------------------------------
create or replace function public._profile_json(u public.app_users)
returns jsonb
language sql
stable
as $$
  select jsonb_build_object(
    'id',            u.id,
    'username',      u.username,
    'role',          case when u.role = 'vip'
                            and u.vip_until is not null
                            and u.vip_until <= now() then 'user' else u.role end,
    'display_name',  u.display_name,
    'class_name',    u.class_name,
    'student_no',    u.student_no,
    'phone',         u.phone,
    'status',        u.status,
    'last_login_at', u.last_login_at,
    'theme',         u.theme,
    'snow_bg',       u.snow_bg,
    'vip_until',     case when u.vip_until is null then null
                          else to_char(u.vip_until at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI') end,
    'member_plan_id',   case when u.role = 'vip'
                              and (u.vip_until is null or u.vip_until > now())
                             then u.member_plan_id else null end,
    'member_plan_name', case when u.role = 'vip'
                              and (u.vip_until is null or u.vip_until > now())
                             then (select p.name from public.app_member_plans p where p.id = u.member_plan_id)
                             else null end,
    'glass_nav',        case when u.role = 'vip'
                              and (u.vip_until is null or u.vip_until > now())
                             then coalesce((select p.glass_nav from public.app_member_plans p where p.id = u.member_plan_id), false)
                             else false end,
    'can_view_homework', case when u.role = 'vip'
                               and (u.vip_until is null or u.vip_until > now())
                              then coalesce((select p.can_view_homework from public.app_member_plans p where p.id = u.member_plan_id), false)
                              else false end,
    'black_orange',      case when u.role = 'vip'
                               and (u.vip_until is null or u.vip_until > now())
                              then coalesce((select p.black_orange from public.app_member_plans p where p.id = u.member_plan_id), false)
                              else false end,
    'gender',        u.gender,
    'gender_set_at', u.gender_set_at,
    'birth_year',    u.birth_year,
    'birth_month',   u.birth_month,
    'birth_day',     u.birth_day,
    'birthday_set_at', u.birthday_set_at,
    'bio',           u.bio,
    'bio_set_at',    u.bio_set_at,
    'ad_free_login', u.ad_free_login,
    'ad_free_grid',  u.ad_free_grid
  );
$$;

-- 作业权限也要跟着到期失效
create or replace function public._hw_allowed(u public.app_users)
returns boolean
language sql
stable
as $$
  select coalesce(u.role = 'admin', false)
      or coalesce((
           select p.can_view_homework
             from public.app_member_plans p
            where p.id = u.member_plan_id
              and u.role = 'vip'
              and (u.vip_until is null or u.vip_until > now())
         ), false);
$$;

-- ------------------------------------------------------------
-- 4. 管理端删站内信
-- ------------------------------------------------------------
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

revoke all on function public.api_admin_delete_mail(text, uuid) from public;
grant execute on function public.api_admin_delete_mail(text, uuid) to anon, authenticated;


-- ==================== [0037] v37_我的兑换记录.sql ====================

-- ============================================================
-- v37（1.1.8 紧急补丁）：我的兑换记录
-- ------------------------------------------------------------
-- 用户端「扫码兑换」页下面能看到自己兑换过的券。
-- 可重复执行。
-- ============================================================

create or replace function public.api_my_coupons(p_token text)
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
           'id', c.id,
           'name', c.name,
           'code', c.code,
           'days', c.days,
           'plan_name', p.name,
           'used_at', to_char(c.redeemed_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
         ) order by c.redeemed_at desc), '[]'::jsonb)
    into rows
    from public.app_vip_coupons c
    join public.app_member_plans p on p.id = c.plan_id
   where c.redeemed_by = u.id;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

revoke all on function public.api_my_coupons(text) from public;
grant execute on function public.api_my_coupons(text) to anon, authenticated;


-- ==================== [0038] v38_签到宝石好友.sql ====================

-- ============================================================
-- v38：每日签到 + 宝石 / 商城 + 好友（情谊 & 友情连胜）
-- ------------------------------------------------------------
-- 1) 签到
--      · app_checkin：谁在哪天签过到（一人一天一条）
--      · app_users 加列：gems / ci_streak / ci_best / ci_last /
--        protect_owned / protect_equipped / protected_days
--      · api_checkin_do       手动点「签到」
--      · api_checkin_info     签到页 / 我的页取数据（不签到）
--      · api_checkin_month    日历翻月（某月已签日期）
--      · api_admin_checkin    管理端看所有人今天签没签
--      · app_checkin_rewards + api_checkin_rewards_set
--        连续签到 N 天 → 奖励文字（管理端整表覆盖）
-- 2) 宝石 + 商城
--      · 论坛跟评成功 +10 宝石（api_forum_reply 里加）
--      · api_shop_buy         300 宝石买 1 个「忘签到保护」
--      · api_shop_equip       装备几个保护（0..owned，最多 6）
-- 3) 好友
--      · app_friends：a<b 规范化，pending/accepted
--      · api_friend_req / ans / list / show
--      · 友情连胜 streak 与情谊 intimacy 由 api_checkin_do 维护
-- 全部可重复执行（create table if not exists / create or replace）。
-- ============================================================

-- ------------------------------------------------------------
-- 一、表 & 字段
-- ------------------------------------------------------------
create table if not exists public.app_checkin (
  user_id    uuid        not null references public.app_users(id) on delete cascade,
  day        date        not null,
  created_at timestamptz not null default now(),
  primary key (user_id, day)
);
create index if not exists app_checkin_day_idx on public.app_checkin (day);

-- 连续签到奖励表：连续 N 天 → 一句奖励说明
create table if not exists public.app_checkin_rewards (
  days       int         primary key,
  reward     text        not null default '',
  updated_at timestamptz not null default now()
);

-- 好友表：a < b（uuid 规范化），避免 A-B / B-A 两条
create table if not exists public.app_friends (
  id         bigserial   primary key,
  a          uuid        not null references public.app_users(id) on delete cascade,
  b          uuid        not null references public.app_users(id) on delete cascade,
  status     text        not null default 'pending' check (status in ('pending', 'accepted')),
  req_by     uuid        not null references public.app_users(id) on delete cascade,
  intimacy   int         not null default 0,      -- 情谊：两人同一天都签到就 +1
  streak     int         not null default 0,      -- 友情连胜：断一天（无保护）归 0
  last_both  date,                                -- 最近一次两人都签到的日子
  created_at timestamptz not null default now(),
  unique (a, b)
);
create index if not exists app_friends_a_idx on public.app_friends (a);
create index if not exists app_friends_b_idx on public.app_friends (b);

alter table public.app_checkin         enable row level security;
alter table public.app_checkin_rewards enable row level security;
alter table public.app_friends         enable row level security;

revoke all on public.app_checkin         from anon, authenticated;
revoke all on public.app_checkin_rewards from anon, authenticated;
revoke all on public.app_friends         from anon, authenticated;

-- 用户表加列
alter table public.app_users add column if not exists gems             int  not null default 0;
alter table public.app_users add column if not exists ci_streak        int  not null default 0;
alter table public.app_users add column if not exists ci_best          int  not null default 0;
alter table public.app_users add column if not exists ci_last          date;
alter table public.app_users add column if not exists protect_owned    int  not null default 0;
alter table public.app_users add column if not exists protect_equipped int  not null default 0;
alter table public.app_users add column if not exists protected_days   int  not null default 0;

-- 保护：0..6，且装备数不能超过拥有数
do $$
begin
  if not exists (
    select 1 from pg_constraint
     where conname = 'app_users_protect_chk'
       and conrelid = 'public.app_users'::regclass
  ) then
    alter table public.app_users
      add constraint app_users_protect_chk
      check (protect_owned >= 0
             and protect_equipped >= 0
             and protect_equipped <= 6
             and protect_equipped <= protect_owned);
  end if;
end $$;

-- ------------------------------------------------------------
-- 二、内部小工具（只给 RPC 用，不开放给前端）
-- ------------------------------------------------------------

-- 最近 N 天（默认 366 天）已签到的日期，升序
create or replace function public._checkin_days(p_uid uuid, p_days int default 366)
returns jsonb
language sql
stable
security definer
set search_path = public, extensions
as $$
  select coalesce(jsonb_agg(to_char(c.day, 'YYYY-MM-DD') order by c.day), '[]'::jsonb)
    from public.app_checkin c
   where c.user_id = p_uid
     and c.day > (now() at time zone 'Asia/Shanghai')::date - greatest(coalesce(p_days, 366), 1);
$$;

-- 奖励表 → [{days, text}]，按天数升序
create or replace function public._checkin_rewards_json()
returns jsonb
language sql
stable
security definer
set search_path = public, extensions
as $$
  select coalesce(jsonb_agg(jsonb_build_object(
           'days', r.days,
           'text', r.reward
         ) order by r.days), '[]'::jsonb)
    from public.app_checkin_rewards r;
$$;

-- 我的好友列表 → [{uid,name,streak,intimacy,checked_today}]
create or replace function public._checkin_friends_json(p_uid uuid)
returns jsonb
language sql
stable
security definer
set search_path = public, extensions
as $$
  select coalesce(jsonb_agg(jsonb_build_object(
           'uid', f.other,
           'name', coalesce(x.display_name, x.username),
           'streak', f.streak,
           'intimacy', f.intimacy,
           'checked_today', exists (
             select 1 from public.app_checkin c
              where c.user_id = f.other
                and c.day = (now() at time zone 'Asia/Shanghai')::date
           )
         ) order by f.intimacy desc, coalesce(x.display_name, x.username)), '[]'::jsonb)
    from (
      select case when fr.a = p_uid then fr.b else fr.a end as other,
             fr.streak, fr.intimacy
        from public.app_friends fr
       where fr.status = 'accepted'
         and (fr.a = p_uid or fr.b = p_uid)
    ) f
    join public.app_users x on x.id = f.other;
$$;

revoke all on function public._checkin_days(uuid, int)   from public, anon, authenticated;
revoke all on function public._checkin_rewards_json()    from public, anon, authenticated;
revoke all on function public._checkin_friends_json(uuid) from public, anon, authenticated;

-- ------------------------------------------------------------
-- 三、签到：手动点一次 / 看数据 / 翻月 / 管理端
-- ------------------------------------------------------------

-- 手动签到
create or replace function public.api_checkin_do(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u          public.app_users;
  v_guard    text;
  today      date;
  missed     int := 0;
  used       int := 0;         -- 本次一共用掉几个保护
  v_streak   int;
  v_best     int;
  f          record;
  f_streak   int;
  gap        int;
  my_equip   int;
  other_equip int;
  i          int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v_guard := public._guard_ok('checkin');
  if v_guard is not null then
    return jsonb_build_object('ok', false, 'error', v_guard);
  end if;

  today := (now() at time zone 'Asia/Shanghai')::date;

  -- 锁住这一行：两个手机同时点，只算一次
  select * into u from public.app_users where id = u.id for update;

  -- 今天已经签过
  if exists (select 1 from public.app_checkin where user_id = u.id and day = today) then
    return jsonb_build_object(
      'ok', true,
      'already', true,
      'day', to_char(today, 'YYYY-MM-DD'),
      'streak', coalesce(u.ci_streak, 0),
      'best', coalesce(u.ci_best, 0),
      'gems', coalesce(u.gems, 0),
      'protected', 0,
      'protect', jsonb_build_object(
        'owned', coalesce(u.protect_owned, 0),
        'equipped', coalesce(u.protect_equipped, 0)
      ),
      'days', public._checkin_days(u.id),
      'rewards', public._checkin_rewards_json(),
      'friends', public._checkin_friends_json(u.id)
    );
  end if;

  -- 个人连胜：上次签到到今天之间漏了几天
  if u.ci_last is null then
    missed := 0;
  else
    missed := greatest(0, (today - u.ci_last) - 1);
  end if;

  v_streak := coalesce(u.ci_streak, 0) + missed + 1;

  -- 漏掉的天，逐个用「忘签到保护」补；补不上就断
  i := 0;
  while i < missed loop
    if coalesce(u.protect_equipped, 0) > 0 then
      u.protect_equipped := u.protect_equipped - 1;
      u.protect_owned    := greatest(0, coalesce(u.protect_owned, 0) - 1);
      u.protected_days   := coalesce(u.protected_days, 0) + 1;
      used := used + 1;
    else
      v_streak := 1;
      exit;
    end if;
    i := i + 1;
  end loop;

  v_best := greatest(coalesce(u.ci_best, 0), v_streak);

  insert into public.app_checkin (user_id, day)
  values (u.id, today)
  on conflict do nothing;

  update public.app_users
     set ci_last          = today,
         ci_streak        = v_streak,
         ci_best          = v_best,
         protect_owned    = u.protect_owned,
         protect_equipped = u.protect_equipped,
         protected_days   = u.protected_days
   where id = u.id;

  u.ci_last := today;
  u.ci_streak := v_streak;
  u.ci_best := v_best;

  -- 好友：只有「对方今天也签到了」才算同时签到
  for f in
    select fr.id as fid,
           case when fr.a = u.id then fr.b else fr.a end as other,
           fr.streak, fr.intimacy, fr.last_both
      from public.app_friends fr
     where fr.status = 'accepted'
       and (fr.a = u.id or fr.b = u.id)
  loop
    if exists (
      select 1 from public.app_checkin c
       where c.user_id = f.other and c.day = today
    ) then
      if f.last_both is null then
        -- 第一次两人同一天签到
        f_streak := 1;
      elsif f.last_both = today - 1 then
        f_streak := f.streak + 1;
      else
        -- 中间有空档：两人各自用自己的保护补，都够才接上
        gap := greatest(0, (today - f.last_both) - 1);
        if gap = 0 then
          f_streak := f.streak + 1;
        else
          select coalesce(protect_equipped, 0) into my_equip
            from public.app_users where id = u.id;
          select coalesce(protect_equipped, 0) into other_equip
            from public.app_users where id = f.other;

          if my_equip >= gap and other_equip >= gap then
            update public.app_users
               set protect_equipped = protect_equipped - gap,
                   protect_owned    = greatest(0, protect_owned - gap),
                   protected_days   = coalesce(protected_days, 0) + gap
             where id in (u.id, f.other);
            used := used + gap * 2;
            f_streak := f.streak + 1;
          else
            f_streak := 0;          -- 友情连胜断了，情谊不清零
          end if;
        end if;
      end if;

      update public.app_friends
         set streak    = f_streak,
             intimacy  = f.intimacy + 1,
             last_both = today
       where id = f.fid;
    end if;
  end loop;

  return jsonb_build_object(
    'ok', true,
    'already', false,
    'day', to_char(today, 'YYYY-MM-DD'),
    'streak', v_streak,
    'best', v_best,
    'gems', coalesce(u.gems, 0),
    'protected', used,
    'protect', jsonb_build_object(
      'owned', coalesce(u.protect_owned, 0),
      'equipped', coalesce(u.protect_equipped, 0)
    ),
    'days', public._checkin_days(u.id),
    'rewards', public._checkin_rewards_json(),
    'friends', public._checkin_friends_json(u.id)
  );
end;
$$;

-- 签到页 / 我的页取数据（不签到）
create or replace function public.api_checkin_info(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u       public.app_users;
  today   date;
  checked boolean;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  today := (now() at time zone 'Asia/Shanghai')::date;
  select exists (
    select 1 from public.app_checkin where user_id = u.id and day = today
  ) into checked;

  return jsonb_build_object(
    'ok', true,
    'already', checked,
    'checked_today', checked,
    'day', to_char(today, 'YYYY-MM-DD'),
    'streak', coalesce(u.ci_streak, 0),
    'best', coalesce(u.ci_best, 0),
    'gems', coalesce(u.gems, 0),
    'last', case when u.ci_last is null then null
                 else to_char(u.ci_last, 'YYYY-MM-DD') end,
    'protected_days', coalesce(u.protected_days, 0),
    'protect', jsonb_build_object(
      'owned', coalesce(u.protect_owned, 0),
      'equipped', coalesce(u.protect_equipped, 0)
    ),
    'days', public._checkin_days(u.id),
    'rewards', public._checkin_rewards_json(),
    'friends', public._checkin_friends_json(u.id)
  );
end;
$$;

-- 日历翻月：p_ym 形如 2026-11，返回该月本人已签日期
create or replace function public.api_checkin_month(p_token text, p_ym text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  ym   text;
  d1   date;
  d2   date;
  rows jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  ym := trim(coalesce(p_ym, ''));
  if ym !~ '^\d{4}-(0[1-9]|1[0-2])$' then
    return jsonb_build_object('ok', false, 'error', '月份格式不对，要像 2026-11 这样');
  end if;

  d1 := (ym || '-01')::date;
  d2 := (d1 + interval '1 month')::date;

  select coalesce(jsonb_agg(to_char(c.day, 'YYYY-MM-DD') order by c.day), '[]'::jsonb)
    into rows
    from public.app_checkin c
   where c.user_id = u.id
     and c.day >= d1
     and c.day < d2;

  return jsonb_build_object('ok', true, 'ym', ym, 'days', rows);
end;
$$;

-- 管理端：所有人 + 今天签没签
create or replace function public.api_admin_checkin(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid     uuid;
  v_guard text;
  today   date;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v_guard := public._guard_ok('admin');
  if v_guard is not null then
    return jsonb_build_object('ok', false, 'error', v_guard);
  end if;

  today := (now() at time zone 'Asia/Shanghai')::date;

  return jsonb_build_object(
    'ok', true,
    'day', to_char(today, 'YYYY-MM-DD'),
    'users', coalesce((
      select jsonb_agg(jsonb_build_object(
               'id', a.id,
               'name', coalesce(a.display_name, a.username),
               'username', a.username,
               'dept', coalesce(a.class_name, ''),
               'streak', coalesce(a.ci_streak, 0),
               'best', coalesce(a.ci_best, 0),
               'last', case when a.ci_last is null then null
                            else to_char(a.ci_last, 'YYYY-MM-DD') end,
               'checked_today', exists (
                 select 1 from public.app_checkin c
                  where c.user_id = a.id and c.day = today
               ),
               'protect_owned', coalesce(a.protect_owned, 0),
               'protect_equipped', coalesce(a.protect_equipped, 0),
               'gems', coalesce(a.gems, 0)
             ) order by coalesce(a.display_name, a.username))
        from public.app_users a
    ), '[]'::jsonb),
    'rewards', public._checkin_rewards_json()
  );
end;
$$;

-- 管理端：整表覆盖连续签到奖励
create or replace function public.api_checkin_rewards_set(p_token text, p_rewards jsonb)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
  it  jsonb;
  d   int;
  txt text;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if p_rewards is null or jsonb_typeof(p_rewards) <> 'array' then
    return jsonb_build_object('ok', false, 'error', '奖励数据要是一个数组');
  end if;

  delete from public.app_checkin_rewards where true;

  for it in select * from jsonb_array_elements(p_rewards) loop
    begin
      d := (it ->> 'days')::int;
    exception when others then
      d := null;
    end;

    if d is not null and d > 0 then
      txt := left(trim(coalesce(it ->> 'text', '')), 200);
      insert into public.app_checkin_rewards (days, reward, updated_at)
      values (d, txt, now())
      on conflict (days) do update
        set reward = excluded.reward,
            updated_at = now();
    end if;
  end loop;

  return jsonb_build_object('ok', true, 'rewards', public._checkin_rewards_json());
end;
$$;

-- ------------------------------------------------------------
-- 四、宝石 + 商城
-- ------------------------------------------------------------

-- 商城：300 宝石买 1 个「忘签到保护」
create or replace function public.api_shop_buy(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  cost     int := 300;
  u        public.app_users;
  newgems  int;
  newowned int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into u from public.app_users where id = u.id for update;

  if coalesce(u.gems, 0) < cost then
    return jsonb_build_object(
      'ok', false,
      'error', '宝石不够，还差 ' || (cost - coalesce(u.gems, 0)) || ' 颗',
      'cost', cost,
      'gems', coalesce(u.gems, 0),
      'owned', coalesce(u.protect_owned, 0),
      'equipped', coalesce(u.protect_equipped, 0)
    );
  end if;

  newgems  := u.gems - cost;
  newowned := coalesce(u.protect_owned, 0) + 1;

  update public.app_users
     set gems = newgems,
         protect_owned = newowned
   where id = u.id;

  return jsonb_build_object(
    'ok', true,
    'cost', cost,
    'gems', newgems,
    'owned', newowned,
    'equipped', coalesce(u.protect_equipped, 0)
  );
end;
$$;

-- 装备几个保护：0..拥有数，最多 6
create or replace function public.api_shop_equip(p_token text, p_n int)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u   public.app_users;
  n   int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into u from public.app_users where id = u.id for update;

  n := greatest(0, least(coalesce(p_n, 0), coalesce(u.protect_owned, 0), 6));

  update public.app_users set protect_equipped = n where id = u.id;

  return jsonb_build_object(
    'ok', true,
    'owned', coalesce(u.protect_owned, 0),
    'equipped', n
  );
end;
$$;

-- ------------------------------------------------------------
-- 五、好友
-- ------------------------------------------------------------

-- 加好友
create or replace function public.api_friend_req(p_token text, p_uid uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  tgt   public.app_users;
  va    uuid;
  vb    uuid;
  f     public.app_friends;
  newid bigint;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if p_uid is null then
    return jsonb_build_object('ok', false, 'error', '请选择要加的人');
  end if;
  if p_uid = u.id then
    return jsonb_build_object('ok', false, 'error', '不能加自己为好友');
  end if;

  select * into tgt from public.app_users where id = p_uid and status = 'active';
  if tgt.id is null then
    return jsonb_build_object('ok', false, 'error', '找不到这个人');
  end if;

  va := least(u.id, p_uid);
  vb := greatest(u.id, p_uid);

  select * into f from public.app_friends where app_friends.a = va and app_friends.b = vb;
  if f.id is not null then
    if f.status = 'accepted' then
      return jsonb_build_object('ok', false, 'error', '你们已经是好友了');
    end if;
    if f.req_by = u.id then
      return jsonb_build_object('ok', false, 'error', '申请已经发出去了，等对方处理吧');
    end if;
    return jsonb_build_object('ok', false, 'error', '对方已经向你发过申请，去「好友申请」里同意吧');
  end if;

  insert into public.app_friends (a, b, status, req_by)
  values (va, vb, 'pending', u.id)
  returning id into newid;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

-- 同意 / 拒绝好友申请
create or replace function public.api_friend_ans(p_token text, p_id bigint, p_ok boolean)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  f public.app_friends;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into f from public.app_friends where id = p_id for update;
  if f.id is null then
    return jsonb_build_object('ok', false, 'error', '这条申请已经不存在了');
  end if;
  if f.status <> 'pending' then
    return jsonb_build_object('ok', false, 'error', '这条申请已经处理过了');
  end if;
  if f.req_by = u.id then
    return jsonb_build_object('ok', false, 'error', '不能处理自己发出的申请');
  end if;
  if f.a <> u.id and f.b <> u.id then
    return jsonb_build_object('ok', false, 'error', '这条申请不是发给你的');
  end if;

  if coalesce(p_ok, false) then
    update public.app_friends set status = 'accepted' where id = f.id;
    return jsonb_build_object('ok', true, 'id', f.id, 'status', 'accepted');
  end if;

  delete from public.app_friends where id = f.id;
  return jsonb_build_object('ok', true, 'id', f.id, 'status', 'rejected');
end;
$$;

-- 好友页：好友 / 收到的申请 / 发出的申请
create or replace function public.api_friend_list(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u       public.app_users;
  friends jsonb;
  reqs    jsonb;
  sent    jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'fid', f.fid,
           'uid', f.other,
           'name', coalesce(x.display_name, x.username),
           'intimacy', f.intimacy,
           'streak', f.streak,
           'checked_today', exists (
             select 1 from public.app_checkin c
              where c.user_id = f.other
                and c.day = (now() at time zone 'Asia/Shanghai')::date
           )
         ) order by f.intimacy desc, coalesce(x.display_name, x.username)), '[]'::jsonb)
    into friends
    from (
      select fr.id as fid,
             case when fr.a = u.id then fr.b else fr.a end as other,
             fr.intimacy, fr.streak
        from public.app_friends fr
       where fr.status = 'accepted'
         and (fr.a = u.id or fr.b = u.id)
    ) f
    join public.app_users x on x.id = f.other;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', fr.id,
           'uid', case when fr.a = u.id then fr.b else fr.a end,
           'name', coalesce(x.display_name, x.username),
           'created_at', to_char(fr.created_at at time zone 'Asia/Shanghai', 'MM-DD HH24:MI')
         ) order by fr.created_at desc), '[]'::jsonb)
    into reqs
    from public.app_friends fr
    join public.app_users x
      on x.id = case when fr.a = u.id then fr.b else fr.a end
   where fr.status = 'pending'
     and fr.req_by <> u.id
     and (fr.a = u.id or fr.b = u.id);

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', fr.id,
           'uid', case when fr.a = u.id then fr.b else fr.a end,
           'name', coalesce(x.display_name, x.username)
         ) order by fr.created_at desc), '[]'::jsonb)
    into sent
    from public.app_friends fr
    join public.app_users x
      on x.id = case when fr.a = u.id then fr.b else fr.a end
   where fr.status = 'pending'
     and fr.req_by = u.id
     and (fr.a = u.id or fr.b = u.id);

  return jsonb_build_object(
    'ok', true,
    'friends', friends,
    'reqs', reqs,
    'sent', sent
  );
end;
$$;

-- 个人主页：看某个人的好友列表和签到天数（不用是好友也能看）
create or replace function public.api_friend_show(p_token text, p_uid uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  tgt  public.app_users;
  fl   jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into tgt from public.app_users where id = p_uid;
  if tgt.id is null then
    return jsonb_build_object('ok', false, 'error', '找不到这个人');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'uid', f.other,
           'name', coalesce(x.display_name, x.username),
           'intimacy', f.intimacy,
           'streak', f.streak
         ) order by f.intimacy desc, coalesce(x.display_name, x.username)), '[]'::jsonb)
    into fl
    from (
      select case when fr.a = tgt.id then fr.b else fr.a end as other,
             fr.intimacy, fr.streak
        from public.app_friends fr
       where fr.status = 'accepted'
         and (fr.a = tgt.id or fr.b = tgt.id)
    ) f
    join public.app_users x on x.id = f.other;

  return jsonb_build_object(
    'ok', true,
    'uid', tgt.id,
    'name', coalesce(tgt.display_name, tgt.username),
    'friends', fl,
    'checkin', jsonb_build_object(
      'streak', coalesce(tgt.ci_streak, 0),
      'best', coalesce(tgt.ci_best, 0)
    )
  );
end;
$$;

-- ------------------------------------------------------------
-- 六、论坛跟评 +10 宝石（保留 v15 全部旧逻辑）
-- ------------------------------------------------------------
create or replace function public.api_forum_reply(p_token text, p_post_id uuid, p_body text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  err   text;
  used  int;
  muted text;
  newid  uuid;
  v_gems int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  muted := public._mute_msg(u.id);
  if muted is not null then
    return jsonb_build_object('ok', false, 'error', muted);
  end if;

  if not exists (select 1 from public.app_forum_posts where id = p_post_id) then
    return jsonb_build_object('ok', false, 'error', '这条帖子已经不存在了');
  end if;

  err := public._forum_body_check(p_body, 200, '跟评');
  if err is not null then
    return jsonb_build_object('ok', false, 'error', err);
  end if;

  select count(*) into used
    from public.app_forum_replies
   where post_id = p_post_id and user_id = u.id;

  if used >= 3 then
    return jsonb_build_object('ok', false, 'error', '这条帖子你最多跟评 3 条');
  end if;

  insert into public.app_forum_replies (post_id, user_id, body)
  values (p_post_id, u.id, trim(p_body))
  returning id into newid;

  -- v38：每成功发一条评论 / 回复 +10 宝石（一次调用只加一次）
  update public.app_users
     set gems = coalesce(gems, 0) + 10
   where id = u.id
  returning gems into v_gems;

  return jsonb_build_object('ok', true, 'id', newid, 'gems', v_gems, 'reward', 10);
end;
$$;

-- ------------------------------------------------------------
-- 七、权限
-- ------------------------------------------------------------
revoke all on function public.api_checkin_do(text)                from public;
revoke all on function public.api_checkin_info(text)              from public;
revoke all on function public.api_checkin_month(text, text)       from public;
revoke all on function public.api_admin_checkin(text)             from public;
revoke all on function public.api_checkin_rewards_set(text, jsonb) from public;
revoke all on function public.api_shop_buy(text)                  from public;
revoke all on function public.api_shop_equip(text, int)           from public;
revoke all on function public.api_friend_req(text, uuid)          from public;
revoke all on function public.api_friend_ans(text, bigint, boolean) from public;
revoke all on function public.api_friend_list(text)               from public;
revoke all on function public.api_friend_show(text, uuid)         from public;
revoke all on function public.api_forum_reply(text, uuid, text)   from public;

grant execute on function public.api_checkin_do(text)                to anon, authenticated;
grant execute on function public.api_checkin_info(text)              to anon, authenticated;
grant execute on function public.api_checkin_month(text, text)       to anon, authenticated;
grant execute on function public.api_admin_checkin(text)             to anon, authenticated;
grant execute on function public.api_checkin_rewards_set(text, jsonb) to anon, authenticated;
grant execute on function public.api_shop_buy(text)                  to anon, authenticated;
grant execute on function public.api_shop_equip(text, int)           to anon, authenticated;
grant execute on function public.api_friend_req(text, uuid)          to anon, authenticated;
grant execute on function public.api_friend_ans(text, bigint, boolean) to anon, authenticated;
grant execute on function public.api_friend_list(text)               to anon, authenticated;
grant execute on function public.api_friend_show(text, uuid)         to anon, authenticated;
grant execute on function public.api_forum_reply(text, uuid, text)   to anon, authenticated;

select '✅ v38 签到 / 宝石 / 好友 已就绪' as result;


-- ==================== [0039] v39_安全与细节.sql ====================

-- ============================================================
-- v39：安全与细节（管理端宝石 / 发帖奖励 / IP 锁定 / 已读顺序 /
--      热点免审核 / 屏蔽词）
-- ------------------------------------------------------------
-- 1) 管理端给用户改 / 送宝石
--      api_admin_gems_add(p_token, p_user_id, p_delta)
--      api_admin_gems_set(p_token, p_user_id, p_gems)
-- 2) 论坛发主帖也 +10 宝石（跟评 v38 已有）
-- 3) 登录密码错误改成「封 IP，不封账号」
--      · app_login_ip：每个 IP 的失败次数 / 锁定到期
--      · 拿不到 IP（没有 x-forwarded-for）时不计数、不锁定
-- 4) 论坛已读名单按「已读时间」先后（先读在前）
--      · app_forum_reads 增加单调序号 ord，作为同一时刻的稳定次序
--      · 批量已读 now() + ordinality 毫秒，保证先后稳定
-- 5) 学生投稿热点免审核，直接进班级热点（返回 auto=true）
-- 6) 屏蔽词
--      · 管理端 api_admin_save_setting 认 banned_words
--      · api_banned_words() 给前端读
--      · _banned_hit(text) 内部命中判断
--      · 发帖 / 跟评 / 投稿命中直接报「包含违禁词语」
-- 全部可重复执行（create table if not exists / create or replace）。
-- ============================================================

-- ------------------------------------------------------------
-- 一、登录失败按 IP 锁定
-- ------------------------------------------------------------
create table if not exists public.app_login_ip (
  ip           text        primary key,
  fails        int         not null default 0,   -- 连续输错次数
  locked_until timestamptz,                      -- 锁定到期时间（null = 没锁）
  updated_at   timestamptz not null default now()
);

alter table public.app_login_ip enable row level security;
revoke all on public.app_login_ip from anon, authenticated;

-- 取当前请求的客户端 IP：只认 x-forwarded-for 的第一段
-- 拿不到（请求头为空 / 没有该头 / 格式不对 / 空串）返回 null，
-- 调用方据此「不计数、不锁定」，避免把所有人当成同一个 IP 误封。
create or replace function public._login_ip()
returns text
language plpgsql
stable
security definer
set search_path = public, extensions
as $$
declare
  hdr text;
  ip  text;
begin
  hdr := nullif(current_setting('request.headers', true), '');
  if hdr is null then
    return null;
  end if;

  begin
    ip := (hdr::jsonb ->> 'x-forwarded-for');
  exception when others then
    return null;
  end;

  if ip is null then
    return null;
  end if;

  -- 经过多层代理时是「客户端 IP, 代理 IP」，取第一段
  ip := trim(split_part(ip, ',', 1));
  if ip = '' then
    return null;
  end if;

  return ip;
end;
$$;

revoke all on function public._login_ip() from public, anon, authenticated;

-- 登录内核：保留 v29 全部参数 / 密码校验 / 停用 / 封禁 / 平台状态逻辑，
-- 只把「账号 locked_until」换成「IP 失败计数 + IP 锁定」。
create or replace function public._login_core(p_username text, p_password text, p_days int)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u        public.app_users;
  b        public.app_bans;
  tok      text;
  v_fails  int;
  v_locked timestamptz;
  v_ip     text;
  st       text;
  v_guard  text;
begin
  v_guard := public._guard_ok('login');
  if v_guard is not null then
    return jsonb_build_object('ok', false, 'error', v_guard);
  end if;
  if coalesce(trim(p_username), '') = '' or coalesce(p_password, '') = '' then
    return jsonb_build_object('ok', false, 'error', '请输入登录名和密码');
  end if;

  select * into u from public.app_users where username = lower(trim(p_username));

  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录名或密码不正确');
  end if;

  v_ip := public._login_ip();

  -- 该 IP 已被锁：直接拒绝（即使密码是对的）
  if v_ip is not null then
    select t.fails, t.locked_until into v_fails, v_locked
      from public.app_login_ip t
     where t.ip = v_ip;

    if not found then
      v_fails  := 0;
      v_locked := null;
    elsif v_locked is not null and v_locked > now() then
      return jsonb_build_object('ok', false, 'error', '尝试次数过多，请 10 分钟后再试');
    elsif v_locked is not null and v_locked <= now() then
      -- 锁已过期：清零，重新给 5 次机会
      update public.app_login_ip
         set fails = 0, locked_until = null, updated_at = now()
       where ip = v_ip;
      v_fails  := 0;
      v_locked := null;
    end if;
  end if;

  if extensions.crypt(p_password, u.password_hash) <> u.password_hash then
    -- 拿不到 IP：不计数也不锁（保持普通错误提示）
    if v_ip is null then
      return jsonb_build_object('ok', false, 'error', '登录名或密码不正确');
    end if;

    v_fails := coalesce(v_fails, 0) + 1;

    insert into public.app_login_ip (ip, fails, locked_until, updated_at)
    values (v_ip,
            v_fails,
            case when v_fails >= 5 then now() + interval '10 minutes' else null end,
            now())
    on conflict (ip) do update
      set fails        = excluded.fails,
          locked_until = excluded.locked_until,
          updated_at   = now();

    return jsonb_build_object(
      'ok', false,
      'error', case when v_fails >= 5
                    then '尝试次数过多，请 10 分钟后再试'
                    else '登录名或密码不正确（还可以试 ' || greatest(0, 5 - v_fails) || ' 次）' end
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
  values (tok, u.id, now() + (greatest(coalesce(p_days, 7), 1) || ' days')::interval);

  update public.app_users
     set last_login_at    = now(),
         login_count      = login_count + 1,
         login_fail_count = 0,
         locked_until     = null
   where id = u.id;

  -- 登录成功：清掉这个 IP 的失败计数
  if v_ip is not null then
    update public.app_login_ip
       set fails = 0, locked_until = null, updated_at = now()
     where ip = v_ip;
  end if;

  return jsonb_build_object('ok', true, 'token', tok, 'profile', public._profile_json(u));
end;
$$;

-- 网页版登录：仍是 7 天
create or replace function public.api_login(p_username text, p_password text)
returns jsonb
language sql
security definer
set search_path = public, extensions
as $$
  select public._login_core(p_username, p_password, 7);
$$;

-- App 登录：30 天
create or replace function public.api_login_keep(p_username text, p_password text)
returns jsonb
language sql
security definer
set search_path = public, extensions
as $$
  select public._login_core(p_username, p_password, 30);
$$;

revoke all on function public._login_core(text, text, int) from public, anon, authenticated;
revoke all on function public.api_login(text, text)         from public;
revoke all on function public.api_login_keep(text, text)    from public;
grant execute on function public.api_login(text, text)      to anon, authenticated;
grant execute on function public.api_login_keep(text, text) to anon, authenticated;

-- ------------------------------------------------------------
-- 二、屏蔽词
-- ------------------------------------------------------------

-- 把设置里的 banned_words 拆成数组：按换行 / 逗号（中英文）拆，trim、去空、去重，最多 500 个
create or replace function public._banned_words_arr()
returns text[]
language sql
stable
security definer
set search_path = public, extensions
as $$
  select coalesce(array_agg(w order by w), '{}'::text[])
    from (
      select distinct btrim(w) as w
        from regexp_split_to_table(
               coalesce(public._setting('banned_words'), ''),
               E'[\r\n,，]+'
             ) as t(w)
       where btrim(w) <> ''
       limit 500
    ) s;
$$;

revoke all on function public._banned_words_arr() from public, anon, authenticated;

-- 命中返回那个词，没命中返回 null
create or replace function public._banned_hit(p_text text)
returns text
language plpgsql
stable
security definer
set search_path = public, extensions
as $$
declare
  w text;
  t text;
begin
  t := lower(coalesce(p_text, ''));
  if t = '' then
    return null;
  end if;

  for w in select unnest(public._banned_words_arr()) loop
    if w <> '' and strpos(t, lower(w)) > 0 then
      return w;
    end if;
  end loop;

  return null;
end;
$$;

revoke all on function public._banned_hit(text) from public, anon, authenticated;

-- 给前端读取（没登录也能拿，用来提前提示）
create or replace function public.api_banned_words()
returns jsonb
language plpgsql
stable
security definer
set search_path = public, extensions
as $$
begin
  return jsonb_build_object(
    'ok', true,
    'words', to_jsonb(public._banned_words_arr())
  );
end;
$$;

revoke all on function public.api_banned_words() from public;
grant execute on function public.api_banned_words() to anon, authenticated;

-- 管理端保存设置：在 v33 白名单上多认 banned_words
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
               'status_search', 'status_class', 'status_forum', 'status_rank',
               'status_more', 'status_member', 'banned_words') then
    return jsonb_build_object('ok', false, 'error', '不认识的设置项：' || k);
  end if;

  if k = 'status_member' then
    if v not in ('run', 'down', 'hidden') then
      return jsonb_build_object('ok', false, 'error', '会员页状态只能是 run / down / hidden');
    end if;
  elsif k like 'status_%' or k = 'platform_status' then
    if v not in ('run', 'update', 'down') then
      return jsonb_build_object('ok', false, 'error', '状态只能是 run / update / down');
    end if;
  elsif k = 'banned_words' then
    -- 屏蔽词允许换行 / 逗号分隔，留足空间但别无限长
    if length(v) > 20000 then
      return jsonb_build_object('ok', false, 'error', '屏蔽词太长了，最多 20000 字');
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
-- 三、管理端宝石：加 / 设
-- ------------------------------------------------------------
create or replace function public.api_admin_gems_add(
  p_token   text,
  p_user_id uuid,
  p_delta   int
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid     uuid;
  v_guard text;
  d       int;
  v_gems  int;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v_guard := public._guard_ok('admin');
  if v_guard is not null then
    return jsonb_build_object('ok', false, 'error', v_guard);
  end if;

  if p_user_id is null then
    return jsonb_build_object('ok', false, 'error', '请选择要改宝石的用户');
  end if;

  -- 单次最多 ±100000，结果不能小于 0
  d := greatest(-100000, least(coalesce(p_delta, 0), 100000));

  update public.app_users
     set gems = greatest(0, coalesce(gems, 0) + d)
   where id = p_user_id
  returning gems into v_gems;

  if not found then
    return jsonb_build_object('ok', false, 'error', '这个账号不存在了');
  end if;

  return jsonb_build_object('ok', true, 'user_id', p_user_id, 'gems', v_gems);
end;
$$;

create or replace function public.api_admin_gems_set(
  p_token   text,
  p_user_id uuid,
  p_gems    int
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid     uuid;
  v_guard text;
  v_gems  int;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v_guard := public._guard_ok('admin');
  if v_guard is not null then
    return jsonb_build_object('ok', false, 'error', v_guard);
  end if;

  if p_user_id is null then
    return jsonb_build_object('ok', false, 'error', '请选择要改宝石的用户');
  end if;

  v_gems := greatest(0, coalesce(p_gems, 0));

  update public.app_users
     set gems = v_gems
   where id = p_user_id;

  if not found then
    return jsonb_build_object('ok', false, 'error', '这个账号已经不存在了');
  end if;

  return jsonb_build_object('ok', true, 'user_id', p_user_id, 'gems', v_gems);
end;
$$;

revoke all on function public.api_admin_gems_add(text, uuid, int) from public;
revoke all on function public.api_admin_gems_set(text, uuid, int) from public;
grant execute on function public.api_admin_gems_add(text, uuid, int) to anon, authenticated;
grant execute on function public.api_admin_gems_set(text, uuid, int) to anon, authenticated;

-- ------------------------------------------------------------
-- 四、论坛发主帖 +10 宝石（保留 v34 的引用 / @ / 分类 / 限额逻辑）
-- ------------------------------------------------------------
create or replace function public.api_forum_post(
  p_token     text,
  p_body      text,
  p_cat_id    uuid    default null,
  p_quote_id  uuid    default null,
  p_mentions  uuid[]  default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u      public.app_users;
  err    text;
  lim    int;
  used   int;
  muted  text;
  newid  uuid;
  qt     text;
  qa     text;
  mid    uuid;
  one    uuid;
  who    text;
  mcnt   int := 0;
  v_gems int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  muted := public._mute_msg(u.id);
  if muted is not null then
    return jsonb_build_object('ok', false, 'error', muted);
  end if;

  if p_cat_id is not null
     and not exists (select 1 from public.app_forum_cats where id = p_cat_id and status = 'approved') then
    return jsonb_build_object('ok', false, 'error', '这个类别不存在了');
  end if;

  err := public._forum_body_check(p_body, 200, '帖子');
  if err is not null then
    return jsonb_build_object('ok', false, 'error', err);
  end if;

  -- 屏蔽词
  if public._banned_hit(p_body) is not null then
    raise exception '包含违禁词语';
  end if;

  /* 引用：留一份快照，原帖删了也不会变成空白 */
  if p_quote_id is not null then
    select left(p.body, 200), coalesce(au.display_name, au.username)
      into qt, qa
      from public.app_forum_posts p
      join public.app_users au on au.id = p.user_id
     where p.id = p_quote_id;

    if qt is null then
      return jsonb_build_object('ok', false, 'error', '要引用的帖子已经删掉了');
    end if;
  end if;

  lim := case when u.role = 'vip' then 5 else 3 end;
  select count(*) into used
    from public.app_forum_posts
   where user_id = u.id
     and (created_at at time zone 'Asia/Shanghai')::date
         = (now() at time zone 'Asia/Shanghai')::date;

  if used >= lim then
    return jsonb_build_object('ok', false, 'error', '今天已经发了 ' || lim || ' 条，明天再来吧');
  end if;

  insert into public.app_forum_posts (user_id, body, cat_id, quote_id, quote_text, quote_author)
  values (u.id, trim(p_body), p_cat_id, p_quote_id,
          coalesce(qt, ''), coalesce(qa, ''))
  returning id into newid;

  /* @ 提醒：给被 @ 的人发一封站内信（最多 5 个，跳过自己） */
  who := coalesce(u.display_name, u.username);
  if p_mentions is not null then
    for one in select distinct x from unnest(p_mentions) as x loop
      exit when mcnt >= 5;
      if one is not null and one <> u.id
         and exists (select 1 from public.app_users where id = one) then
        insert into public.app_mails (subject, body, allow_reply, to_all, created_by)
        values ('有人 @ 了你',
                who || ' 在论坛里 @ 了你：' || left(trim(p_body), 40),
                false, false, '系统')
        returning id into mid;

        insert into public.app_mail_targets (mail_id, user_id)
        values (mid, one)
        on conflict do nothing;

        mcnt := mcnt + 1;
      end if;
    end loop;
  end if;

  -- v39：发主帖成功也 +10 宝石（一次调用只加一次）
  update public.app_users
     set gems = coalesce(gems, 0) + 10
   where id = u.id
  returning gems into v_gems;

  return jsonb_build_object(
    'ok', true,
    'id', newid,
    'mentioned', mcnt,
    'gems', v_gems,
    'reward', 10
  );
end;
$$;

revoke all on function public.api_forum_post(text, text, uuid, uuid, uuid[]) from public;
grant execute on function public.api_forum_post(text, text, uuid, uuid, uuid[]) to anon, authenticated;

-- ------------------------------------------------------------
-- 五、论坛跟评：保留 v38 的 +10 宝石，补屏蔽词
-- ------------------------------------------------------------
create or replace function public.api_forum_reply(p_token text, p_post_id uuid, p_body text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  err   text;
  used  int;
  muted text;
  newid uuid;
  v_gems int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  muted := public._mute_msg(u.id);
  if muted is not null then
    return jsonb_build_object('ok', false, 'error', muted);
  end if;

  if not exists (select 1 from public.app_forum_posts where id = p_post_id) then
    return jsonb_build_object('ok', false, 'error', '这条帖子已经不存在了');
  end if;

  err := public._forum_body_check(p_body, 200, '跟评');
  if err is not null then
    return jsonb_build_object('ok', false, 'error', err);
  end if;

  -- 屏蔽词
  if public._banned_hit(p_body) is not null then
    raise exception '包含违禁词语';
  end if;

  select count(*) into used
    from public.app_forum_replies
   where post_id = p_post_id and user_id = u.id;

  if used >= 3 then
    return jsonb_build_object('ok', false, 'error', '这条帖子你最多跟评 3 条');
  end if;

  insert into public.app_forum_replies (post_id, user_id, body)
  values (p_post_id, u.id, trim(p_body))
  returning id into newid;

  -- v38：每成功发一条评论 / 回复 +10 宝石（一次调用只加一次）
  update public.app_users
     set gems = coalesce(gems, 0) + 10
   where id = u.id
  returning gems into v_gems;

  return jsonb_build_object('ok', true, 'id', newid, 'gems', v_gems, 'reward', 10);
end;
$$;

revoke all on function public.api_forum_reply(text, uuid, text) from public;
grant execute on function public.api_forum_reply(text, uuid, text) to anon, authenticated;

-- ------------------------------------------------------------
-- 六、热点投稿免审核（保留每周 3 次限制）
-- ------------------------------------------------------------
create or replace function public.api_news_apply(
  p_token   text,
  p_title   text,
  p_sub     text,
  p_content text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  tt    text;
  sb    text;
  body  text;
  used  int;
  newid uuid;
  who   text;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  tt   := trim(coalesce(p_title, ''));
  sb   := trim(coalesce(p_sub, ''));
  body := trim(coalesce(p_content, ''));

  if tt = '' then
    return jsonb_build_object('ok', false, 'error', '标题不能为空');
  end if;
  if length(tt) > 40 then
    return jsonb_build_object('ok', false, 'error', '标题最多 40 个字');
  end if;
  if length(sb) > 40 then
    return jsonb_build_object('ok', false, 'error', '小字最多 40 个字');
  end if;
  if length(coalesce(p_content, '')) > 2000 then
    return jsonb_build_object('ok', false, 'error', '正文最多 2000 字');
  end if;

  -- 屏蔽词：标题 / 小字 / 正文都要查
  if public._banned_hit(tt) is not null
     or public._banned_hit(sb) is not null
     or public._banned_hit(body) is not null then
    raise exception '包含违禁词语';
  end if;

  select count(*) into used from public.app_news_applies
   where user_id = u.id and created_at > now() - interval '7 days';
  if used >= 3 then
    return jsonb_build_object('ok', false, 'error', '7 天内最多投稿 3 次，下周再来吧');
  end if;

  -- v39：学生投稿直接通过，不再等管理员审核
  insert into public.app_news_applies (user_id, title, sub, content, status, decided_at)
  values (u.id, left(tt, 40), left(sb, 40), coalesce(p_content, ''), 'approved', now())
  returning id into newid;

  -- 立刻进班级热点（和 api_admin_news_decide 同意时一致）
  who := coalesce(u.display_name, u.username);
  insert into public.app_announcements (title, sub, content, pinned, author)
  values (left(tt, 40), left(sb, 40),
          case when body = '' then left(tt, 40) else coalesce(p_content, '') end,
          false, who);

  return jsonb_build_object(
    'ok', true,
    'id', newid,
    'auto', true,
    'status', 'approved'
  );
end;
$$;

revoke all on function public.api_news_apply(text, text, text, text) from public;
grant execute on function public.api_news_apply(text, text, text, text) to anon, authenticated;

-- ------------------------------------------------------------
-- 七、论坛已读名单按已读顺序
--    ord 是单调递增序号，同一时刻（now() 相同）也能分出先后
-- ------------------------------------------------------------
alter table public.app_forum_reads add column if not exists ord bigserial;

-- 单条已读
create or replace function public.api_forum_read(p_token text, p_post_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u         public.app_users;
  out_names jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if u.role <> 'admin' and exists (select 1 from public.app_forum_posts where id = p_post_id) then
    insert into public.app_forum_reads (post_id, user_id)
    values (p_post_id, u.id)
    on conflict do nothing;
  end if;

  select coalesce(jsonb_agg(coalesce(ru.display_name, ru.username)
                            order by r.created_at, r.ord), '[]'::jsonb)
    into out_names
    from public.app_forum_reads r
    join public.app_users ru on ru.id = r.user_id
   where r.post_id = p_post_id
     and ru.role <> 'admin';

  return jsonb_build_object('ok', true, 'readers', out_names);
end;
$$;

revoke all on function public.api_forum_read(text, uuid) from public;
grant execute on function public.api_forum_read(text, uuid) to anon, authenticated;

-- 批量已读：一次写多条时用 now() + ordinality 毫秒，先后稳定
create or replace function public.api_forum_read_many(p_token text, p_ids uuid[])
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  ids  uuid[];
  out  jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  ids := coalesce(p_ids, '{}')::uuid[];

  -- 管理员不算已读，也不记录
  if u.role <> 'admin' and array_length(ids, 1) is not null then
    insert into public.app_forum_reads (post_id, user_id, created_at)
    select p.id,
           u.id,
           now() + (t.ord * interval '1 millisecond')
      from unnest(ids) with ordinality as t(pid, ord)
      join public.app_forum_posts p on p.id = t.pid
     order by t.ord
    on conflict (post_id, user_id) do nothing;
  end if;

  select coalesce(jsonb_object_agg(t.pid::text, t.names), '{}'::jsonb)
    into out
    from (
      select p.id as pid,
             coalesce((
               select jsonb_agg(jsonb_build_object(
                        'id', ru.id,
                        'name', coalesce(ru.display_name, ru.username)
                      ) order by rd.created_at, rd.ord)
                 from public.app_forum_reads rd
                 join public.app_users ru on ru.id = rd.user_id
                where rd.post_id = p.id and ru.role <> 'admin'
             ), '[]'::jsonb) as names
        from public.app_forum_posts p
       where p.id = any(ids)
    ) t;

  return jsonb_build_object('ok', true, 'readers', out);
end;
$$;

revoke all on function public.api_forum_read_many(text, uuid[]) from public;
grant execute on function public.api_forum_read_many(text, uuid[]) to anon, authenticated;

-- 帖子列表：保留 v34 的引用 / 点赞 / 分类 / 状态，readers 按已读时间
create or replace function public.api_forum_list(p_token text, p_scope text default 'all')
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  rows  jsonb;
  lim   int;
  used  int;
  sc    text;
  cid   uuid;
  cat   public.app_forum_cats;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  sc := coalesce(nullif(trim(p_scope), ''), 'all');
  if sc not in ('all', 'public') then
    begin
      cid := sc::uuid;
    exception when others then
      cid := null;
      sc := 'all';
    end;
  end if;

  if sc not in ('all', 'public') and cid is not null then
    select * into cat from public.app_forum_cats where id = cid and status = 'approved';
    if cat.id is null then
      return jsonb_build_object('ok', false, 'error', '这个类别不存在了');
    end if;
  end if;

  delete from public.app_bans  where until is not null and until <= now();
  delete from public.app_mutes where until is not null and until <= now();

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', p.id,
           'body', p.body,
           'user_id', p.user_id,
           'cat_id', p.cat_id,
           'cat_name', ct.name,
           'author', coalesce(au.display_name, au.username),
           'author_role', au.role,
           'author_banned', (b.user_id is not null),
           'author_banned_forever', (b.user_id is not null and b.until is null),
           'author_muted', (mt.user_id is not null),
           'author_muted_forever', (mt.user_id is not null and mt.until is null),
           'is_mine', p.user_id = u.id,
           'created_at', to_char(p.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI'),
           'quote_id', p.quote_id,
           'quote_text', p.quote_text,
           'quote_author', p.quote_author,
           'reply_count', (select count(*) from public.app_forum_replies r where r.post_id = p.id),
           'like_count', (select count(*) from public.app_forum_likes lk where lk.post_id = p.id),
           'liked', exists (select 1 from public.app_forum_likes lk where lk.post_id = p.id and lk.user_id = u.id),
           'likers', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', lu.id,
                      'name', coalesce(lu.display_name, lu.username)
                    ) order by lk2.created_at desc)
               from (select lk3.user_id, lk3.created_at
                       from public.app_forum_likes lk3
                      where lk3.post_id = p.id
                      order by lk3.created_at desc
                      limit 3) lk2
               join public.app_users lu on lu.id = lk2.user_id
           ), '[]'::jsonb),
           'readers', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', ru.id,
                      'name', coalesce(ru.display_name, ru.username)
                    ) order by rd.created_at, rd.ord)
               from public.app_forum_reads rd
               join public.app_users ru on ru.id = rd.user_id
              where rd.post_id = p.id and ru.role <> 'admin'
           ), '[]'::jsonb)
         ) order by p.created_at desc), '[]'::jsonb)
    into rows
    from public.app_forum_posts p
    join public.app_users au on au.id = p.user_id
    left join public.app_forum_cats ct on ct.id = p.cat_id
    left join public.app_bans b on b.user_id = p.user_id
    left join public.app_mutes mt on mt.user_id = p.user_id
   where (sc = 'all')
      or (sc = 'public' and p.cat_id is null)
      or (cid is not null and p.cat_id = cid);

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
    'muted', public._mute_msg(u.id),
    'scope', case when cid is not null then cid::text else sc end,
    'cat', case when cat.id is not null then jsonb_build_object(
             'id', cat.id, 'name', cat.name, 'sub', cat.sub,
             'official', cat.created_by is null,
             'creator', case when cat.created_by is null then '官方'
                             else (select coalesce(display_name, username) from public.app_users where id = cat.created_by) end
           ) else null end
  );
end;
$$;

revoke all on function public.api_forum_list(text, text) from public;
grant execute on function public.api_forum_list(text, text) to anon, authenticated;


-- ------------------------------------------------------------
-- 八、修「连续签到奖励保存」报错（DELETE requires a WHERE clause）
--   用户已经跑过旧 v38 的库，直接跑 v39 也能修好，不用重跑 v38
-- ------------------------------------------------------------
create or replace function public.api_checkin_rewards_set(p_token text, p_rewards jsonb)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
  it  jsonb;
  d   int;
  txt text;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if p_rewards is null or jsonb_typeof(p_rewards) <> 'array' then
    return jsonb_build_object('ok', false, 'error', '奖励数据要是一个数组');
  end if;

  /* 关键修复：Supabase 要求 DELETE 必须带 WHERE，否则报 DELETE requires a WHERE clause */
  delete from public.app_checkin_rewards where true;

  for it in select * from jsonb_array_elements(p_rewards) loop
    begin
      d := (it ->> 'days')::int;
    exception when others then
      d := null;
    end;

    if d is not null and d > 0 then
      txt := left(trim(coalesce(it ->> 'text', '')), 200);
      insert into public.app_checkin_rewards (days, reward, updated_at)
      values (d, txt, now())
      on conflict (days) do update
        set reward = excluded.reward,
            updated_at = now();
    end if;
  end loop;

  return jsonb_build_object('ok', true, 'rewards', public._checkin_rewards_json());
end;
$$;

revoke all on function public.api_checkin_rewards_set(text, jsonb) from public;
grant execute on function public.api_checkin_rewards_set(text, jsonb) to anon, authenticated;

select '✅ v39 安全与细节 已就绪（管理端宝石 / 发帖奖励 / IP 锁定 / 已读顺序 / 热点免审 / 屏蔽词）' as result;


-- ==================== [0040] v40_核心升级.sql ====================

-- ============================================================
-- v40：核心升级（全员宝石 / 保护降价 / 热点加宝石 / 宝石券 /
--      头像与上次上线 / 论坛发图 / 半自动付费开 VIP / Storage）
-- ------------------------------------------------------------
-- 1) api_admin_gems_all   管理端给全员加宝石
-- 2) api_shop_buy         忘签到保护 300 → 200 宝石
-- 3) api_news_apply       每周 10 条热点，每条 +10 宝石
-- 4) app_vip_coupons      新增 kind（vip/gems）与 gems 列，
--                         宝石券与 VIP 券并存
-- 5) 头像（两个月只能改一次）+ 上次上线（会话触发器 + 心跳）
-- 6) 论坛发图（每天配额：VIP 2 张、其他人 1 张）
-- 7) app_orders           下单 → 管理端确认 → 自动开 VIP
-- 8) Supabase Storage     media 公开桶 + 读写策略
-- 全部可重复执行；函数统一 security definer + 固定 search_path。
-- ============================================================

-- ------------------------------------------------------------
-- 一、管理端：给全员加宝石
--    只影响 role in ('user','vip','staff') 的账号；
--    单次夹在 -100000..100000，结果不小于 0。
-- ------------------------------------------------------------
create or replace function public.api_admin_gems_all(
  p_token text,
  p_delta int
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid     uuid;
  v_guard text;
  d       int;
  cnt     int := 0;
  total   bigint := 0;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v_guard := public._guard_ok('admin');
  if v_guard is not null then
    return jsonb_build_object('ok', false, 'error', v_guard);
  end if;

  d := greatest(-100000, least(coalesce(p_delta, 0), 100000));

  /* 先用 CTE 记下旧值，再统一加减，最后算出「实际净增减」 */
  with target as (
    select id, coalesce(gems, 0) as old_gems
      from public.app_users
     where role in ('user', 'vip', 'staff')
  ),
  upd as (
    update public.app_users u
       set gems = greatest(0, coalesce(u.gems, 0) + d)
      from target t
     where u.id = t.id
    returning u.id, u.gems
  )
  select count(*)::int,
         coalesce(sum(upd.gems - t.old_gems), 0)::bigint
    into cnt, total
    from upd
    join target t on t.id = upd.id;

  return jsonb_build_object('ok', true, 'count', cnt, 'gems', total);
end;
$$;

revoke all on function public.api_admin_gems_all(text, int) from public;
grant execute on function public.api_admin_gems_all(text, int) to anon, authenticated;

-- ------------------------------------------------------------
-- 二、商城：忘签到保护降价到 200 宝石
--    （其余逻辑与 v38 完全一致，只改成本与返回的 cost）
-- ------------------------------------------------------------
create or replace function public.api_shop_buy(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  cost     int := 200;
  u        public.app_users;
  newgems  int;
  newowned int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into u from public.app_users where id = u.id for update;

  if coalesce(u.gems, 0) < cost then
    return jsonb_build_object(
      'ok', false,
      'error', '宝石不够，还差 ' || (cost - coalesce(u.gems, 0)) || ' 颗',
      'cost', cost,
      'gems', coalesce(u.gems, 0),
      'owned', coalesce(u.protect_owned, 0),
      'equipped', coalesce(u.protect_equipped, 0)
    );
  end if;

  newgems  := u.gems - cost;
  newowned := coalesce(u.protect_owned, 0) + 1;

  update public.app_users
     set gems = newgems,
         protect_owned = newowned
   where id = u.id;

  return jsonb_build_object(
    'ok', true,
    'cost', cost,
    'gems', newgems,
    'owned', newowned,
    'equipped', coalesce(u.protect_equipped, 0)
  );
end;
$$;

revoke all on function public.api_shop_buy(text) from public;
grant execute on function public.api_shop_buy(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 三、热点投稿：每周 10 条，发一条 +10 宝石
--    保留 v39：自动通过（auto=true）、屏蔽词检查、7 天窗口
-- ------------------------------------------------------------
create or replace function public.api_news_apply(
  p_token   text,
  p_title   text,
  p_sub     text,
  p_content text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u      public.app_users;
  tt     text;
  sb     text;
  body   text;
  used   int;
  newid  uuid;
  who    text;
  v_gems int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  tt   := trim(coalesce(p_title, ''));
  sb   := trim(coalesce(p_sub, ''));
  body := trim(coalesce(p_content, ''));

  if tt = '' then
    return jsonb_build_object('ok', false, 'error', '标题不能为空');
  end if;
  if length(tt) > 40 then
    return jsonb_build_object('ok', false, 'error', '标题最多 40 个字');
  end if;
  if length(sb) > 40 then
    return jsonb_build_object('ok', false, 'error', '小字最多 40 个字');
  end if;
  if length(coalesce(p_content, '')) > 2000 then
    return jsonb_build_object('ok', false, 'error', '正文最多 2000 字');
  end if;

  /* 屏蔽词：标题 / 小字 / 正文都要查 */
  if public._banned_hit(tt) is not null
     or public._banned_hit(sb) is not null
     or public._banned_hit(body) is not null then
    raise exception '包含违禁词语';
  end if;

  /* 每周上限：最近 7 天最多 10 条 */
  select count(*) into used from public.app_news_applies
   where user_id = u.id and created_at > now() - interval '7 days';
  if used >= 10 then
    return jsonb_build_object('ok', false, 'error', '7 天内最多投稿 10 次，下周再来吧');
  end if;

  /* 学生投稿直接通过，不再等管理员审核（v39 行为） */
  insert into public.app_news_applies (user_id, title, sub, content, status, decided_at)
  values (u.id, left(tt, 40), left(sb, 40), coalesce(p_content, ''), 'approved', now())
  returning id into newid;

  /* 立刻进班级热点（和 api_admin_news_decide 同意时一致） */
  who := coalesce(u.display_name, u.username);
  insert into public.app_announcements (title, sub, content, pinned, author)
  values (left(tt, 40), left(sb, 40),
          case when body = '' then left(tt, 40) else coalesce(p_content, '') end,
          false, who);

  /* v40：投稿成功 +10 宝石 */
  update public.app_users
     set gems = coalesce(gems, 0) + 10
   where id = u.id
  returning gems into v_gems;

  return jsonb_build_object(
    'ok', true,
    'id', newid,
    'auto', true,
    'status', 'approved',
    'gems', v_gems,
    'reward', 10
  );
end;
$$;

revoke all on function public.api_news_apply(text, text, text, text) from public;
grant execute on function public.api_news_apply(text, text, text, text) to anon, authenticated;

-- ------------------------------------------------------------
-- 四、兑换券升级：VIP 券 + 宝石券
-- ------------------------------------------------------------
alter table public.app_vip_coupons add column if not exists kind text default 'vip';
alter table public.app_vip_coupons add column if not exists gems int default 0;

-- 宝石券不需要方案 / 天数，把旧的非空与天数检查放宽
alter table public.app_vip_coupons alter column plan_id drop not null;
alter table public.app_vip_coupons alter column days    drop not null;
alter table public.app_vip_coupons drop constraint if exists app_vip_coupons_days_check;

/* 新的约束：
   · VIP 券：必须有方案，天数 1..3650
   · 宝石券：无方案、天数 0、宝石 1..100000 */
do $$
begin
  if not exists (
    select 1 from pg_constraint
     where conname = 'app_vip_coupons_kind_chk'
       and conrelid = 'public.app_vip_coupons'::regclass
  ) then
    alter table public.app_vip_coupons
      add constraint app_vip_coupons_kind_chk
      check (
        kind in ('vip', 'gems')
        and (
          (kind = 'vip'
             and plan_id is not null
             and days between 1 and 3650)
          or
          (kind = 'gems'
             and plan_id is null
             and days = 0
             and gems between 1 and 100000)
        )
      );
  end if;
end $$;

-- 旧的 5 参数版本删掉，统一走带 kind / gems 的新版本
drop function if exists public.api_admin_coupon_save(text, text, text, uuid, int);

create or replace function public.api_admin_coupon_save(
  p_token   text,
  p_name    text,
  p_code    text,
  p_plan_id uuid,
  p_days    int,
  p_kind    text default 'vip',
  p_gems    int  default 0
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  nm    text;
  cd    text;
  k     text;
  g     int;
  d     int;
  newid uuid;
  pl    public.app_member_plans;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  nm := trim(coalesce(p_name, ''));
  if nm = '' then return jsonb_build_object('ok', false, 'error', '请填兑换券名称'); end if;
  if length(nm) > 40 then return jsonb_build_object('ok', false, 'error', '名称最多 40 个字'); end if;

  cd := upper(trim(coalesce(p_code, '')));
  if cd !~ '^[A-Z0-9_-]{4,40}$' then
    return jsonb_build_object('ok', false, 'error', '编号只能是 4-40 位字母、数字、- 或 _');
  end if;

  k := lower(trim(coalesce(p_kind, 'vip')));
  if k not in ('vip', 'gems') then
    return jsonb_build_object('ok', false, 'error', '兑换券类型只能是 vip 或 gems');
  end if;

  if k = 'vip' then
    if p_days is null or p_days < 1 or p_days > 3650 then
      return jsonb_build_object('ok', false, 'error', '天数要在 1-3650 之间');
    end if;

    select * into pl from public.app_member_plans where id = p_plan_id;
    if pl.id is null then
      return jsonb_build_object('ok', false, 'error', '请选择一个会员方案');
    end if;

    d := p_days;
    g := 0;
  else
    /* 宝石券：不看方案 / 天数，只看宝石数量 */
    g := coalesce(p_gems, 0);
    if g < 1 or g > 100000 then
      return jsonb_build_object('ok', false, 'error', '宝石数量要在 1-100000 之间');
    end if;

    p_plan_id := null;
    d := 0;
  end if;

  if exists (select 1 from public.app_vip_coupons where code = cd) then
    return jsonb_build_object('ok', false, 'error', '这个编号已经用过了，换一个');
  end if;

  insert into public.app_vip_coupons (name, code, plan_id, days, kind, gems, created_by)
  values (nm, cd, p_plan_id, d, k, g, aid)
  returning id into newid;

  return jsonb_build_object('ok', true, 'id', newid, 'kind', k, 'code', cd);
end;
$$;

create or replace function public.api_admin_coupon_list(p_token text)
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
           'id', c.id,
           'name', c.name,
           'code', c.code,
           'kind', coalesce(c.kind, 'vip'),
           'gems', coalesce(c.gems, 0),
           'days', coalesce(c.days, 0),
           'plan_id', c.plan_id,
           'plan_name', case when coalesce(c.kind, 'vip') = 'gems' then '宝石'
                             else coalesce(p.name, '会员') end,
           'used', (c.redeemed_at is not null),
           'used_by', case when c.redeemed_by is null then ''
                           else coalesce((select coalesce(u.display_name, u.username)
                                            from public.app_users u where u.id = c.redeemed_by), '') end,
           'used_at', case when c.redeemed_at is null then ''
                           else to_char(c.redeemed_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI') end,
           'created_at', to_char(c.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
         ) order by c.created_at desc), '[]'::jsonb)
    into rows
    from public.app_vip_coupons c
    left join public.app_member_plans p on p.id = c.plan_id;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

create or replace function public.api_coupon_preview(p_token text, p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u  public.app_users;
  cd text;
  c  public.app_vip_coupons;
  pl public.app_member_plans;
  k  text;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  cd := upper(trim(coalesce(p_code, '')));
  if cd !~ '^[A-Z0-9_-]{4,40}$' then
    return jsonb_build_object('ok', false, 'error', '这不是有效的兑换券编号');
  end if;

  select * into c from public.app_vip_coupons where code = cd;
  if c.id is null then
    return jsonb_build_object('ok', false, 'error', '没有这张兑换券，请核对编号');
  end if;

  if c.redeemed_at is not null then
    return jsonb_build_object('ok', false, 'error', '这张兑换券已经被用过了');
  end if;

  k := coalesce(c.kind, 'vip');

  if k = 'vip' then
    select * into pl from public.app_member_plans where id = c.plan_id;
  end if;

  return jsonb_build_object(
    'ok', true,
    'code', c.code,
    'name', c.name,
    'kind', k,
    'gems', coalesce(c.gems, 0),
    'days', coalesce(c.days, 0),
    'plan_name', case when k = 'gems' then '宝石' else coalesce(pl.name, '会员') end,
    'plan_id', c.plan_id
  );
end;
$$;

create or replace function public.api_coupon_redeem(p_token text, p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u         public.app_users;
  cd        text;
  c         public.app_vip_coupons;
  pl        public.app_member_plans;
  guard     text;
  base      timestamptz;
  until_new timestamptz;
  k         text;
  g         int;
  cur_gems  int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if u.role not in ('user', 'vip') then
    return jsonb_build_object('ok', false, 'error', '这个账号不能兑换');
  end if;

  guard := public._guard_ok('coupon');
  if guard is not null then
    return jsonb_build_object('ok', false, 'error', guard);
  end if;

  cd := upper(trim(coalesce(p_code, '')));
  if cd !~ '^[A-Z0-9_-]{4,40}$' then
    return jsonb_build_object('ok', false, 'error', '这不是有效的兑换券编号');
  end if;

  /* 锁住这一行：两个手机同时点，只有一个能兑换成功 */
  select * into c from public.app_vip_coupons where code = cd for update;
  if c.id is null then
    return jsonb_build_object('ok', false, 'error', '没有这张兑换券，请核对编号');
  end if;
  if c.redeemed_at is not null then
    return jsonb_build_object('ok', false, 'error', '这张兑换券已经被用过了');
  end if;

  k := coalesce(c.kind, 'vip');

  if k = 'gems' then
    /* 宝石券：只加宝石，不碰 VIP */
    g := greatest(0, coalesce(c.gems, 0));
    if g <= 0 then
      return jsonb_build_object('ok', false, 'error', '这张兑换券没有宝石');
    end if;

    update public.app_users
       set gems = coalesce(gems, 0) + g
     where id = u.id
    returning gems into cur_gems;

    update public.app_vip_coupons
       set redeemed_by = u.id,
           redeemed_at = now()
     where id = c.id;

    return jsonb_build_object(
      'ok', true,
      'code', c.code,
      'name', c.name,
      'kind', 'gems',
      'gems_added', g,
      'gems', cur_gems,
      'days', 0,
      'plan_name', '宝石'
    );
  end if;

  /* VIP 券：沿用 v36 逻辑 */
  select * into pl from public.app_member_plans where id = c.plan_id;

  base := greatest(coalesce(u.vip_until, now()), now());
  until_new := base + ((coalesce(c.days, 0)) || ' days')::interval;

  update public.app_users
     set role = 'vip',
         member_plan_id = c.plan_id,
         vip_until = until_new
   where id = u.id;

  update public.app_vip_coupons
     set redeemed_by = u.id,
         redeemed_at = now()
   where id = c.id;

  select coalesce(gems, 0) into cur_gems from public.app_users where id = u.id;

  return jsonb_build_object(
    'ok', true,
    'code', c.code,
    'name', c.name,
    'kind', 'vip',
    'gems_added', 0,
    'gems', cur_gems,
    'days', coalesce(c.days, 0),
    'plan_name', coalesce(pl.name, '会员'),
    'vip_until', to_char(until_new at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
  );
end;
$$;

create or replace function public.api_my_coupons(p_token text)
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
           'id', c.id,
           'name', c.name,
           'code', c.code,
           'kind', coalesce(c.kind, 'vip'),
           'gems', coalesce(c.gems, 0),
           'days', coalesce(c.days, 0),
           'plan_name', case when coalesce(c.kind, 'vip') = 'gems' then '宝石'
                             else coalesce(p.name, '会员') end,
           'used_at', to_char(c.redeemed_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
         ) order by c.redeemed_at desc), '[]'::jsonb)
    into rows
    from public.app_vip_coupons c
    left join public.app_member_plans p on p.id = c.plan_id
   where c.redeemed_by = u.id;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

revoke all on function public.api_admin_coupon_save(text, text, text, uuid, int, text, int) from public;
revoke all on function public.api_admin_coupon_list(text) from public;
revoke all on function public.api_coupon_preview(text, text) from public;
revoke all on function public.api_coupon_redeem(text, text) from public;
revoke all on function public.api_my_coupons(text) from public;

grant execute on function public.api_admin_coupon_save(text, text, text, uuid, int, text, int) to anon, authenticated;
grant execute on function public.api_admin_coupon_list(text) to anon, authenticated;
grant execute on function public.api_coupon_preview(text, text) to anon, authenticated;
grant execute on function public.api_coupon_redeem(text, text) to anon, authenticated;
grant execute on function public.api_my_coupons(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 五、头像 + 上次上线
-- ------------------------------------------------------------
alter table public.app_users add column if not exists avatar_url   text default '';
alter table public.app_users add column if not exists avatar_set_at timestamptz;
alter table public.app_users add column if not exists last_seen     timestamptz;

-- 设置头像：只允许空串或 http(s) 地址，两个月只能改一次
create or replace function public.api_set_avatar(p_token text, p_url text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u        public.app_users;
  url      text;
  last_at  timestamptz;
  new_at   timestamptz;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  url := trim(coalesce(p_url, ''));
  if length(url) > 500 then
    return jsonb_build_object('ok', false, 'error', '头像地址最多 500 个字符');
  end if;
  if url <> '' and url !~* '^https?://' then
    return jsonb_build_object('ok', false, 'error', '头像地址要以 http:// 或 https:// 开头');
  end if;

  select avatar_set_at into last_at from public.app_users where id = u.id;
  if last_at is not null and last_at + interval '2 months' > now() then
    return jsonb_build_object('ok', false, 'error', '两个月只能改一次头像');
  end if;

  update public.app_users
     set avatar_url = url,
         avatar_set_at = now()
   where id = u.id
  returning avatar_set_at into new_at;

  return jsonb_build_object(
    'ok', true,
    'avatar_url', url,
    'next_at', to_char((new_at + interval '2 months') at time zone 'Asia/Shanghai',
                       'YYYY-MM-DD HH24:MI')
  );
end;
$$;

revoke all on function public.api_set_avatar(text, text) from public;
grant execute on function public.api_set_avatar(text, text) to anon, authenticated;

-- 会话写入 / 续期时，顺手把 app_users.last_seen 推到 now()
create or replace function public._touch_last_seen()
returns trigger
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  update public.app_users
     set last_seen = now()
   where id = new.user_id;
  return new;
end;
$$;

revoke all on function public._touch_last_seen() from public, anon, authenticated;

drop trigger if exists app_sessions_touch_last_seen on public.app_sessions;
create trigger app_sessions_touch_last_seen
  after insert or update on public.app_sessions
  for each row execute function public._touch_last_seen();

-- 心跳：App / 网页定时调用，刷新 last_seen
create or replace function public.api_heartbeat(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u  public.app_users;
  ts timestamptz;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  update public.app_users
     set last_seen = now()
   where id = u.id
  returning last_seen into ts;

  return jsonb_build_object(
    'ok', true,
    'last_seen', to_char(ts at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
  );
end;
$$;

revoke all on function public.api_heartbeat(text) from public;
grant execute on function public.api_heartbeat(text) to anon, authenticated;

-- 好友页：多带 last_seen / online
create or replace function public.api_friend_list(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u       public.app_users;
  friends jsonb;
  reqs    jsonb;
  sent    jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'fid', f.fid,
           'uid', f.other,
           'name', coalesce(x.display_name, x.username),
           'intimacy', f.intimacy,
           'streak', f.streak,
           'last_seen', case when x.last_seen is null then null
                             else to_char(x.last_seen at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI') end,
           'online', (x.last_seen is not null and x.last_seen > now() - interval '5 minutes'),
           'checked_today', exists (
             select 1 from public.app_checkin c
              where c.user_id = f.other
                and c.day = (now() at time zone 'Asia/Shanghai')::date
           )
         ) order by f.intimacy desc, coalesce(x.display_name, x.username)), '[]'::jsonb)
    into friends
    from (
      select fr.id as fid,
             case when fr.a = u.id then fr.b else fr.a end as other,
             fr.intimacy, fr.streak
        from public.app_friends fr
       where fr.status = 'accepted'
         and (fr.a = u.id or fr.b = u.id)
    ) f
    join public.app_users x on x.id = f.other;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', fr.id,
           'uid', case when fr.a = u.id then fr.b else fr.a end,
           'name', coalesce(x.display_name, x.username),
           'created_at', to_char(fr.created_at at time zone 'Asia/Shanghai', 'MM-DD HH24:MI')
         ) order by fr.created_at desc), '[]'::jsonb)
    into reqs
    from public.app_friends fr
    join public.app_users x
      on x.id = case when fr.a = u.id then fr.b else fr.a end
   where fr.status = 'pending'
     and fr.req_by <> u.id
     and (fr.a = u.id or fr.b = u.id);

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', fr.id,
           'uid', case when fr.a = u.id then fr.b else fr.a end,
           'name', coalesce(x.display_name, x.username)
         ) order by fr.created_at desc), '[]'::jsonb)
    into sent
    from public.app_friends fr
    join public.app_users x
      on x.id = case when fr.a = u.id then fr.b else fr.a end
   where fr.status = 'pending'
     and fr.req_by = u.id
     and (fr.a = u.id or fr.b = u.id);

  return jsonb_build_object(
    'ok', true,
    'friends', friends,
    'reqs', reqs,
    'sent', sent
  );
end;
$$;

-- 个人主页：顶部带这个人的 last_seen / online
create or replace function public.api_friend_show(p_token text, p_uid uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  tgt  public.app_users;
  fl   jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into tgt from public.app_users where id = p_uid;
  if tgt.id is null then
    return jsonb_build_object('ok', false, 'error', '找不到这个人');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'uid', f.other,
           'name', coalesce(x.display_name, x.username),
           'intimacy', f.intimacy,
           'streak', f.streak
         ) order by f.intimacy desc, coalesce(x.display_name, x.username)), '[]'::jsonb)
    into fl
    from (
      select case when fr.a = tgt.id then fr.b else fr.a end as other,
             fr.intimacy, fr.streak
        from public.app_friends fr
       where fr.status = 'accepted'
         and (fr.a = tgt.id or fr.b = tgt.id)
    ) f
    join public.app_users x on x.id = f.other;

  return jsonb_build_object(
    'ok', true,
    'uid', tgt.id,
    'name', coalesce(tgt.display_name, tgt.username),
    'last_seen', case when tgt.last_seen is null then null
                      else to_char(tgt.last_seen at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI') end,
    'online', (tgt.last_seen is not null and tgt.last_seen > now() - interval '5 minutes'),
    'friends', fl,
    'checkin', jsonb_build_object(
      'streak', coalesce(tgt.ci_streak, 0),
      'best', coalesce(tgt.ci_best, 0)
    )
  );
end;
$$;

revoke all on function public.api_friend_list(text) from public;
revoke all on function public.api_friend_show(text, uuid) from public;
grant execute on function public.api_friend_list(text) to anon, authenticated;
grant execute on function public.api_friend_show(text, uuid) to anon, authenticated;

-- 登录资料：照 v36 完整复制，额外带 avatar_url / avatar_set_at / last_seen
create or replace function public._profile_json(u public.app_users)
returns jsonb
language sql
stable
as $$
  select jsonb_build_object(
    'id',            u.id,
    'username',      u.username,
    'role',          case when u.role = 'vip'
                            and u.vip_until is not null
                            and u.vip_until <= now() then 'user' else u.role end,
    'display_name',  u.display_name,
    'class_name',    u.class_name,
    'student_no',    u.student_no,
    'phone',         u.phone,
    'status',        u.status,
    'last_login_at', u.last_login_at,
    'avatar_url',    coalesce(u.avatar_url, ''),
    'avatar_set_at', u.avatar_set_at,
    'last_seen',     u.last_seen,
    'theme',         u.theme,
    'snow_bg',       u.snow_bg,
    'vip_until',     case when u.vip_until is null then null
                          else to_char(u.vip_until at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI') end,
    'member_plan_id',   case when u.role = 'vip'
                              and (u.vip_until is null or u.vip_until > now())
                             then u.member_plan_id else null end,
    'member_plan_name', case when u.role = 'vip'
                              and (u.vip_until is null or u.vip_until > now())
                             then (select p.name from public.app_member_plans p where p.id = u.member_plan_id)
                             else null end,
    'glass_nav',        case when u.role = 'vip'
                              and (u.vip_until is null or u.vip_until > now())
                             then coalesce((select p.glass_nav from public.app_member_plans p where p.id = u.member_plan_id), false)
                             else false end,
    'can_view_homework', case when u.role = 'vip'
                               and (u.vip_until is null or u.vip_until > now())
                              then coalesce((select p.can_view_homework from public.app_member_plans p where p.id = u.member_plan_id), false)
                              else false end,
    'black_orange',      case when u.role = 'vip'
                               and (u.vip_until is null or u.vip_until > now())
                              then coalesce((select p.black_orange from public.app_member_plans p where p.id = u.member_plan_id), false)
                              else false end,
    'gender',        u.gender,
    'gender_set_at', u.gender_set_at,
    'birth_year',    u.birth_year,
    'birth_month',   u.birth_month,
    'birth_day',     u.birth_day,
    'birthday_set_at', u.birthday_set_at,
    'bio',           u.bio,
    'bio_set_at',    u.bio_set_at,
    'ad_free_login', u.ad_free_login,
    'ad_free_grid',  u.ad_free_grid
  );
$$;

revoke all on function public._profile_json(public.app_users) from public, anon, authenticated;

-- ------------------------------------------------------------
-- 六、论坛发图（每条最多 3 张；每天配额 VIP 2 张、其他人 1 张）
-- ------------------------------------------------------------
alter table public.app_forum_posts add column if not exists images text[] default '{}';

-- 旧的 5 参数版本删掉，统一走带 p_images 的新版本
drop function if exists public.api_forum_post(text, text, uuid, uuid, uuid[]);

create or replace function public.api_forum_post(
  p_token     text,
  p_body      text,
  p_cat_id    uuid    default null,
  p_quote_id  uuid    default null,
  p_mentions  uuid[]  default null,
  p_images    text[]  default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u         public.app_users;
  err       text;
  lim       int;
  used      int;
  muted     text;
  newid     uuid;
  qt        text;
  qa        text;
  mid       uuid;
  one       uuid;
  who       text;
  mcnt      int := 0;
  v_gems    int;
  imgs      text[] := '{}'::text[];
  one_img   text;
  imgcnt    int := 0;
  used_img  int := 0;
  img_quota int;
  is_vip    boolean;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  muted := public._mute_msg(u.id);
  if muted is not null then
    return jsonb_build_object('ok', false, 'error', muted);
  end if;

  if p_cat_id is not null
     and not exists (select 1 from public.app_forum_cats where id = p_cat_id and status = 'approved') then
    return jsonb_build_object('ok', false, 'error', '这个类别不存在了');
  end if;

  err := public._forum_body_check(p_body, 200, '帖子');
  if err is not null then
    return jsonb_build_object('ok', false, 'error', err);
  end if;

  /* 屏蔽词 */
  if public._banned_hit(p_body) is not null then
    raise exception '包含违禁词语';
  end if;

  /* 引用：留一份快照，原帖删了也不会变成空白 */
  if p_quote_id is not null then
    select left(p.body, 200), coalesce(au.display_name, au.username)
      into qt, qa
      from public.app_forum_posts p
      join public.app_users au on au.id = p.user_id
     where p.id = p_quote_id;

    if qt is null then
      return jsonb_build_object('ok', false, 'error', '要引用的帖子已经删掉了');
    end if;
  end if;

  lim := case when u.role = 'vip' then 5 else 3 end;
  select count(*) into used
    from public.app_forum_posts
   where user_id = u.id
     and (created_at at time zone 'Asia/Shanghai')::date
         = (now() at time zone 'Asia/Shanghai')::date;

  if used >= lim then
    return jsonb_build_object('ok', false, 'error', '今天已经发了 ' || lim || ' 条，明天再来吧');
  end if;

  /* 图片过滤：只留 http(s)，最多 3 张；空数组不占配额 */
  if p_images is not null then
    foreach one_img in array p_images loop
      exit when imgcnt >= 3;
      if one_img is not null and one_img ~* '^https?://' then
        imgs := array_append(imgs, one_img);
        imgcnt := imgcnt + 1;
      end if;
    end loop;
  end if;

  if imgcnt > 0 then
    is_vip := (u.role = 'vip')
              or (u.vip_until is not null and u.vip_until > now());
    img_quota := case when is_vip then 2 else 1 end;

    /* 统计今天所有帖子已经发出去的图片总数 */
    select coalesce(sum(coalesce(array_length(images, 1), 0)), 0)::int
      into used_img
      from public.app_forum_posts
     where user_id = u.id
       and (created_at at time zone 'Asia/Shanghai')::date
           = (now() at time zone 'Asia/Shanghai')::date;

    if used_img + imgcnt > img_quota then
      return jsonb_build_object('ok', false, 'error', '今天发图机会用完了');
    end if;
  end if;

  insert into public.app_forum_posts
    (user_id, body, cat_id, quote_id, quote_text, quote_author, images)
  values
    (u.id, trim(p_body), p_cat_id, p_quote_id,
     coalesce(qt, ''), coalesce(qa, ''), imgs)
  returning id into newid;

  /* @ 提醒：给被 @ 的人发一封站内信（最多 5 个，跳过自己） */
  who := coalesce(u.display_name, u.username);
  if p_mentions is not null then
    for one in select distinct x from unnest(p_mentions) as x loop
      exit when mcnt >= 5;
      if one is not null and one <> u.id
         and exists (select 1 from public.app_users where id = one) then
        insert into public.app_mails (subject, body, allow_reply, to_all, created_by)
        values ('有人 @ 了你',
                who || ' 在论坛里 @ 了你：' || left(trim(p_body), 40),
                false, false, '系统')
        returning id into mid;

        insert into public.app_mail_targets (mail_id, user_id)
        values (mid, one)
        on conflict do nothing;

        mcnt := mcnt + 1;
      end if;
    end loop;
  end if;

  /* 发主帖成功 +10 宝石（v39 行为） */
  update public.app_users
     set gems = coalesce(gems, 0) + 10
   where id = u.id
  returning gems into v_gems;

  return jsonb_build_object(
    'ok', true,
    'id', newid,
    'mentioned', mcnt,
    'gems', v_gems,
    'reward', 10,
    'images', imgs
  );
end;
$$;

revoke all on function public.api_forum_post(text, text, uuid, uuid, uuid[], text[]) from public;
grant execute on function public.api_forum_post(text, text, uuid, uuid, uuid[], text[]) to anon, authenticated;

-- 帖子列表：保留 v39 全部字段，新增 images / author_avatar
create or replace function public.api_forum_list(p_token text, p_scope text default 'all')
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  rows  jsonb;
  lim   int;
  used  int;
  sc    text;
  cid   uuid;
  cat   public.app_forum_cats;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  sc := coalesce(nullif(trim(p_scope), ''), 'all');
  if sc not in ('all', 'public') then
    begin
      cid := sc::uuid;
    exception when others then
      cid := null;
      sc := 'all';
    end;
  end if;

  if sc not in ('all', 'public') and cid is not null then
    select * into cat from public.app_forum_cats where id = cid and status = 'approved';
    if cat.id is null then
      return jsonb_build_object('ok', false, 'error', '这个类别不存在了');
    end if;
  end if;

  delete from public.app_bans  where until is not null and until <= now();
  delete from public.app_mutes where until is not null and until <= now();

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', p.id,
           'body', p.body,
           'user_id', p.user_id,
           'cat_id', p.cat_id,
           'cat_name', ct.name,
           'author', coalesce(au.display_name, au.username),
           'author_role', au.role,
           'author_avatar', nullif(coalesce(au.avatar_url, ''), ''),
           'images', coalesce(p.images, '{}'::text[]),
           'author_banned', (b.user_id is not null),
           'author_banned_forever', (b.user_id is not null and b.until is null),
           'author_muted', (mt.user_id is not null),
           'author_muted_forever', (mt.user_id is not null and mt.until is null),
           'is_mine', p.user_id = u.id,
           'created_at', to_char(p.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI'),
           'quote_id', p.quote_id,
           'quote_text', p.quote_text,
           'quote_author', p.quote_author,
           'reply_count', (select count(*) from public.app_forum_replies r where r.post_id = p.id),
           'like_count', (select count(*) from public.app_forum_likes lk where lk.post_id = p.id),
           'liked', exists (select 1 from public.app_forum_likes lk where lk.post_id = p.id and lk.user_id = u.id),
           'likers', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', lu.id,
                      'name', coalesce(lu.display_name, lu.username)
                    ) order by lk2.created_at desc)
               from (select lk3.user_id, lk3.created_at
                       from public.app_forum_likes lk3
                      where lk3.post_id = p.id
                      order by lk3.created_at desc
                      limit 3) lk2
               join public.app_users lu on lu.id = lk2.user_id
           ), '[]'::jsonb),
           'readers', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', ru.id,
                      'name', coalesce(ru.display_name, ru.username)
                    ) order by rd.created_at, rd.ord)
               from public.app_forum_reads rd
               join public.app_users ru on ru.id = rd.user_id
              where rd.post_id = p.id and ru.role <> 'admin'
           ), '[]'::jsonb)
         ) order by p.created_at desc), '[]'::jsonb)
    into rows
    from public.app_forum_posts p
    join public.app_users au on au.id = p.user_id
    left join public.app_forum_cats ct on ct.id = p.cat_id
    left join public.app_bans b on b.user_id = p.user_id
    left join public.app_mutes mt on mt.user_id = p.user_id
   where (sc = 'all')
      or (sc = 'public' and p.cat_id is null)
      or (cid is not null and p.cat_id = cid);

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
    'muted', public._mute_msg(u.id),
    'scope', case when cid is not null then cid::text else sc end,
    'cat', case when cat.id is not null then jsonb_build_object(
             'id', cat.id, 'name', cat.name, 'sub', cat.sub,
             'official', cat.created_by is null,
             'creator', case when cat.created_by is null then '官方'
                             else (select coalesce(display_name, username) from public.app_users where id = cat.created_by) end
           ) else null end
  );
end;
$$;

revoke all on function public.api_forum_list(text, text) from public;
grant execute on function public.api_forum_list(text, text) to anon, authenticated;

-- ------------------------------------------------------------
-- 七、半自动付费开 VIP：下单 → 管理端确认 → 自动开 / 拒
-- ------------------------------------------------------------
create table if not exists public.app_orders (
  id         bigserial   primary key,
  user_id    uuid        not null references public.app_users(id) on delete cascade,
  plan_id    uuid references public.app_member_plans(id) on delete set null,
  days       int         not null default 0,
  price      text        not null default '',
  note       text        not null default '',
  status     text        not null default 'pending',
  admin_note text        not null default '',
  created_at timestamptz not null default now(),
  paid_at    timestamptz
);
create index if not exists app_orders_user_idx   on public.app_orders (user_id, created_at desc);
create index if not exists app_orders_status_idx on public.app_orders (status, created_at desc);

alter table public.app_orders enable row level security;
revoke all on public.app_orders from anon, authenticated;

-- 用户下单
create or replace function public.api_order_create(
  p_token    text,
  p_plan_id  uuid,
  p_days     int,
  p_note     text default ''
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u       public.app_users;
  pl      public.app_member_plans;
  d       int;
  used    int;
  price   text := '';
  note    text;
  newid   bigint;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if p_plan_id is null then
    return jsonb_build_object('ok', false, 'error', '请选择一个会员方案');
  end if;

  select * into pl from public.app_member_plans where id = p_plan_id;
  if pl.id is null then
    return jsonb_build_object('ok', false, 'error', '这个会员方案已经不存在了');
  end if;

  d := coalesce(p_days, 0);
  if d < 1 or d > 3650 then
    return jsonb_build_object('ok', false, 'error', '天数要在 1-3650 之间');
  end if;

  select count(*) into used
    from public.app_orders
   where user_id = u.id and status = 'pending';
  if used >= 3 then
    return jsonb_build_object('ok', false, 'error', '已经有 3 个待处理订单，等管理员处理完再下吧');
  end if;

  /* 会员方案表目前没有价格列：有就读，没有就存空串 */
  price := coalesce(to_jsonb(pl) ->> 'price', '');
  note  := left(trim(coalesce(p_note, '')), 200);

  insert into public.app_orders (user_id, plan_id, days, price, note, status)
  values (u.id, p_plan_id, d, price, note, 'pending')
  returning id into newid;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

-- 我的订单
create or replace function public.api_my_orders(p_token text)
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
           'id', o.id,
           'plan_name', coalesce(p.name, '会员'),
           'days', coalesce(o.days, 0),
           'price', coalesce(o.price, ''),
           'status', o.status,
           'created_at', to_char(o.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI'),
           'paid_at', to_char(o.paid_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI'),
           'note', coalesce(o.note, '')
         ) order by o.created_at desc), '[]'::jsonb)
    into rows
    from public.app_orders o
    left join public.app_member_plans p on p.id = o.plan_id
   where o.user_id = u.id;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

-- 管理端订单列表
create or replace function public.api_admin_orders(
  p_token  text,
  p_status text default 'pending'
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid  uuid;
  st   text;
  rows jsonb;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  st := lower(trim(coalesce(p_status, 'pending')));
  if st not in ('pending', 'paid', 'cancelled', 'all') then
    return jsonb_build_object('ok', false, 'error', '状态只能是 pending / paid / cancelled / all');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', o.id,
           'user_id', o.user_id,
           'name', coalesce(u.display_name, u.username),
           'plan_name', coalesce(p.name, '会员'),
           'days', coalesce(o.days, 0),
           'price', coalesce(o.price, ''),
           'note', coalesce(o.note, ''),
           'status', o.status,
           'created_at', to_char(o.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI'),
           'paid_at', to_char(o.paid_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
         ) order by o.created_at desc), '[]'::jsonb)
    into rows
    from public.app_orders o
    join public.app_users u on u.id = o.user_id
    left join public.app_member_plans p on p.id = o.plan_id
   where (st = 'all' or o.status = st);

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

-- 管理端确认 / 拒绝
create or replace function public.api_admin_order_decide(
  p_token      text,
  p_id         bigint,
  p_ok         boolean,
  p_admin_note text default ''
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid       uuid;
  v_guard   text;
  o         public.app_orders;
  tgt       public.app_users;
  pl        public.app_member_plans;
  base      timestamptz;
  until_new timestamptz;
  v_note    text;
  newstat   text;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v_guard := public._guard_ok('admin');
  if v_guard is not null then
    return jsonb_build_object('ok', false, 'error', v_guard);
  end if;

  select * into o from public.app_orders where id = p_id for update;
  if o.id is null then
    return jsonb_build_object('ok', false, 'error', '这个订单已经不存在了');
  end if;
  if o.status <> 'pending' then
    return jsonb_build_object('ok', false, 'error', '这个订单已经处理过了');
  end if;

  v_note := left(trim(coalesce(p_admin_note, '')), 500);

  if coalesce(p_ok, false) then
    select * into pl from public.app_member_plans where id = o.plan_id;
    if pl.id is null then
      return jsonb_build_object('ok', false, 'error', '订单里的会员方案已经不存在了');
    end if;

    select * into tgt from public.app_users where id = o.user_id;
    if tgt.id is null then
      return jsonb_build_object('ok', false, 'error', '下单的账号已经不存在了');
    end if;

    /* 与 v36 兑换券一致：已 VIP 就顺延，并切换到订单里的方案 */
    base := greatest(coalesce(tgt.vip_until, now()), now());
    until_new := base + (greatest(1, coalesce(o.days, 1)) || ' days')::interval;

    update public.app_users
       set role = 'vip',
           member_plan_id = o.plan_id,
           vip_until = until_new
     where id = tgt.id;

    update public.app_orders
       set status = 'paid',
           paid_at = now(),
           admin_note = v_note
     where id = o.id;

    newstat := 'paid';
  else
    update public.app_orders
       set status = 'cancelled',
           admin_note = v_note
     where id = o.id;

    newstat := 'cancelled';
  end if;

  return jsonb_build_object('ok', true, 'status', newstat);
end;
$$;

-- 管理端删除订单
create or replace function public.api_admin_order_delete(p_token text, p_id bigint)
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

  delete from public.app_orders where id = p_id;
  return jsonb_build_object('ok', true);
end;
$$;

revoke all on function public.api_order_create(text, uuid, int, text) from public;
revoke all on function public.api_my_orders(text) from public;
revoke all on function public.api_admin_orders(text, text) from public;
revoke all on function public.api_admin_order_decide(text, bigint, boolean, text) from public;
revoke all on function public.api_admin_order_delete(text, bigint) from public;

grant execute on function public.api_order_create(text, uuid, int, text) to anon, authenticated;
grant execute on function public.api_my_orders(text) to anon, authenticated;
grant execute on function public.api_admin_orders(text, text) to anon, authenticated;
grant execute on function public.api_admin_order_decide(text, bigint, boolean, text) to anon, authenticated;
grant execute on function public.api_admin_order_delete(text, bigint) to anon, authenticated;

-- ------------------------------------------------------------
-- 八、Supabase Storage：公开 media 桶 + 匿名读写策略
--    项目没有 Supabase Auth（用的是自定义 token），所以策略对
--    anon / authenticated 放开；PGlite 里没有 storage schema，
--    这段会自动跳过，不影响本地测试链。
-- ------------------------------------------------------------
do $$
begin
  if exists (select 1 from pg_namespace where nspname = 'storage')
     and to_regclass('storage.buckets') is not null
     and to_regclass('storage.objects') is not null then

    execute $sql$
      insert into storage.buckets (id, name, public)
      values ('media', 'media', true)
      on conflict (id) do update set public = true
    $sql$;

    /* 旧版 PG 不支持 create policy if not exists，先删再建 */
    execute 'drop policy if exists "media_read" on storage.objects';
    execute 'create policy "media_read" on storage.objects for select using (bucket_id = ''media'')';

    execute 'drop policy if exists "media_write" on storage.objects';
    execute 'create policy "media_write" on storage.objects for insert with check (bucket_id = ''media'')';
  end if;
end $$;

select '✅ v40 核心升级 已就绪（全员宝石 / 保护 200 / 热点 10 条 / 宝石券 / 头像 / 发图 / 订单 / Storage）' as result;


-- ==================== [0041] v41_社交与看板.sql ====================

-- ============================================================
-- v41：社交与看板（好友私聊 / 消息中心 / 排行榜 / 每日任务 /
--      举报 / 管理端数据看板 / 个人主页统计）
-- ------------------------------------------------------------
-- 1) 好友私聊：app_chat + api_chat_send / msgs / threads / read
--      · 只有「已接受好友」能互发，不能发给自己
--      · 每人每天最多发 10 条（按 from_id + 当天算）
--      · 复用 v39 的 _banned_hit 屏蔽词
-- 2) 消息中心：app_users.notify_read_at + api_msg_center / api_msg_read
--      · 聚合 点赞 / 跟评 / 好友申请 / 私聊未读 共 50 条
-- 3) 排行榜：api_extra_ranks（宝石榜 / 签到榜各前 20）
-- 4) 每日任务：app_daily_claims + api_daily_info / api_daily_claim
--      · 签到 / 发帖或跟评 / 点赞 3 个，各 +5 宝石
-- 5) 举报：app_reports + api_report_add / api_admin_reports /
--      api_admin_report_handle（下架 / 删除 / 忽略）
-- 6) 管理端看板：api_admin_dashboard
--      · app_orders 表存在就统计待处理订单，不存在就返回 0
--        （用 to_regclass 动态判断，兼容没跑过 v40 的库）
-- 7) 个人主页统计：api_profile_stats
-- ------------------------------------------------------------
-- 本文件可以独立执行：v40 没跑过也能跑——开头把 avatar_url /
-- last_seen 用 add column if not exists 补上（跟 v40 重复也没关系）。
-- 全部可重复执行（create table if not exists / create or replace）。
-- ============================================================

-- ------------------------------------------------------------
-- 〇、依赖字段（v40 没跑时也要能跑，幂等）
-- ------------------------------------------------------------
alter table public.app_users add column if not exists avatar_url     text default '';
alter table public.app_users add column if not exists last_seen      timestamptz;
alter table public.app_users add column if not exists notify_read_at  timestamptz;

-- ------------------------------------------------------------
-- 一、表
-- ------------------------------------------------------------

-- 好友私聊：一条 = 一条消息（from_id 发给 to_id）
create table if not exists public.app_chat (
  id         bigserial   primary key,
  from_id    uuid        not null references public.app_users(id) on delete cascade,
  to_id      uuid        not null references public.app_users(id) on delete cascade,
  body       text        not null,
  quote_kind text        not null default '',
  quote_text text        not null default '',
  created_at timestamptz not null default now(),
  read_at    timestamptz
);
create index if not exists app_chat_from_idx on public.app_chat (from_id, created_at desc);
create index if not exists app_chat_to_idx   on public.app_chat (to_id, created_at desc);
create index if not exists app_chat_unread_idx
  on public.app_chat (to_id) where read_at is null;

-- 每日任务领取记录：一人一天一个任务只能领一次
create table if not exists public.app_daily_claims (
  user_id    uuid        not null references public.app_users(id) on delete cascade,
  day        date        not null,
  key        text        not null,
  gems       int         not null default 0,
  created_at timestamptz not null default now(),
  primary key (user_id, day, key)
);

-- 举报：帖子 / 跟评
create table if not exists public.app_reports (
  id         bigserial   primary key,
  user_id    uuid        not null references public.app_users(id) on delete cascade,
  kind       text        not null,                 -- post / reply
  target_id  text        not null,                 -- 被举报内容的 uuid（存 text，方便兼容旧数据）
  reason     text        not null default '',
  status     text        not null default 'pending',-- pending / done
  handled_by uuid        references public.app_users(id) on delete set null,
  handled_at timestamptz,
  created_at timestamptz not null default now()
);
create index if not exists app_reports_status_idx on public.app_reports (status, created_at desc);
create index if not exists app_reports_user_idx   on public.app_reports (user_id, created_at desc);

alter table public.app_chat         enable row level security;
alter table public.app_daily_claims enable row level security;
alter table public.app_reports      enable row level security;

revoke all on public.app_chat         from anon, authenticated;
revoke all on public.app_daily_claims from anon, authenticated;
revoke all on public.app_reports      from anon, authenticated;

-- ------------------------------------------------------------
-- 二、内部小工具（只给 RPC 用，不开放给前端）
-- ------------------------------------------------------------

-- 两人是不是「已接受」的好友
create or replace function public._chat_is_friend(p_a uuid, p_b uuid)
returns boolean
language sql
stable
security definer
set search_path = public, extensions
as $$
  select exists (
    select 1
      from public.app_friends f
     where f.status = 'accepted'
       and f.a = least(p_a, p_b)
       and f.b = greatest(p_a, p_b)
  );
$$;

revoke all on function public._chat_is_friend(uuid, uuid) from public, anon, authenticated;

-- 我今天已经发了几条私聊（按北京时间算自然日）
create or replace function public._chat_sent_today(p_uid uuid)
returns int
language sql
stable
security definer
set search_path = public, extensions
as $$
  select count(*)::int
    from public.app_chat c
   where c.from_id = p_uid
     and (c.created_at at time zone 'Asia/Shanghai')::date
         = (now() at time zone 'Asia/Shanghai')::date;
$$;

revoke all on function public._chat_sent_today(uuid) from public, anon, authenticated;

-- 每日任务进度（0..N）
create or replace function public._daily_progress(p_uid uuid, p_key text)
returns int
language plpgsql
stable
security definer
set search_path = public, extensions
as $$
declare
  n int := 0;
begin
  if p_key = 'checkin' then
    select case when exists (
             select 1 from public.app_checkin c
              where c.user_id = p_uid
                and c.day = (now() at time zone 'Asia/Shanghai')::date
           ) then 1 else 0 end
      into n;

  elsif p_key = 'post' then
    select (
             (select count(*) from public.app_forum_posts p
               where p.user_id = p_uid
                 and (p.created_at at time zone 'Asia/Shanghai')::date
                     = (now() at time zone 'Asia/Shanghai')::date)
           + (select count(*) from public.app_forum_replies r
               where r.user_id = p_uid
                 and (r.created_at at time zone 'Asia/Shanghai')::date
                     = (now() at time zone 'Asia/Shanghai')::date)
           )::int
      into n;

  elsif p_key = 'like' then
    select count(*)::int
      into n
      from public.app_forum_likes l
     where l.user_id = p_uid
       and (l.created_at at time zone 'Asia/Shanghai')::date
           = (now() at time zone 'Asia/Shanghai')::date;

  else
    n := 0;
  end if;

  return n;
end;
$$;

revoke all on function public._daily_progress(uuid, text) from public, anon, authenticated;

-- ------------------------------------------------------------
-- 三、好友私聊
-- ------------------------------------------------------------

-- 发一条私聊
create or replace function public.api_chat_send(
  p_token       text,
  p_uid         uuid,
  p_body        text,
  p_quote_kind  text default '',
  p_quote_text  text default ''
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u         public.app_users;
  tgt       public.app_users;
  body      text;
  sent      int;
  newid     bigint;
  qk        text;
  qt        text;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if p_uid is null then
    return jsonb_build_object('ok', false, 'error', '请选择聊天对象');
  end if;
  if p_uid = u.id then
    return jsonb_build_object('ok', false, 'error', '不能给自己发消息');
  end if;

  select * into tgt from public.app_users where id = p_uid and status = 'active';
  if tgt.id is null then
    return jsonb_build_object('ok', false, 'error', '找不到这个人');
  end if;

  body := trim(coalesce(p_body, ''));
  if body = '' then
    return jsonb_build_object('ok', false, 'error', '消息不能为空');
  end if;
  if length(body) > 500 then
    return jsonb_build_object('ok', false, 'error', '消息最多 500 字');
  end if;

  if not public._chat_is_friend(u.id, p_uid) then
    return jsonb_build_object('ok', false, 'error', '你们还不是好友，先加好友才能聊天');
  end if;

  -- 屏蔽词：跟论坛一致，命中直接报错
  if public._banned_hit(body) is not null then
    raise exception '包含违禁词语';
  end if;

  sent := public._chat_sent_today(u.id);
  if sent >= 10 then
    return jsonb_build_object('ok', false, 'error', '今天私聊消息发完了（每天 10 条）');
  end if;

  qk := left(trim(coalesce(p_quote_kind, '')), 20);
  qt := left(trim(coalesce(p_quote_text, '')), 200);

  insert into public.app_chat (from_id, to_id, body, quote_kind, quote_text)
  values (u.id, p_uid, body, qk, qt)
  returning id into newid;

  return jsonb_build_object(
    'ok', true,
    'id', newid,
    'left', 10 - (sent + 1)
  );
end;
$$;

-- 打开和某个人的聊天：返回对方资料 + 消息列表，并把对方发来的标为已读
create or replace function public.api_chat_msgs(p_token text, p_uid uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  peer  public.app_users;
  items jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into peer from public.app_users where id = p_uid;
  if peer.id is null then
    return jsonb_build_object('ok', false, 'error', '找不到这个人');
  end if;

  -- 打开即已读：对方发给我的未读全部标 now()
  update public.app_chat
     set read_at = now()
   where from_id = p_uid
     and to_id = u.id
     and read_at is null;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', t.id,
           'from_me', t.from_me,
           'body', t.body,
           'quote_kind', t.quote_kind,
           'quote_text', t.quote_text,
           'created_at', to_char(t.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
         ) order by t.created_at, t.id), '[]'::jsonb)
    into items
    from (
      select c.id,
             (c.from_id = u.id) as from_me,
             c.body,
             c.quote_kind,
             c.quote_text,
             c.created_at
        from public.app_chat c
       where (c.from_id = u.id and c.to_id = p_uid)
          or (c.from_id = p_uid and c.to_id = u.id)
       order by c.created_at desc, c.id desc
       limit 200
    ) t;

  return jsonb_build_object(
    'ok', true,
    'peer', jsonb_build_object(
      'uid', peer.id,
      'name', coalesce(peer.display_name, peer.username),
      'avatar_url', coalesce(peer.avatar_url, ''),
      'last_seen', case when peer.last_seen is null then null
                        else to_char(peer.last_seen at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI') end,
      'online', (peer.last_seen is not null and peer.last_seen > now() - interval '5 minutes')
    ),
    'items', items,
    'left', 10 - public._chat_sent_today(u.id)
  );
end;
$$;

-- 私聊会话列表：只列有聊天记录的好友，按最后一条消息倒序，最多 30 个
create or replace function public.api_chat_threads(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  items jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'uid', q.other,
           'name', coalesce(x.display_name, x.username),
           'avatar_url', coalesce(x.avatar_url, ''),
           'last_message', q.body,
           'last_at', to_char(q.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI'),
           'unread', (select count(*)
                        from public.app_chat c2
                       where c2.from_id = q.other
                         and c2.to_id = u.id
                         and c2.read_at is null),
           'online', (x.last_seen is not null and x.last_seen > now() - interval '5 minutes'),
           'last_seen', case when x.last_seen is null then null
                             else to_char(x.last_seen at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI') end
         ) order by q.created_at desc), '[]'::jsonb)
    into items
    from (
      select t.other, t.body, t.created_at
        from (
          select distinct on (m.other) m.other, m.body, m.created_at, m.id
            from (
              select case when c.from_id = u.id then c.to_id else c.from_id end as other,
                     c.body,
                     c.created_at,
                     c.id
                from public.app_chat c
               where c.from_id = u.id
                  or c.to_id = u.id
            ) m
           order by m.other, m.created_at desc, m.id desc
        ) t
       where exists (
         select 1
           from public.app_friends f
          where f.status = 'accepted'
            and f.a = least(u.id, t.other)
            and f.b = greatest(u.id, t.other)
       )
       order by t.created_at desc
       limit 30
    ) q
    join public.app_users x on x.id = q.other;

  return jsonb_build_object('ok', true, 'items', items);
end;
$$;

-- 只标已读（不拉消息）
create or replace function public.api_chat_read(p_token text, p_uid uuid)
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

  update public.app_chat
     set read_at = now()
   where from_id = p_uid
     and to_id = u.id
     and read_at is null;

  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 四、消息中心
-- ------------------------------------------------------------

-- 最近 50 条：点赞 / 跟评 / 好友申请 / 私聊未读
create or replace function public.api_msg_center(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u      public.app_users;
  items  jsonb;
  unread int := 0;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  with raw as (
    -- 别人赞了我的帖子
    select 'like'::text as type,
           l.created_at  as at,
           coalesce(fu.display_name, fu.username) as name,
           l.user_id     as uid,
           left(p.body, 40) as text,
           l.post_id     as post_id
      from public.app_forum_likes l
      join public.app_forum_posts p on p.id = l.post_id
      join public.app_users fu on fu.id = l.user_id
     where p.user_id = u.id
       and l.user_id <> u.id

    union all

    -- 别人跟评了我的帖子
    select 'reply'::text,
           r.created_at,
           coalesce(fu.display_name, fu.username),
           r.user_id,
           left(r.body, 40),
           r.post_id
      from public.app_forum_replies r
      join public.app_forum_posts p on p.id = r.post_id
      join public.app_users fu on fu.id = r.user_id
     where p.user_id = u.id
       and r.user_id <> u.id

    union all

    -- 别人发给我的好友申请（还没处理）
    select 'friend'::text,
           f.created_at,
           coalesce(x.display_name, x.username),
           f.req_by,
           '请求加你为好友',
           null::uuid
      from public.app_friends f
      join public.app_users x on x.id = f.req_by
     where f.status = 'pending'
       and f.req_by <> u.id
       and (f.a = u.id or f.b = u.id)

    union all

    -- 别人发给我的私聊未读
    select 'chat'::text,
           c.created_at,
           coalesce(x.display_name, x.username),
           c.from_id,
           left(c.body, 40),
           null::uuid
      from public.app_chat c
      join public.app_users x on x.id = c.from_id
     where c.to_id = u.id
       and c.read_at is null
  ),
  picked as (
    select * from raw order by at desc limit 50
  )
  select coalesce(jsonb_agg(jsonb_build_object(
           'type', t.type,
           'at', to_char(t.at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI'),
           'name', t.name,
           'uid', t.uid,
           'text', t.text,
           'post_id', t.post_id,
           'unread', (t.at >= coalesce(u.notify_read_at, 'epoch'::timestamptz))
         ) order by t.at desc), '[]'::jsonb),
         (count(*) filter (where t.at >= coalesce(u.notify_read_at, 'epoch'::timestamptz)))::int
    into items, unread
    from picked t;

  return jsonb_build_object(
    'ok', true,
    'unread', coalesce(unread, 0),
    'items', items
  );
end;
$$;

-- 全部标为已读
create or replace function public.api_msg_read(p_token text)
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

  update public.app_users
     set notify_read_at = now()
   where id = u.id;

  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 五、排行榜（宝石榜 / 签到榜各前 20）
-- ------------------------------------------------------------
create or replace function public.api_extra_ranks(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  gems  jsonb;
  chk   jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'uid', t.id,
           'name', t.nm,
           'gems', t.gems
         ) order by t.gems desc, t.nm), '[]'::jsonb)
    into gems
    from (
      select a.id,
             coalesce(a.display_name, a.username) as nm,
             coalesce(a.gems, 0) as gems
        from public.app_users a
       where a.status = 'active'
       order by coalesce(a.gems, 0) desc, nm
       limit 20
    ) t;

  select coalesce(jsonb_agg(jsonb_build_object(
           'uid', t.id,
           'name', t.nm,
           'streak', t.streak,
           'best', t.best
         ) order by t.streak desc, t.best desc, t.nm), '[]'::jsonb)
    into chk
    from (
      select a.id,
             coalesce(a.display_name, a.username) as nm,
             coalesce(a.ci_streak, 0) as streak,
             coalesce(a.ci_best, 0) as best
        from public.app_users a
       where a.status = 'active'
       order by coalesce(a.ci_streak, 0) desc, coalesce(a.ci_best, 0) desc, nm
       limit 20
    ) t;

  return jsonb_build_object('ok', true, 'gems', gems, 'checkin', chk);
end;
$$;

-- ------------------------------------------------------------
-- 六、每日任务
-- ------------------------------------------------------------

-- 今天三个任务的进度 / 是否完成 / 是否领过
create or replace function public.api_daily_info(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  v_day date;
  tasks jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v_day := (now() at time zone 'Asia/Shanghai')::date;

  select coalesce(jsonb_agg(jsonb_build_object(
           'key', v.k,
           'title', v.title,
           'progress', public._daily_progress(u.id, v.k),
           'target', v.target,
           'done', public._daily_progress(u.id, v.k) >= v.target,
           'claimed', exists (
             select 1 from public.app_daily_claims c
              where c.user_id = u.id
                and c.day = v_day
                and c.key = v.k
           ),
           'reward', v.reward
         ) order by v.ord), '[]'::jsonb)
    into tasks
    from (values
            ('checkin', '今日签到',        1, 5, 1),
            ('post',    '今日发帖或跟评',  1, 5, 2),
            ('like',    '今日点赞 3 个',   3, 5, 3)
         ) as v(k, title, target, reward, ord);

  return jsonb_build_object('ok', true, 'tasks', tasks);
end;
$$;

-- 领取某个任务的宝石（必须完成、今天没领过）
create or replace function public.api_daily_claim(p_token text, p_key text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u        public.app_users;
  v_key    text;
  v_day    date;
  v_target int;
  v_reward int;
  v_gems   int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v_key := trim(coalesce(p_key, ''));
  if v_key not in ('checkin', 'post', 'like') then
    return jsonb_build_object('ok', false, 'error', '不认识的任务');
  end if;

  select v.target, v.reward
    into v_target, v_reward
    from (values
            ('checkin', 1, 5),
            ('post',    1, 5),
            ('like',    3, 5)
         ) as v(k, target, reward)
   where v.k = v_key;

  v_day := (now() at time zone 'Asia/Shanghai')::date;

  if public._daily_progress(u.id, v_key) < v_target then
    return jsonb_build_object('ok', false, 'error', '这个任务还没完成，完成后再来领吧');
  end if;

  -- 先抢占领取记录：唯一键保证并发下只加一次宝石
  insert into public.app_daily_claims (user_id, day, key, gems)
  values (u.id, v_day, v_key, v_reward)
  on conflict do nothing;

  if not found then
    return jsonb_build_object('ok', false, 'error', '今天这个任务已经领过了');
  end if;

  update public.app_users
     set gems = coalesce(gems, 0) + v_reward
   where id = u.id
  returning gems into v_gems;

  return jsonb_build_object(
    'ok', true,
    'gems', v_gems,
    'reward', v_reward
  );
end;
$$;

-- ------------------------------------------------------------
-- 七、举报
-- ------------------------------------------------------------

-- 用户举报一条帖子 / 跟评
create or replace function public.api_report_add(
  p_token     text,
  p_kind      text,
  p_target_id text,
  p_reason    text default ''
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u       public.app_users;
  v_kind  text;
  tid_txt text;
  tid     uuid;
  reason  text;
  newid   bigint;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v_kind := trim(coalesce(p_kind, ''));
  if v_kind not in ('post', 'reply') then
    return jsonb_build_object('ok', false, 'error', '只能举报帖子或跟评');
  end if;

  tid_txt := trim(coalesce(p_target_id, ''));
  if tid_txt = '' then
    return jsonb_build_object('ok', false, 'error', '缺少要举报的内容');
  end if;

  begin
    tid := tid_txt::uuid;
  exception when others then
    return jsonb_build_object('ok', false, 'error', '这条内容已经不存在了');
  end;

  if v_kind = 'post' then
    if not exists (select 1 from public.app_forum_posts where id = tid) then
      return jsonb_build_object('ok', false, 'error', '这条帖子已经不存在了');
    end if;
  else
    if not exists (select 1 from public.app_forum_replies where id = tid) then
      return jsonb_build_object('ok', false, 'error', '这条跟评已经不存在了');
    end if;
  end if;

  reason := left(trim(coalesce(p_reason, '')), 200);

  -- 同一人同一目标 24 小时内只能报一次
  if exists (
    select 1 from public.app_reports r
     where r.user_id = u.id
       and r.kind = v_kind
       and r.target_id = tid_txt
       and r.created_at > now() - interval '24 hours'
  ) then
    return jsonb_build_object('ok', false, 'error', '这个内容你最近已经举报过了，24 小时内不能重复举报');
  end if;

  insert into public.app_reports (user_id, kind, target_id, reason)
  values (u.id, v_kind, tid_txt, reason)
  returning id into newid;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

-- 管理端：举报列表
create or replace function public.api_admin_reports(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  items jsonb;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', t.id,
           'kind', t.kind,
           'target_id', t.target_id,
           'reason', t.reason,
           'at', to_char(t.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI'),
           'reporter', t.reporter,
           'status', t.status,
           'summary', t.summary
         ) order by t.created_at desc), '[]'::jsonb)
    into items
    from (
      select r.id,
             r.kind,
             r.target_id,
             r.reason,
             r.created_at,
             r.status,
             coalesce(ru.display_name, ru.username) as reporter,
             left(coalesce(
               case when r.kind = 'post' then p.body
                    when r.kind = 'reply' then rp.body
                    else '' end, ''
             ), 40) as summary
        from public.app_reports r
        join public.app_users ru on ru.id = r.user_id
        left join public.app_forum_posts p
          on r.kind = 'post'
         and p.id = (case when r.target_id ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                          then r.target_id::uuid end)
        left join public.app_forum_replies rp
          on r.kind = 'reply'
         and rp.id = (case when r.target_id ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                           then r.target_id::uuid end)
       order by r.created_at desc
       limit 100
    ) t;

  return jsonb_build_object('ok', true, 'items', items);
end;
$$;

-- 管理端：处理举报（忽略 / 删帖 / 删跟评）
create or replace function public.api_admin_report_handle(
  p_token  text,
  p_id     bigint,
  p_action text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid     uuid;
  r       public.app_reports;
  act     text;
  tid     uuid;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  act := trim(coalesce(p_action, ''));
  if act not in ('dismiss', 'delete_post', 'delete_reply') then
    return jsonb_build_object('ok', false, 'error', '不认识的处理方式');
  end if;

  select * into r from public.app_reports where id = p_id for update;
  if r.id is null then
    return jsonb_build_object('ok', false, 'error', '这条举报已经不存在了');
  end if;
  if r.status = 'done' then
    return jsonb_build_object('ok', false, 'error', '这条举报已经处理过了');
  end if;

  if act <> 'dismiss' then
    begin
      tid := r.target_id::uuid;
    exception when others then
      return jsonb_build_object('ok', false, 'error', '被举报的内容已经不存在了');
    end;

    -- 跟 v15 的 api_admin_forum_delete / api_admin_forum_reply_delete 一样：直接删
    if act = 'delete_post' then
      delete from public.app_forum_posts where id = tid;
    else
      delete from public.app_forum_replies where id = tid;
    end if;

    if not found then
      return jsonb_build_object('ok', false, 'error', '被举报的内容已经不存在了');
    end if;
  end if;

  update public.app_reports
     set status = 'done',
         handled_by = aid,
         handled_at = now()
   where id = r.id;

  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 八、管理端数据看板
-- ------------------------------------------------------------
create or replace function public.api_admin_dashboard(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid         uuid;
  v_day       date;
  v_users     int := 0;
  v_active    int := 0;
  v_checkin   int := 0;
  v_gems      int := 0;
  v_posts     int := 0;
  v_replies   int := 0;
  v_new       int := 0;
  v_reports   int := 0;
  v_orders    int := 0;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v_day := (now() at time zone 'Asia/Shanghai')::date;

  select count(*)::int into v_users from public.app_users;

  select count(*)::int into v_active
    from public.app_users a
   where a.last_seen is not null
     and (a.last_seen at time zone 'Asia/Shanghai')::date = v_day;

  select count(*)::int into v_checkin
    from public.app_checkin c
   where c.day = v_day;

  select coalesce(sum(a.gems), 0)::int into v_gems from public.app_users a;

  select count(*)::int into v_posts
    from public.app_forum_posts p
   where (p.created_at at time zone 'Asia/Shanghai')::date = v_day;

  select count(*)::int into v_replies
    from public.app_forum_replies r
   where (r.created_at at time zone 'Asia/Shanghai')::date = v_day;

  select count(*)::int into v_new
    from public.app_users a
   where a.created_at >= now() - interval '7 days';

  select count(*)::int into v_reports
    from public.app_reports r
   where r.status = 'pending';

  /* app_orders：v40 才有这张表。
     没跑 v40 的库也要能返回数字，所以用 to_regclass 动态判断；
     表存在但还没有 status 列时同样按 0 处理（防御老库）。 */
  if to_regclass('public.app_orders') is not null
     and exists (
       select 1 from information_schema.columns
        where table_schema = 'public'
          and table_name = 'app_orders'
          and column_name = 'status'
     ) then
    execute 'select count(*)::int from public.app_orders where status = ''pending'''
      into v_orders;
  else
    v_orders := 0;
  end if;

  return jsonb_build_object(
    'ok', true,
    'users', v_users,
    'active_today', v_active,
    'checkin_today', v_checkin,
    'gems_total', v_gems,
    'posts_today', v_posts,
    'replies_today', v_replies,
    'new_users_7d', v_new,
    'reports_pending', v_reports,
    'orders_pending', v_orders
  );
end;
$$;

-- ------------------------------------------------------------
-- 九、个人主页统计
-- ------------------------------------------------------------
create or replace function public.api_profile_stats(p_token text, p_uid uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u       public.app_users;
  tgt     public.app_users;
  v_posts int := 0;
  v_rep   int := 0;
  v_likes int := 0;
  v_fri   int := 0;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into tgt from public.app_users where id = p_uid;
  if tgt.id is null then
    return jsonb_build_object('ok', false, 'error', '找不到这个人');
  end if;

  select count(*)::int into v_posts
    from public.app_forum_posts p
   where p.user_id = tgt.id;

  select count(*)::int into v_rep
    from public.app_forum_replies r
   where r.user_id = tgt.id;

  select count(*)::int into v_likes
    from public.app_forum_likes l
    join public.app_forum_posts p on p.id = l.post_id
   where p.user_id = tgt.id;

  select count(*)::int into v_fri
    from public.app_friends f
   where f.status = 'accepted'
     and (f.a = tgt.id or f.b = tgt.id);

  return jsonb_build_object(
    'ok', true,
    'posts', v_posts,
    'replies', v_rep,
    'likes_received', v_likes,
    'friends', v_fri,
    'checkin_streak', coalesce(tgt.ci_streak, 0),
    'checkin_best', coalesce(tgt.ci_best, 0),
    'gems', coalesce(tgt.gems, 0),
    'joined_at', to_char(tgt.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD')
  );
end;
$$;

-- ------------------------------------------------------------
-- 十、权限
-- ------------------------------------------------------------
do $$
declare
  f text;
begin
  foreach f in array array[
    'api_chat_send(text,uuid,text,text,text)',
    'api_chat_msgs(text,uuid)',
    'api_chat_threads(text)',
    'api_chat_read(text,uuid)',
    'api_msg_center(text)',
    'api_msg_read(text)',
    'api_extra_ranks(text)',
    'api_daily_info(text)',
    'api_daily_claim(text,text)',
    'api_report_add(text,text,text,text)',
    'api_admin_reports(text)',
    'api_admin_report_handle(text,bigint,text)',
    'api_admin_dashboard(text)',
    'api_profile_stats(text,uuid)'
  ] loop
    execute format('revoke all on function public.%s from public', f);
    execute format('grant execute on function public.%s to anon, authenticated', f);
  end loop;
end $$;

select '✅ v41 社交与看板 已就绪' as result;


-- ==================== [0042] v42_账号与相册.sql ====================

-- ============================================================
-- v42：账号与相册
-- ------------------------------------------------------------
-- 1) 手机号登记
--      · app_users.phone（默认空串）
--      · api_set_phone           自己绑定 / 解绑（空串 = 解绑）
--      · api_admin_phones        管理端手机号列表
--      · api_admin_set_phone     管理端代绑 / 改号
--      · _profile_json 带上 phone
-- 2) 头像冷却 2 个月 → 30 天
-- 3) 加好友幂等：已存在 pending / accepted 时返回 ok + dup，
--      不再报「你们已经是好友了 / 申请已经发出去了」
-- 4) 异地登录（IP 定位 + 速度阈值 100 m/s）
--      · app_login_geo    每次登录上报一条
--      · app_geo_alerts   30 分钟内位移 ≥300m 且速度 >100m/s 才记
--      · api_geo_report_login / api_admin_geo_alerts / api_admin_geo_clear
-- 5) 班级相册：app_album + list / add（每天 3 张）/ delete
-- 6) 个人主页背景图：app_users.bg_url + api_set_profile_bg
--      · _profile_json 带上 bg_url（和 phone 一起改）
-- 7) 消息中心新增 quote（别人引用了我的帖子）
-- 8) 登录设备：api_my_sessions / api_kill_other_sessions
-- ------------------------------------------------------------
-- 全部可重复执行（create table if not exists / add column if not exists /
-- create or replace）；函数统一 security definer + 固定 search_path。
-- 依赖 v40（avatar_url/avatar_set_at）与 v41（notify_read_at / app_chat），
-- 但本文件不重跑 v40 / v41 的业务函数，只覆盖需要改的 4 个。
-- ============================================================

-- ------------------------------------------------------------
-- 〇、依赖字段（幂等补齐）
-- ------------------------------------------------------------
alter table public.app_users add column if not exists phone    text default '';
alter table public.app_users add column if not exists bg_url   text default '';
alter table public.app_users add column if not exists avatar_url   text default '';
alter table public.app_users add column if not exists avatar_set_at timestamptz;

-- 老库里 phone 允许 null：统一成空串，后面判重 / 展示都不用再判 null
update public.app_users set phone = '' where phone is null;
alter table public.app_users alter column phone set default '';

-- ------------------------------------------------------------
-- 一、手机号
-- ------------------------------------------------------------

-- 自己绑定 / 解绑手机号
--   空串 = 解绑；否则必须是 1[3-9] 开头的 11 位；不能是别人的号
create or replace function public.api_set_phone(p_token text, p_phone text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  v text;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v := trim(coalesce(p_phone, ''));

  if v <> '' then
    if v !~ '^1[3-9][0-9]{9}$' then
      return jsonb_build_object('ok', false, 'error', '手机号格式不对，请输入 11 位手机号');
    end if;

    if exists (select 1 from public.app_users x
                where x.phone = v and x.id <> u.id) then
      return jsonb_build_object('ok', false, 'error', '这个手机号已经被其他账号绑定了');
    end if;
  end if;

  update public.app_users set phone = v where id = u.id;

  return jsonb_build_object('ok', true, 'phone', v);
end;
$$;

-- 管理端：手机号列表
create or replace function public.api_admin_phones(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  items jsonb;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', a.id,
           'name', coalesce(a.display_name, a.username),
           'username', a.username,
           'phone', coalesce(a.phone, '')
         ) order by a.created_at desc, a.username), '[]'::jsonb)
    into items
    from public.app_users a;

  return jsonb_build_object('ok', true, 'items', items);
end;
$$;

-- 管理端：代绑 / 改号 / 清空（校验规则与 api_set_phone 一致）
create or replace function public.api_admin_set_phone(
  p_token   text,
  p_user_id uuid,
  p_phone   text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
  tgt public.app_users;
  v   text;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if p_user_id is null then
    return jsonb_build_object('ok', false, 'error', '请选择要修改的账号');
  end if;

  select * into tgt from public.app_users where id = p_user_id;
  if tgt.id is null then
    return jsonb_build_object('ok', false, 'error', '找不到这个账号');
  end if;

  v := trim(coalesce(p_phone, ''));

  if v <> '' then
    if v !~ '^1[3-9][0-9]{9}$' then
      return jsonb_build_object('ok', false, 'error', '手机号格式不对，请输入 11 位手机号');
    end if;

    if exists (select 1 from public.app_users x
                where x.phone = v and x.id <> tgt.id) then
      return jsonb_build_object('ok', false, 'error', '这个手机号已经被其他账号绑定了');
    end if;
  end if;

  update public.app_users set phone = v where id = tgt.id;

  return jsonb_build_object('ok', true, 'phone', v);
end;
$$;

-- 登录资料：照 v40 完整复制，phone 改成 coalesce，末尾加 bg_url
create or replace function public._profile_json(u public.app_users)
returns jsonb
language sql
stable
as $$
  select jsonb_build_object(
    'id',            u.id,
    'username',      u.username,
    'role',          case when u.role = 'vip'
                            and u.vip_until is not null
                            and u.vip_until <= now() then 'user' else u.role end,
    'display_name',  u.display_name,
    'class_name',    u.class_name,
    'student_no',    u.student_no,
    'phone',         coalesce(u.phone, ''),
    'status',        u.status,
    'last_login_at', u.last_login_at,
    'avatar_url',    coalesce(u.avatar_url, ''),
    'avatar_set_at', u.avatar_set_at,
    'last_seen',     u.last_seen,
    'bg_url',        coalesce(u.bg_url, ''),
    'theme',         u.theme,
    'snow_bg',       u.snow_bg,
    'vip_until',     case when u.vip_until is null then null
                          else to_char(u.vip_until at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI') end,
    'member_plan_id',   case when u.role = 'vip'
                              and (u.vip_until is null or u.vip_until > now())
                             then u.member_plan_id else null end,
    'member_plan_name', case when u.role = 'vip'
                              and (u.vip_until is null or u.vip_until > now())
                             then (select p.name from public.app_member_plans p where p.id = u.member_plan_id)
                             else null end,
    'glass_nav',        case when u.role = 'vip'
                              and (u.vip_until is null or u.vip_until > now())
                             then coalesce((select p.glass_nav from public.app_member_plans p where p.id = u.member_plan_id), false)
                             else false end,
    'can_view_homework', case when u.role = 'vip'
                               and (u.vip_until is null or u.vip_until > now())
                              then coalesce((select p.can_view_homework from public.app_member_plans p where p.id = u.member_plan_id), false)
                              else false end,
    'black_orange',      case when u.role = 'vip'
                               and (u.vip_until is null or u.vip_until > now())
                              then coalesce((select p.black_orange from public.app_member_plans p where p.id = u.member_plan_id), false)
                              else false end,
    'gender',        u.gender,
    'gender_set_at', u.gender_set_at,
    'birth_year',    u.birth_year,
    'birth_month',   u.birth_month,
    'birth_day',     u.birth_day,
    'birthday_set_at', u.birthday_set_at,
    'bio',           u.bio,
    'bio_set_at',    u.bio_set_at,
    'ad_free_login', u.ad_free_login,
    'ad_free_grid',  u.ad_free_grid
  );
$$;

revoke all on function public._profile_json(public.app_users) from public, anon, authenticated;

-- ------------------------------------------------------------
-- 二、头像冷却改 30 天（逻辑照 v40，只改间隔与文案）
-- ------------------------------------------------------------
create or replace function public.api_set_avatar(p_token text, p_url text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u        public.app_users;
  url      text;
  last_at  timestamptz;
  new_at   timestamptz;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  url := trim(coalesce(p_url, ''));
  if length(url) > 500 then
    return jsonb_build_object('ok', false, 'error', '头像地址最多 500 个字符');
  end if;
  if url <> '' and url !~* '^https?://' then
    return jsonb_build_object('ok', false, 'error', '头像地址要以 http:// 或 https:// 开头');
  end if;

  select avatar_set_at into last_at from public.app_users where id = u.id;
  if last_at is not null and last_at + interval '30 days' > now() then
    return jsonb_build_object('ok', false, 'error', '30 天只能改一次头像');
  end if;

  update public.app_users
     set avatar_url = url,
         avatar_set_at = now()
   where id = u.id
  returning avatar_set_at into new_at;

  return jsonb_build_object(
    'ok', true,
    'avatar_url', url,
    'next_at', to_char((new_at + interval '30 days') at time zone 'Asia/Shanghai',
                       'YYYY-MM-DD HH24:MI')
  );
end;
$$;

revoke all on function public.api_set_avatar(text, text) from public;
grant execute on function public.api_set_avatar(text, text) to anon, authenticated;

-- ------------------------------------------------------------
-- 三、加好友幂等（保留 v38 全部校验，只把 3 处报错改成 ok+dup）
-- ------------------------------------------------------------
create or replace function public.api_friend_req(p_token text, p_uid uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  tgt   public.app_users;
  va    uuid;
  vb    uuid;
  f     public.app_friends;
  newid bigint;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if p_uid is null then
    return jsonb_build_object('ok', false, 'error', '请选择要加的人');
  end if;
  if p_uid = u.id then
    return jsonb_build_object('ok', false, 'error', '不能加自己为好友');
  end if;

  select * into tgt from public.app_users where id = p_uid and status = 'active';
  if tgt.id is null then
    return jsonb_build_object('ok', false, 'error', '找不到这个人');
  end if;

  va := least(u.id, p_uid);
  vb := greatest(u.id, p_uid);

  select * into f from public.app_friends where app_friends.a = va and app_friends.b = vb;
  if f.id is not null then
    -- 已存在（pending / accepted）不再报错，也不重复插入
    if f.status = 'accepted' then
      return jsonb_build_object(
        'ok', true,
        'id', f.id,
        'dup', true,
        'status', f.status,
        'msg', '已经是好友'
      );
    end if;

    return jsonb_build_object(
      'ok', true,
      'id', f.id,
      'dup', true,
      'status', f.status,
      'msg', '已经申请过了'
    );
  end if;

  insert into public.app_friends (a, b, status, req_by)
  values (va, vb, 'pending', u.id)
  returning id into newid;

  return jsonb_build_object(
    'ok', true,
    'id', newid,
    'dup', false,
    'status', 'pending'
  );
end;
$$;

revoke all on function public.api_friend_req(text, uuid) from public;
grant execute on function public.api_friend_req(text, uuid) to anon, authenticated;

-- ------------------------------------------------------------
-- 四、异地登录（IP 定位）
-- ------------------------------------------------------------

-- 每次登录上报的位置
create table if not exists public.app_login_geo (
  id      bigserial   primary key,
  user_id uuid        not null,
  ip      text        default '',
  city    text        default '',
  lat     double precision,
  lng     double precision,
  at      timestamptz default now()
);
create index if not exists app_login_geo_user_idx on public.app_login_geo (user_id, at desc);

-- 可疑位移记录（给管理端看）
create table if not exists public.app_geo_alerts (
  id        bigserial   primary key,
  user_id   uuid        not null,
  from_city text        default '',
  to_city   text        default '',
  from_ip   text        default '',
  to_ip     text        default '',
  dist_m    int         default 0,
  seconds   int         default 0,
  at        timestamptz default now()
);
create index if not exists app_geo_alerts_at_idx on public.app_geo_alerts (at desc);
create index if not exists app_geo_alerts_user_idx on public.app_geo_alerts (user_id, at desc);

alter table public.app_login_geo  enable row level security;
alter table public.app_geo_alerts enable row level security;
revoke all on public.app_login_geo  from anon, authenticated;
revoke all on public.app_geo_alerts from anon, authenticated;

-- 两点球面距离（米）
create or replace function public._geo_dist_m(
  p_lat1 double precision,
  p_lng1 double precision,
  p_lat2 double precision,
  p_lng2 double precision
)
returns double precision
language sql
immutable
as $$
  select 6371000::double precision * 2 * asin(sqrt(least(1::double precision,
           power(sin(radians(p_lat2 - p_lat1) / 2), 2)
         + cos(radians(p_lat1)) * cos(radians(p_lat2))
           * power(sin(radians(p_lng2 - p_lng1) / 2), 2))));
$$;

revoke all on function public._geo_dist_m(double precision, double precision, double precision, double precision)
  from public, anon, authenticated;

-- 登录上报：比对上一条，30 分钟内位移 ≥300m 且速度 >100m/s 记一条告警
create or replace function public.api_geo_report_login(
  p_token text,
  p_lat   double precision,
  p_lng   double precision,
  p_city  text default '',
  p_ip    text default ''
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u      public.app_users;
  prev   public.app_login_geo;
  v_city text;
  v_ip   text;
  sec    int := 0;
  dist   double precision := 0;
  speed  double precision := 0;
  susp   boolean := false;
  f_city text := '';
  f_ip   text := '';
  d_int  int := 0;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if p_lat is null or p_lng is null
     or p_lat < -90 or p_lat > 90 or p_lng < -180 or p_lng > 180 then
    return jsonb_build_object('ok', false, 'error', '定位失败，请检查定位权限');
  end if;

  v_city := left(trim(coalesce(p_city, '')), 40);
  v_ip   := coalesce(nullif(trim(coalesce(p_ip, '')), ''), public._login_ip(), '');

  select * into prev
    from public.app_login_geo g
   where g.user_id = u.id
   order by g.at desc, g.id desc
   limit 1;

  if prev.id is null then
    -- 第一次上报：没有对比对象，直接记一条
    insert into public.app_login_geo (user_id, ip, city, lat, lng)
    values (u.id, v_ip, v_city, p_lat, p_lng);

    delete from public.app_login_geo
     where user_id = u.id and at < now() - interval '90 days';

    return jsonb_build_object(
      'ok', true,
      'suspicious', false,
      'dist', 0,
      'seconds', 0,
      'from_city', '',
      'to_city', v_city
    );
  end if;

  f_city := coalesce(prev.city, '');
  f_ip   := coalesce(prev.ip, '');

  sec := greatest(0, floor(extract(epoch from (now() - prev.at))))::int;

  if prev.lat is not null and prev.lng is not null then
    dist := public._geo_dist_m(prev.lat, prev.lng, p_lat, p_lng);
  end if;

  d_int := round(dist)::int;
  speed := dist / greatest(sec, 1);

  susp := (sec <= 1800) and (dist >= 300) and (speed > 100);

  -- 不管可疑不可疑，当前这条都要留下
  insert into public.app_login_geo (user_id, ip, city, lat, lng)
  values (u.id, v_ip, v_city, p_lat, p_lng);

  if susp then
    insert into public.app_geo_alerts
      (user_id, from_city, to_city, from_ip, to_ip, dist_m, seconds)
    values
      (u.id, f_city, v_city, f_ip, v_ip, d_int, sec);
  end if;

  -- 只留 90 天
  delete from public.app_login_geo
   where user_id = u.id and at < now() - interval '90 days';

  return jsonb_build_object(
    'ok', true,
    'suspicious', susp,
    'dist', d_int,
    'seconds', sec,
    'from_city', f_city,
    'to_city', v_city
  );
end;
$$;

-- 管理端：最近 50 条异地告警
create or replace function public.api_admin_geo_alerts(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  items jsonb;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', t.id,
           'name', t.name,
           'uid', t.user_id,
           'from_city', t.from_city,
           'to_city', t.to_city,
           'from_ip', t.from_ip,
           'to_ip', t.to_ip,
           'dist_m', t.dist_m,
           'seconds', t.seconds,
           'at', to_char(t.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
         ) order by t.created_at desc, t.id desc), '[]'::jsonb)
    into items
    from (
      select a.id,
             a.user_id,
             a.from_city,
             a.to_city,
             a.from_ip,
             a.to_ip,
             a.dist_m,
             a.seconds,
             a.at as created_at,
             coalesce(x.display_name, x.username, '') as name
        from public.app_geo_alerts a
        left join public.app_users x on x.id = a.user_id
       order by a.at desc, a.id desc
       limit 50
    ) t;

  return jsonb_build_object('ok', true, 'items', items);
end;
$$;

-- 管理端：清掉一条告警
create or replace function public.api_admin_geo_clear(p_token text, p_id bigint)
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

  delete from public.app_geo_alerts where id = p_id;
  if not found then
    return jsonb_build_object('ok', false, 'error', '这条记录已经不存在了');
  end if;

  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 五、班级相册
-- ------------------------------------------------------------
create table if not exists public.app_album (
  id         bigserial   primary key,
  user_id    uuid        not null,
  url        text        not null,
  caption    text        default '',
  created_at timestamptz default now()
);
create index if not exists app_album_created_idx on public.app_album (created_at desc);
create index if not exists app_album_user_idx    on public.app_album (user_id, created_at desc);

alter table public.app_album enable row level security;
revoke all on public.app_album from anon, authenticated;

-- 最新 60 张（只显示正常账号发的）
create or replace function public.api_album_list(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  items jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', t.id,
           'url', t.url,
           'caption', t.caption,
           'author', t.author,
           'uid', t.user_id,
           'created_at', to_char(t.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
         ) order by t.created_at desc, t.id desc), '[]'::jsonb)
    into items
    from (
      select a.id, a.url, a.caption, a.user_id, a.created_at,
             coalesce(x.display_name, x.username) as author
        from public.app_album a
        join public.app_users x on x.id = a.user_id
       where x.status = 'active'
       order by a.created_at desc, a.id desc
       limit 60
    ) t;

  return jsonb_build_object('ok', true, 'items', items);
end;
$$;

-- 加一张：https、≤500；说明 ≤80；每人每天最多 3 张
create or replace function public.api_album_add(
  p_token   text,
  p_url     text,
  p_caption text default ''
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  url   text;
  cap   text;
  used  int;
  newid bigint;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  url := trim(coalesce(p_url, ''));
  if url = '' then
    return jsonb_build_object('ok', false, 'error', '照片地址不能为空');
  end if;
  if length(url) > 500 then
    return jsonb_build_object('ok', false, 'error', '照片地址最多 500 个字符');
  end if;
  if url !~* '^https://' then
    return jsonb_build_object('ok', false, 'error', '照片地址要以 https:// 开头');
  end if;

  cap := left(trim(coalesce(p_caption, '')), 80);

  select count(*)::int into used
    from public.app_album a
   where a.user_id = u.id
     and (a.created_at at time zone 'Asia/Shanghai')::date
         = (now() at time zone 'Asia/Shanghai')::date;

  if used >= 3 then
    return jsonb_build_object('ok', false, 'error', '今天已经发了 3 张，明天再来吧');
  end if;

  insert into public.app_album (user_id, url, caption)
  values (u.id, url, cap)
  returning id into newid;

  return jsonb_build_object(
    'ok', true,
    'id', newid,
    'left', 3 - (used + 1)
  );
end;
$$;

-- 删一张：本人或管理员
create or replace function public.api_album_delete(p_token text, p_id bigint)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u   public.app_users;
  aid uuid;
  a   public.app_album;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  aid := public._admin_id(p_token);

  select * into a from public.app_album where id = p_id;
  if a.id is null then
    return jsonb_build_object('ok', false, 'error', '这张照片已经不存在了');
  end if;

  if a.user_id <> u.id and aid is null then
    return jsonb_build_object('ok', false, 'error', '只能删自己发的照片');
  end if;

  delete from public.app_album where id = p_id;

  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 六、个人主页背景图
-- ------------------------------------------------------------
create or replace function public.api_set_profile_bg(p_token text, p_url text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u   public.app_users;
  url text;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  url := trim(coalesce(p_url, ''));
  if length(url) > 500 then
    return jsonb_build_object('ok', false, 'error', '背景图地址最多 500 个字符');
  end if;
  if url <> '' and url !~* '^https://' then
    return jsonb_build_object('ok', false, 'error', '背景图地址要以 https:// 开头');
  end if;

  update public.app_users set bg_url = url where id = u.id;

  return jsonb_build_object('ok', true, 'bg_url', url);
end;
$$;

-- ------------------------------------------------------------
-- 七、消息中心：新增 quote（别人引用了我的帖子）
-- ------------------------------------------------------------
create or replace function public.api_msg_center(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u      public.app_users;
  items  jsonb;
  unread int := 0;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  with raw as (
    -- 别人赞了我的帖子
    select 'like'::text as type,
           l.created_at  as at,
           coalesce(fu.display_name, fu.username) as name,
           l.user_id     as uid,
           left(p.body, 40) as text,
           l.post_id     as post_id,
           null::uuid    as from_post_id
      from public.app_forum_likes l
      join public.app_forum_posts p on p.id = l.post_id
      join public.app_users fu on fu.id = l.user_id
     where p.user_id = u.id
       and l.user_id <> u.id

    union all

    -- 别人跟评了我的帖子
    select 'reply'::text,
           r.created_at,
           coalesce(fu.display_name, fu.username),
           r.user_id,
           left(r.body, 40),
           r.post_id,
           null::uuid
      from public.app_forum_replies r
      join public.app_forum_posts p on p.id = r.post_id
      join public.app_users fu on fu.id = r.user_id
     where p.user_id = u.id
       and r.user_id <> u.id

    union all

    -- 别人引用了我的帖子（quote_id 指向我的帖子）
    select 'quote'::text,
           p.created_at,
           coalesce(fu.display_name, fu.username),
           p.user_id,
           '引用了你的帖子：' || left(mp.body, 40),
           mp.id,
           p.id
      from public.app_forum_posts p
      join public.app_forum_posts mp on mp.id = p.quote_id
      join public.app_users fu on fu.id = p.user_id
     where mp.user_id = u.id
       and p.user_id <> u.id
       and p.quote_id is not null

    union all

    -- 别人发给我的好友申请（还没处理）
    select 'friend'::text,
           f.created_at,
           coalesce(x.display_name, x.username),
           f.req_by,
           '请求加你为好友',
           null::uuid,
           null::uuid
      from public.app_friends f
      join public.app_users x on x.id = f.req_by
     where f.status = 'pending'
       and f.req_by <> u.id
       and (f.a = u.id or f.b = u.id)

    union all

    -- 别人发给我的私聊未读
    select 'chat'::text,
           c.created_at,
           coalesce(x.display_name, x.username),
           c.from_id,
           left(c.body, 40),
           null::uuid,
           null::uuid
      from public.app_chat c
      join public.app_users x on x.id = c.from_id
     where c.to_id = u.id
       and c.read_at is null
  ),
  picked as (
    select * from raw order by at desc limit 50
  )
  select coalesce(jsonb_agg(jsonb_build_object(
           'type', t.type,
           'at', to_char(t.at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI'),
           'name', t.name,
           'uid', t.uid,
           'text', t.text,
           'post_id', t.post_id,
           'from_post_id', t.from_post_id,
           'unread', (t.at >= coalesce(u.notify_read_at, 'epoch'::timestamptz))
         ) order by t.at desc), '[]'::jsonb),
         (count(*) filter (where t.at >= coalesce(u.notify_read_at, 'epoch'::timestamptz)))::int
    into items, unread
    from picked t;

  return jsonb_build_object(
    'ok', true,
    'unread', coalesce(unread, 0),
    'items', items
  );
end;
$$;

-- ------------------------------------------------------------
-- 八、登录设备
-- ------------------------------------------------------------
-- 我的会话列表（不返回 token 明文；id = md5(token) 前 16 位）
-- created_at 用 to_jsonb 取：老库 app_sessions 没有这列也不会报错
create or replace function public.api_my_sessions(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  items jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', left(md5(t.token), 16),
           'created_at', t.created_at,
           'expires_at', t.expires_at,
           'current', t.current
         ) order by t.current desc, t.expires_at desc), '[]'::jsonb)
    into items
    from (
      select s.token,
             case when (to_jsonb(s) ->> 'created_at') is null then null
                  else to_char((to_jsonb(s) ->> 'created_at')::timestamptz
                               at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI') end as created_at,
             to_char(s.expires_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI') as expires_at,
             (s.token = p_token) as current
        from public.app_sessions s
       where s.user_id = u.id
         and s.expires_at > now()
    ) t;

  return jsonb_build_object('ok', true, 'items', items);
end;
$$;

-- 踢掉除当前这台以外的会话
create or replace function public.api_kill_other_sessions(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u      public.app_users;
  killed int := 0;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  delete from public.app_sessions
   where user_id = u.id
     and token <> p_token;

  get diagnostics killed = row_count;

  return jsonb_build_object('ok', true, 'killed', killed);
end;
$$;

-- ------------------------------------------------------------
-- 九、权限（照旧：函数给 anon / authenticated，表不给）
-- ------------------------------------------------------------
do $$
declare
  f text;
begin
  foreach f in array array[
    'api_set_phone(text,text)',
    'api_admin_phones(text)',
    'api_admin_set_phone(text,uuid,text)',
    'api_geo_report_login(text,double precision,double precision,text,text)',
    'api_admin_geo_alerts(text)',
    'api_admin_geo_clear(text,bigint)',
    'api_album_list(text)',
    'api_album_add(text,text,text)',
    'api_album_delete(text,bigint)',
    'api_set_profile_bg(text,text)',
    'api_msg_center(text)',
    'api_my_sessions(text)',
    'api_kill_other_sessions(text)'
  ] loop
    execute format('revoke all on function public.%s from public', f);
    execute format('grant execute on function public.%s to anon, authenticated', f);
  end loop;
end $$;

select '✅ v42 账号与相册 已就绪（手机号 / 头像 30 天 / 加好友幂等 / 异地登录 / 相册 / 背景图 / 引用提醒 / 登录设备）' as result;


-- ==================== [0043] v43_短信验证码.sql ====================

-- ============================================================
-- v43：短信验证码（Spug 推送）
-- ------------------------------------------------------------
-- 用途：账号安全页「绑定手机号」改成短信验证码验证。
--   1) 设置表 app_settings 里存两个键（沿用 v39 的设置表 / _setting 读取）：
--        · spug_sms_code  Spug 短信模板编码（不写死在 SQL 里，管理员配）
--        · sms_on         '1' / '0'，总开关，没填时默认开
--   2) 内部函数：
--        · _sms_template()      读模板编码，trim 后没有就是 null
--        · _sms_on()            有模板编码且没被 '0' 关掉才 true
--        · _pg_net_sig()        探测 pg_net 的 net.http_post 实际签名
--        · _pg_net_ok()         有 pg_net 就 true
--        · _sms_push(url,body)  真正调 net.http_post（多种签名都兼容）
--        · _sms_quota(uid,phone) 限频判定（60 秒防抖 + 3 小时 3 次）
--   3) 对外 RPC：
--        · api_sms_send(p_token,p_phone)           发验证码（登录后绑号用）
--        · api_sms_verify(p_token,p_phone,p_code)  校验并绑定
--        · api_sms_status(p_token)                 通道状态（账号安全页用）
--        · api_admin_set_sms_code(p_token,p_code)  管理端写模板编码
--        · api_admin_sms_info(p_token)             管理端看通道状态
--   4) 手机号验证码登录（未登录可用，anon 可调）：
--        · api_sms_login_send(p_phone)             给已绑定号码发登录验证码
--        · api_sms_login_verify(p_phone,p_code)    校验并建 7 天会话，返回 token/profile
--   5) api_admin_save_setting 白名单加 spug_sms_code / sms_on（其余照 v39）
-- ------------------------------------------------------------
-- 限频规则（2026-11 改版）：
--   · 同一手机号 60 秒内只能发 1 条（简单防抖）
--   · 同一账号 3 小时内最多发 3 条（主规则）
--   · 同一手机号 3 小时内最多发 3 条（防止换账号刷同一个号）
--   · 不同账号互不影响；被拒时返回 wait（还要等多少秒）
-- ------------------------------------------------------------
-- 全部可重复执行（create table if not exists / add column if not exists /
-- create or replace）；函数统一 security definer + 固定 search_path。
-- 验证码只存 md5(手机号:验证码)，任何接口都不返回明文。
-- ============================================================

-- ------------------------------------------------------------
-- 〇、数据表
-- ------------------------------------------------------------

-- 当前有效的验证码（每个手机号只有一条，重新发就覆盖）
create table if not exists public.app_sms_codes (
  phone      text        primary key,
  code_hash  text        not null,
  expires_at timestamptz not null,
  tries      int         not null default 0,
  sent_at    timestamptz not null default now()
);

-- 兼容老库（表已存在时补齐）
alter table public.app_sms_codes add column if not exists code_hash  text;
alter table public.app_sms_codes add column if not exists expires_at timestamptz;
alter table public.app_sms_codes add column if not exists tries      int not null default 0;
alter table public.app_sms_codes add column if not exists sent_at    timestamptz not null default now();

create index if not exists app_sms_codes_sent_idx on public.app_sms_codes (sent_at desc);

-- 发送历史（限频用：3 小时窗口按账号 / 手机号数条数）
create table if not exists public.app_sms_log (
  id      bigserial   primary key,
  user_id uuid,
  phone   text        not null,
  at      timestamptz not null default now()
);
create index if not exists app_sms_log_user_idx  on public.app_sms_log (user_id, at desc);
create index if not exists app_sms_log_phone_idx on public.app_sms_log (phone, at desc);

alter table public.app_sms_codes enable row level security;
alter table public.app_sms_log   enable row level security;
revoke all on public.app_sms_codes from anon, authenticated;
revoke all on public.app_sms_log   from anon, authenticated;

-- ------------------------------------------------------------
-- 一、设置读取 / 通道探测（内部函数，不对外）
-- ------------------------------------------------------------

-- Spug 模板编码：没有配置 / 空白都当没配
create or replace function public._sms_template()
returns text
language sql
stable
security definer
set search_path = public, extensions
as $$
  select nullif(trim(coalesce(public._setting('spug_sms_code'), '')), '');
$$;

revoke all on function public._sms_template() from public, anon, authenticated;

-- 短信总开关：sms_on 默认 '1'；没配模板编码时一律算关
create or replace function public._sms_on()
returns boolean
language sql
stable
security definer
set search_path = public, extensions
as $$
  select public._sms_template() is not null
     and coalesce(nullif(trim(public._setting('sms_on')), ''), '1') <> '0';
$$;

revoke all on function public._sms_on() from public, anon, authenticated;

-- pg_net 探测：不同版本 http_post 签名不一样，返回括号里的参数表
--   (text,jsonb,jsonb,jsonb,integer)  新版：url/body/params/headers/timeout
--   (text,jsonb,jsonb,jsonb)          0.6：url/body/params/headers
--   (text,jsonb,jsonb,integer)        少见：url/body/headers/timeout
--   (text,jsonb,jsonb)                老版：url/body/headers
-- to_regprocedure 找不到对象时返回 null（不会报错）；仍加异常兜底
create or replace function public._pg_net_sig()
returns text
language plpgsql
stable
security definer
set search_path = public, extensions
as $$
declare
  v_sig text;
  s     text;
begin
  foreach s in array array[
    'net.http_post(text,jsonb,jsonb,jsonb,integer)',
    'net.http_post(text,jsonb,jsonb,jsonb)',
    'net.http_post(text,jsonb,jsonb,integer)',
    'net.http_post(text,jsonb,jsonb)'
  ] loop
    begin
      if to_regprocedure(s) is not null then
        return substring(s from '\((.*)\)');
      end if;
    exception when others then
      v_sig := null;  -- 没装 net schema 时某些版本会抛，忽略继续试
    end;
  end loop;

  -- 兜底：只要 net.http_post 存在（哪怕签名还有别的）就算有 pg_net
  begin
    if exists (select 1
                 from pg_proc p
                 join pg_namespace n on n.oid = p.pronamespace
                where n.nspname = 'net'
                  and p.proname = 'http_post') then
      return 'text,jsonb,jsonb,jsonb,integer';
    end if;
  exception when others then
    return null;
  end;

  return null;
end;
$$;

revoke all on function public._pg_net_sig() from public, anon, authenticated;

create or replace function public._pg_net_ok()
returns boolean
language sql
stable
security definer
set search_path = public, extensions
as $$
  select public._pg_net_sig() is not null;
$$;

revoke all on function public._pg_net_ok() from public, anon, authenticated;

-- 真正发请求：按探测到的签名动态调用（都用命名参数，跨版本稳）
--   成功返回 pg_net 的 request id；失败抛异常，由上层决定怎么兜
create or replace function public._sms_push(p_url text, p_body jsonb)
returns bigint
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_sig text;
  v_id  bigint;
  v_hdr jsonb := '{"Content-Type":"application/json"}'::jsonb;
begin
  v_sig := public._pg_net_sig();

  if v_sig = 'text,jsonb,jsonb,jsonb,integer' then
    execute 'select net.http_post(url := $1, body := $2, headers := $3, timeout_milliseconds := $4)'
      into v_id using p_url, p_body, v_hdr, 8000;
  elsif v_sig = 'text,jsonb,jsonb,jsonb' then
    execute 'select net.http_post(url := $1, body := $2, headers := $3)'
      into v_id using p_url, p_body, v_hdr;
  elsif v_sig = 'text,jsonb,jsonb,integer' then
    execute 'select net.http_post(url := $1, body := $2, headers := $3, timeout_milliseconds := $4)'
      into v_id using p_url, p_body, v_hdr, 8000;
  elsif v_sig = 'text,jsonb,jsonb' then
    execute 'select net.http_post(url := $1, body := $2, headers := $3)'
      into v_id using p_url, p_body, v_hdr;
  else
    raise exception 'pg_net 不可用';
  end if;

  return v_id;
end;
$$;

revoke all on function public._sms_push(text, jsonb) from public, anon, authenticated;

-- ------------------------------------------------------------
-- 二、限频判定（内部函数，测试可直接调）
--   返回 {ok:true, left:n} 或 {ok:false, error:..., wait:秒, left:0}
--   顺序：60 秒防抖 → 同一账号 3 小时 3 次 → 同一手机号 3 小时 3 次
-- ------------------------------------------------------------
create or replace function public._sms_quota(p_uid uuid, p_phone text)
returns jsonb
language plpgsql
stable
security definer
set search_path = public, extensions
as $$
declare
  v_phone   text;
  v_last    timestamptz;
  v_wait    int;
  v_u_cnt   int;
  v_u_old   timestamptz;
  v_p_cnt   int;
  v_p_old   timestamptz;
  v_left    int;
begin
  v_phone := trim(coalesce(p_phone, ''));

  -- 1) 60 秒防抖：这个号码刚发过（不区分哪个账号）
  select c.sent_at into v_last
    from public.app_sms_codes c
   where c.phone = v_phone;

  if v_last is not null and v_last > now() - interval '60 seconds' then
    v_wait := greatest(1, ceil(extract(epoch from (v_last + interval '60 seconds' - now())))::int);
    return jsonb_build_object(
      'ok', false,
      'error', '验证码刚发过，请 60 秒后再试',
      'wait', v_wait,
      'left', 0
    );
  end if;

  -- 2) 同一账号最近 3 小时
  select count(*)::int, min(l.at)
    into v_u_cnt, v_u_old
    from public.app_sms_log l
   where l.user_id = p_uid
     and l.at > now() - interval '3 hours';

  if v_u_cnt >= 3 then
    v_wait := greatest(1, ceil(extract(epoch from (v_u_old + interval '3 hours' - now())))::int);
    return jsonb_build_object(
      'ok', false,
      'error', '3 小时内最多发 3 次，请约 ' || ceil(v_wait / 60.0)::int || ' 分钟后再试',
      'wait', v_wait,
      'left', 0
    );
  end if;

  -- 3) 同一手机号最近 3 小时（防止换账号刷同一个号）
  select count(*)::int, min(l.at)
    into v_p_cnt, v_p_old
    from public.app_sms_log l
   where l.phone = v_phone
     and l.at > now() - interval '3 hours';

  if v_p_cnt >= 3 then
    v_wait := greatest(1, ceil(extract(epoch from (v_p_old + interval '3 hours' - now())))::int);
    return jsonb_build_object(
      'ok', false,
      'error', '3 小时内最多发 3 次，请约 ' || ceil(v_wait / 60.0)::int || ' 分钟后再试',
      'wait', v_wait,
      'left', 0
    );
  end if;

  -- 还能发几次 = 账号余量 和 号码余量 取小
  v_left := least(3 - v_u_cnt, 3 - v_p_cnt);

  return jsonb_build_object('ok', true, 'left', greatest(0, v_left));
end;
$$;

revoke all on function public._sms_quota(uuid, text) from public, anon, authenticated;

-- ------------------------------------------------------------
-- 三、发验证码
-- ------------------------------------------------------------
-- 顺序很关键：
--   登录 → 号码格式 → 号码占用 → 限频 → 通道检查 → 生成并落库 → 推送
--   「先检查后生成」：通道没开的时候不写 app_sms_codes，避免白占 60 秒
create or replace function public.api_sms_send(p_token text, p_phone text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u       public.app_users;
  v_phone text;
  v_tpl   text;
  v_code  text;
  v_hash  text;
  v_q     jsonb;
  v_url   text;
  v_body  jsonb;
  v_left  int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v_phone := trim(coalesce(p_phone, ''));
  if v_phone !~ '^1[3-9][0-9]{9}$' then
    return jsonb_build_object('ok', false, 'error', '手机号格式不对，请输入 11 位手机号');
  end if;

  -- 号码已经被别人绑定：连验证码都不发
  if exists (select 1 from public.app_users x
              where x.phone = v_phone and x.id <> u.id) then
    return jsonb_build_object('ok', false, 'error', '这个手机号已经被其他账号绑定了');
  end if;

  -- 限频（60 秒防抖 + 3 小时 3 次）
  v_q := public._sms_quota(u.id, v_phone);
  if not (v_q ->> 'ok')::boolean then
    return v_q;
  end if;
  v_left := coalesce((v_q ->> 'left')::int, 0);

  -- 通道检查：没配模板 / 没开 pg_net / 被总开关关掉 → 不生成、不落库
  v_tpl := public._sms_template();
  if v_tpl is null then
    return jsonb_build_object(
      'ok', false,
      'error', '短信通道未启用（请管理员在 Supabase 开启 pg_net 并配置模板编码）'
    );
  end if;
  if not public._sms_on() then
    return jsonb_build_object('ok', false, 'error', '短信验证码已被管理员关闭');
  end if;
  if not public._pg_net_ok() then
    return jsonb_build_object(
      'ok', false,
      'error', '短信通道未启用（请管理员在 Supabase 开启 pg_net 并配置模板编码）'
    );
  end if;

  -- 6 位数字验证码（不返回给前端）
  v_code := lpad((floor(random() * 1000000))::int::text, 6, '0');
  -- 优先用内建 md5()（等价于 pgcrypto 的 digest(...,'md5')，且不需要扩展）
  v_hash := md5(v_phone || ':' || v_code);

  insert into public.app_sms_codes as c (phone, code_hash, expires_at, tries, sent_at)
  values (v_phone, v_hash, now() + interval '10 minutes', 0, now())
  on conflict (phone) do update
    set code_hash  = excluded.code_hash,
        expires_at = excluded.expires_at,
        tries      = 0,
        sent_at    = now();

  -- Spug：POST https://push.spug.cc/sms/<模板编码>
  -- body: {"to":"手机号","code":"验证码"}
  v_url  := 'https://push.spug.cc/sms/' || v_tpl;
  v_body := jsonb_build_object('to', v_phone, 'code', v_code);

  begin
    perform public._sms_push(v_url, v_body);
  exception when others then
    -- 推送都失败了就别留着这条码（否则 60 秒防抖会挡住重试）
    delete from public.app_sms_codes where phone = v_phone;
    return jsonb_build_object('ok', false, 'error', '短信发送失败，请稍后再试');
  end;

  -- 只有真正发出去才记历史，限频才算数
  insert into public.app_sms_log (user_id, phone) values (u.id, v_phone);

  return jsonb_build_object(
    'ok', true,
    'expires_in', 600,
    'left', greatest(0, v_left - 1)
  );
end;
$$;

-- ------------------------------------------------------------
-- 四、校验验证码并绑定手机号
-- ------------------------------------------------------------
create or replace function public.api_sms_verify(p_token text, p_phone text, p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u       public.app_users;
  v_phone text;
  v_code  text;
  c       public.app_sms_codes;
  v_tries int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v_phone := trim(coalesce(p_phone, ''));
  if v_phone !~ '^1[3-9][0-9]{9}$' then
    return jsonb_build_object('ok', false, 'error', '手机号格式不对，请输入 11 位手机号');
  end if;

  v_code := trim(coalesce(p_code, ''));
  if v_code !~ '^[0-9]{4,6}$' then
    return jsonb_build_object('ok', false, 'error', '验证码格式不对，请输入 4~6 位数字');
  end if;

  select * into c from public.app_sms_codes x where x.phone = v_phone;

  -- 没发过 / 已过期 / 错太多次
  if c.phone is null then
    return jsonb_build_object('ok', false, 'error', '验证码已过期，请重新获取');
  end if;
  if c.expires_at is null or c.expires_at <= now() or coalesce(c.tries, 0) >= 5 then
    delete from public.app_sms_codes where phone = v_phone;
    return jsonb_build_object('ok', false, 'error', '验证码已过期，请重新获取');
  end if;

  if c.code_hash is distinct from md5(v_phone || ':' || v_code) then
    update public.app_sms_codes
       set tries = coalesce(tries, 0) + 1
     where phone = v_phone
     returning tries into v_tries;

    if v_tries >= 5 then
      delete from public.app_sms_codes where phone = v_phone;
      return jsonb_build_object('ok', false, 'error', '验证码已过期，请重新获取');
    end if;

    return jsonb_build_object(
      'ok', false,
      'error', '验证码不对，还可以试 ' || (5 - v_tries) || ' 次',
      'tries_left', 5 - v_tries
    );
  end if;

  -- 通过验证前再查一次占用（这 10 分钟里可能被别人绑走）
  if exists (select 1 from public.app_users x
              where x.phone = v_phone and x.id <> u.id) then
    return jsonb_build_object('ok', false, 'error', '这个手机号已经被其他账号绑定了');
  end if;

  update public.app_users set phone = v_phone where id = u.id;
  delete from public.app_sms_codes where phone = v_phone;

  return jsonb_build_object('ok', true, 'phone', v_phone);
end;
$$;

-- ------------------------------------------------------------
-- 五、手机号验证码登录（无需登录，anon 可调）
--   防刷：同手机号 60 秒防抖 + 3 小时最多 3 次；错 5 次废掉验证码
-- ------------------------------------------------------------

-- 给已绑定的手机号发登录验证码
create or replace function public.api_sms_login_send(p_phone text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_phone text;
  u       public.app_users;
  v_tpl   text;
  v_code  text;
  v_hash  text;
  v_q     jsonb;
  v_left  int;
begin
  v_phone := trim(coalesce(p_phone, ''));
  if v_phone !~ '^1[3-9][0-9]{9}$' then
    return jsonb_build_object('ok', false, 'error', '手机号格式不对，请输入 11 位手机号');
  end if;

  select * into u from public.app_users x where x.phone = v_phone limit 1;
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '该手机号还没绑定账号');
  end if;
  if u.status <> 'active' then
    return jsonb_build_object('ok', false, 'error', '账号已被停用，请联系管理员');
  end if;

  -- 限频（60 秒防抖 + 3 小时 3 次）；user_id 用这个号码的主人
  v_q := public._sms_quota(u.id, v_phone);
  if not (v_q ->> 'ok')::boolean then
    return v_q;
  end if;
  v_left := coalesce((v_q ->> 'left')::int, 0);

  -- 通道检查（先检查后生成，没开通道不写码）
  v_tpl := public._sms_template();
  if v_tpl is null then
    return jsonb_build_object(
      'ok', false,
      'error', '短信通道未启用（请管理员在 Supabase 开启 pg_net 并配置模板编码）'
    );
  end if;
  if not public._sms_on() then
    return jsonb_build_object('ok', false, 'error', '短信验证码已被管理员关闭');
  end if;
  if not public._pg_net_ok() then
    return jsonb_build_object(
      'ok', false,
      'error', '短信通道未启用（请管理员在 Supabase 开启 pg_net 并配置模板编码）'
    );
  end if;

  v_code := lpad((floor(random() * 1000000))::int::text, 6, '0');
  v_hash := md5(v_phone || ':' || v_code);

  insert into public.app_sms_codes as c (phone, code_hash, expires_at, tries, sent_at)
  values (v_phone, v_hash, now() + interval '10 minutes', 0, now())
  on conflict (phone) do update
    set code_hash  = excluded.code_hash,
        expires_at = excluded.expires_at,
        tries      = 0,
        sent_at    = now();

  begin
    perform public._sms_push('https://push.spug.cc/sms/' || v_tpl,
                             jsonb_build_object('to', v_phone, 'code', v_code));
  exception when others then
    delete from public.app_sms_codes where phone = v_phone;
    return jsonb_build_object('ok', false, 'error', '短信发送失败，请稍后再试');
  end;

  insert into public.app_sms_log (user_id, phone) values (u.id, v_phone);

  return jsonb_build_object(
    'ok', true,
    'expires_in', 600,
    'left', greatest(0, v_left - 1)
  );
end;
$$;

-- 校验登录验证码：通过就发一个 7 天会话
create or replace function public.api_sms_login_verify(p_phone text, p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_phone text;
  v_code  text;
  c       public.app_sms_codes;
  u       public.app_users;
  v_tries int;
  v_tok   text;
begin
  v_phone := trim(coalesce(p_phone, ''));
  if v_phone !~ '^1[3-9][0-9]{9}$' then
    return jsonb_build_object('ok', false, 'error', '手机号格式不对，请输入 11 位手机号');
  end if;

  v_code := trim(coalesce(p_code, ''));
  if v_code !~ '^[0-9]{4,6}$' then
    return jsonb_build_object('ok', false, 'error', '验证码格式不对，请输入 4~6 位数字');
  end if;

  select * into c from public.app_sms_codes x where x.phone = v_phone;

  if c.phone is null then
    return jsonb_build_object('ok', false, 'error', '验证码已过期，请重新获取');
  end if;
  if c.expires_at is null or c.expires_at <= now() or coalesce(c.tries, 0) >= 5 then
    delete from public.app_sms_codes where phone = v_phone;
    return jsonb_build_object('ok', false, 'error', '验证码已过期，请重新获取');
  end if;

  if c.code_hash is distinct from md5(v_phone || ':' || v_code) then
    update public.app_sms_codes
       set tries = coalesce(tries, 0) + 1
     where phone = v_phone
     returning tries into v_tries;

    if v_tries >= 5 then
      delete from public.app_sms_codes where phone = v_phone;
      return jsonb_build_object('ok', false, 'error', '验证码已过期，请重新获取');
    end if;

    return jsonb_build_object(
      'ok', false,
      'error', '验证码不对，还可以试 ' || (5 - v_tries) || ' 次',
      'tries_left', 5 - v_tries
    );
  end if;

  -- 码对了再确认账号还在（可能刚被解绑 / 停用）
  select * into u from public.app_users x where x.phone = v_phone limit 1;
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '该手机号还没绑定账号');
  end if;
  if u.status <> 'active' then
    return jsonb_build_object('ok', false, 'error', '账号已被停用，请联系管理员');
  end if;

  delete from public.app_sms_codes where phone = v_phone;

  delete from public.app_sessions where expires_at < now();

  v_tok := encode(extensions.gen_random_bytes(32), 'hex');
  insert into public.app_sessions (token, user_id, expires_at)
  values (v_tok, u.id, now() + interval '7 days');

  update public.app_users
     set last_login_at    = now(),
         login_count      = login_count + 1,
         login_fail_count = 0,
         locked_until     = null
   where id = u.id;

  -- 会话建立后重新取一遍，保证 last_login_at 等字段是最新的
  select * into u from public.app_users x where x.id = u.id;

  return jsonb_build_object(
    'ok', true,
    'token', v_tok,
    'profile', public._profile_json(u)
  );
end;
$$;

-- ------------------------------------------------------------
-- 六、通道状态 / 管理端
-- ------------------------------------------------------------
create or replace function public.api_sms_status(p_token text)
returns jsonb
language plpgsql
stable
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

  return jsonb_build_object(
    'ok', true,
    'on', public._sms_on(),
    'pg_net', public._pg_net_ok(),
    'template_set', public._sms_template() is not null
  );
end;
$$;

-- 管理端：写 / 清空 Spug 模板编码（空串 = 清除）
create or replace function public.api_admin_set_sms_code(p_token text, p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
  v   text;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v := trim(coalesce(p_code, ''));
  if length(v) > 64 then
    return jsonb_build_object('ok', false, 'error', '模板编码太长了，最多 64 个字符');
  end if;

  insert into public.app_settings (key, value, updated_at)
  values ('spug_sms_code', v, now())
  on conflict (key) do update
    set value = excluded.value,
        updated_at = now();

  return jsonb_build_object('ok', true, 'template_set', v <> '');
end;
$$;

-- 管理端：通道状态
create or replace function public.api_admin_sms_info(p_token text)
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
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  return jsonb_build_object(
    'ok', true,
    'on', public._sms_on(),
    'pg_net', public._pg_net_ok(),
    'template_set', public._sms_template() is not null
  );
end;
$$;

-- ------------------------------------------------------------
-- 七、管理端保存设置：在 v39 白名单上多认 spug_sms_code / sms_on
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
               'status_search', 'status_class', 'status_forum', 'status_rank',
               'status_more', 'status_member', 'banned_words',
               'spug_sms_code', 'sms_on') then
    return jsonb_build_object('ok', false, 'error', '不认识的设置项：' || k);
  end if;

  if k = 'status_member' then
    if v not in ('run', 'down', 'hidden') then
      return jsonb_build_object('ok', false, 'error', '会员页状态只能是 run / down / hidden');
    end if;
  elsif k like 'status_%' or k = 'platform_status' then
    if v not in ('run', 'update', 'down') then
      return jsonb_build_object('ok', false, 'error', '状态只能是 run / update / down');
    end if;
  elsif k = 'banned_words' then
    -- 屏蔽词允许换行 / 逗号分隔，留足空间但别无限长
    if length(v) > 20000 then
      return jsonb_build_object('ok', false, 'error', '屏蔽词太长了，最多 20000 字');
    end if;
  elsif k = 'spug_sms_code' then
    v := trim(v);
    if length(v) > 64 then
      return jsonb_build_object('ok', false, 'error', '模板编码太长了，最多 64 个字符');
    end if;
  elsif k = 'sms_on' then
    if v not in ('1', '0') then
      return jsonb_build_object('ok', false, 'error', '短信开关只能是 1 或 0');
    end if;
  end if;

  insert into public.app_settings (key, value)
  values (k, v)
  on conflict (key) do update set value = excluded.value;

  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 八、权限（照旧：api_* 给 anon / authenticated，内部函数和表都不给）
-- ------------------------------------------------------------
do $$
declare
  f text;
begin
  foreach f in array array[
    'api_sms_send(text,text)',
    'api_sms_verify(text,text,text)',
    'api_sms_status(text)',
    'api_sms_login_send(text)',
    'api_sms_login_verify(text,text)',
    'api_admin_set_sms_code(text,text)',
    'api_admin_sms_info(text)',
    'api_admin_save_setting(text,text,text)'
  ] loop
    execute format('revoke all on function public.%s from public', f);
    execute format('grant execute on function public.%s to anon, authenticated', f);
  end loop;
end $$;

select '✅ v43 短信验证码 已就绪（Spug 模板编码走设置表 / 60 秒防抖 / 3 小时 3 次 / 不返回验证码明文）' as result;


-- ==================== [0044] v44_多账号与密码.sql ====================

-- ============================================================
-- v44：多账号与密码
-- ------------------------------------------------------------
-- 1) 一个手机号最多绑 10 个账号
--      · 原来「号码已被其他账号绑定」的唯一限制改成：
--        该号码已绑定的不同账号数 < 10 才允许
--      · 本人改号 / 重绑（号码没变）不占新名额
--      · 覆盖：api_set_phone / api_sms_send / api_sms_verify /
--              api_admin_set_phone（发码阶段也一起放宽，否则第 2 个
--              账号永远走不到校验绑定那一步）
-- 2) 手机号登录：多账号先选账号
--      · api_sms_login_send      号码下有 ≥1 个 active 账号就能发码
--      · api_sms_login_verify    1 个账号 → 直接发 7 天会话
--                                ≥2 个账号 → 返回 need_choose + ticket
--      · app_sms_tickets         一次性选择票据（5 分钟、最多试 5 次）
--      · api_sms_login_choose    用 ticket + user_id 换 7 天会话
-- 3) 密码 1 个月只能改一次 + 新密码通知管理端
--      · app_users.password_changed_at
--      · api_change_password     冷却 1 个月；成功后把新密码写进
--                                app_admin_notes（管理端可见）
--      · api_admin_notes / api_admin_notes_clear  管理端查看 / 删除
--      · _profile_json           增加 password_changed_at（YYYY-MM-DD）
-- ------------------------------------------------------------
-- app_sms_log.user_id 本来就是可空（v43：user_id uuid），这里不用改；
-- 登录发码时仍取该号码第一个 active 账号的 id 写日志，限频按账号 + 号码双查。
-- ------------------------------------------------------------
-- 全部可重复执行（create table if not exists / add column if not exists /
-- create or replace）；函数统一 security definer + 固定 search_path；
-- 权限照旧：api_* 给 anon / authenticated，内部函数和表不给。
-- ============================================================

-- ------------------------------------------------------------
-- 〇、数据表 / 字段
-- ------------------------------------------------------------

-- 密码最后修改时间（1 个月冷却用）
alter table public.app_users add column if not exists password_changed_at timestamptz;

-- 多账号登录的一次性选择票据
create table if not exists public.app_sms_tickets (
  ticket     text        primary key,
  phone      text        not null,
  expires_at timestamptz not null,
  tries      int         not null default 0,
  created_at timestamptz not null default now()
);
create index if not exists app_sms_tickets_phone_idx   on public.app_sms_tickets (phone);
create index if not exists app_sms_tickets_expires_idx on public.app_sms_tickets (expires_at);

-- 管理端通知（目前只有「密码修改通知」，以后可以放别的 kind）
create table if not exists public.app_admin_notes (
  id         bigserial   primary key,
  kind       text        default 'password',
  user_id    uuid,
  title      text,
  content    text,
  created_at timestamptz default now()
);
create index if not exists app_admin_notes_created_idx on public.app_admin_notes (created_at desc);

alter table public.app_sms_tickets enable row level security;
alter table public.app_admin_notes enable row level security;
revoke all on public.app_sms_tickets from anon, authenticated;
revoke all on public.app_admin_notes from anon, authenticated;

-- ------------------------------------------------------------
-- 一、内部小工具：某号码绑了多少个「其他」账号
--     p_exclude = 本人 / 目标账号；重绑同一个号码时不算新名额
-- ------------------------------------------------------------
create or replace function public._phone_bound_count(p_phone text, p_exclude uuid)
returns int
language sql
stable
security definer
set search_path = public, extensions
as $$
  select count(*)::int
    from public.app_users x
   where x.phone = coalesce(p_phone, '')
     and (p_exclude is null or x.id <> p_exclude);
$$;

revoke all on function public._phone_bound_count(text, uuid) from public, anon, authenticated;

-- ------------------------------------------------------------
-- 二、自己绑定 / 解绑手机号（保留 v42 逻辑，只放宽号码占用）
--     空串 = 解绑；否则必须是 1[3-9] 开头的 11 位；
--     号码已被 10 个不同账号绑定时拒绝；本人重绑不占新名额。
-- ------------------------------------------------------------
create or replace function public.api_set_phone(p_token text, p_phone text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  v text;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v := trim(coalesce(p_phone, ''));

  if v <> '' then
    if v !~ '^1[3-9][0-9]{9}$' then
      return jsonb_build_object('ok', false, 'error', '手机号格式不对，请输入 11 位手机号');
    end if;

    -- 本人已经绑着这个号码时，count 排除本人，重绑不占新名额
    if public._phone_bound_count(v, u.id) >= 10 then
      return jsonb_build_object('ok', false, 'error', '这个手机号暂时不能绑定更多账号，请联系管理员');
    end if;
  end if;

  update public.app_users set phone = v where id = u.id;

  return jsonb_build_object('ok', true, 'phone', v);
end;
$$;

-- ------------------------------------------------------------
-- 三、管理端代绑 / 改号（保留 v42 逻辑，只放宽号码占用）
-- ------------------------------------------------------------
create or replace function public.api_admin_set_phone(
  p_token   text,
  p_user_id uuid,
  p_phone   text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
  tgt public.app_users;
  v   text;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if p_user_id is null then
    return jsonb_build_object('ok', false, 'error', '请选择要修改的账号');
  end if;

  select * into tgt from public.app_users where id = p_user_id;
  if tgt.id is null then
    return jsonb_build_object('ok', false, 'error', '找不到这个账号');
  end if;

  v := trim(coalesce(p_phone, ''));

  if v <> '' then
    if v !~ '^1[3-9][0-9]{9}$' then
      return jsonb_build_object('ok', false, 'error', '手机号格式不对，请输入 11 位手机号');
    end if;

    -- 目标账号本来就绑着这个号码时不算新名额
    if public._phone_bound_count(v, tgt.id) >= 10 then
      return jsonb_build_object('ok', false, 'error', '这个手机号暂时不能绑定更多账号，请联系管理员');
    end if;
  end if;

  update public.app_users set phone = v where id = tgt.id;

  return jsonb_build_object('ok', true, 'phone', v);
end;
$$;

-- ------------------------------------------------------------
-- 四、发验证码（绑定用，登录后）
--     保留 v43 全部逻辑：格式 → 号码余量（改成 <10 个账号）→ 限频 →
--     通道检查 → 生成落库 → 推送 → 记发送历史。
--     发码阶段也放宽，否则已绑 1 个账号的号码没法再绑第 2 个。
-- ------------------------------------------------------------
create or replace function public.api_sms_send(p_token text, p_phone text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u       public.app_users;
  v_phone text;
  v_tpl   text;
  v_code  text;
  v_hash  text;
  v_q     jsonb;
  v_url   text;
  v_body  jsonb;
  v_left  int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v_phone := trim(coalesce(p_phone, ''));
  if v_phone !~ '^1[3-9][0-9]{9}$' then
    return jsonb_build_object('ok', false, 'error', '手机号格式不对，请输入 11 位手机号');
  end if;

  -- 号码已经被 10 个其他账号绑满：连验证码都不发
  if public._phone_bound_count(v_phone, u.id) >= 10 then
    return jsonb_build_object('ok', false, 'error', '这个手机号暂时不能绑定更多账号，请联系管理员');
  end if;

  -- 限频（60 秒防抖 + 3 小时 3 次）
  v_q := public._sms_quota(u.id, v_phone);
  if not (v_q ->> 'ok')::boolean then
    return v_q;
  end if;
  v_left := coalesce((v_q ->> 'left')::int, 0);

  -- 通道检查：没配模板 / 没开 pg_net / 被总开关关掉 → 不生成、不落库
  v_tpl := public._sms_template();
  if v_tpl is null then
    return jsonb_build_object(
      'ok', false,
      'error', '短信通道未启用（请管理员在 Supabase 开启 pg_net 并配置模板编码）'
    );
  end if;
  if not public._sms_on() then
    return jsonb_build_object('ok', false, 'error', '短信验证码已被管理员关闭');
  end if;
  if not public._pg_net_ok() then
    return jsonb_build_object(
      'ok', false,
      'error', '短信通道未启用（请管理员在 Supabase 开启 pg_net 并配置模板编码）'
    );
  end if;

  -- 6 位数字验证码（不返回给前端）
  v_code := lpad((floor(random() * 1000000))::int::text, 6, '0');
  v_hash := md5(v_phone || ':' || v_code);

  insert into public.app_sms_codes as c (phone, code_hash, expires_at, tries, sent_at)
  values (v_phone, v_hash, now() + interval '10 minutes', 0, now())
  on conflict (phone) do update
    set code_hash  = excluded.code_hash,
        expires_at = excluded.expires_at,
        tries      = 0,
        sent_at    = now();

  v_url  := 'https://push.spug.cc/sms/' || v_tpl;
  v_body := jsonb_build_object('to', v_phone, 'code', v_code);

  begin
    perform public._sms_push(v_url, v_body);
  exception when others then
    delete from public.app_sms_codes where phone = v_phone;
    return jsonb_build_object('ok', false, 'error', '短信发送失败，请稍后再试');
  end;

  insert into public.app_sms_log (user_id, phone) values (u.id, v_phone);

  return jsonb_build_object(
    'ok', true,
    'expires_in', 600,
    'left', greatest(0, v_left - 1)
  );
end;
$$;

-- ------------------------------------------------------------
-- 五、校验验证码并绑定手机号（保留 v43 逻辑，只放宽号码占用）
-- ------------------------------------------------------------
create or replace function public.api_sms_verify(p_token text, p_phone text, p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u       public.app_users;
  v_phone text;
  v_code  text;
  c       public.app_sms_codes;
  v_tries int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v_phone := trim(coalesce(p_phone, ''));
  if v_phone !~ '^1[3-9][0-9]{9}$' then
    return jsonb_build_object('ok', false, 'error', '手机号格式不对，请输入 11 位手机号');
  end if;

  v_code := trim(coalesce(p_code, ''));
  if v_code !~ '^[0-9]{4,6}$' then
    return jsonb_build_object('ok', false, 'error', '验证码格式不对，请输入 4~6 位数字');
  end if;

  select * into c from public.app_sms_codes x where x.phone = v_phone;

  -- 没发过 / 已过期 / 错太多次
  if c.phone is null then
    return jsonb_build_object('ok', false, 'error', '验证码已过期，请重新获取');
  end if;
  if c.expires_at is null or c.expires_at <= now() or coalesce(c.tries, 0) >= 5 then
    delete from public.app_sms_codes where phone = v_phone;
    return jsonb_build_object('ok', false, 'error', '验证码已过期，请重新获取');
  end if;

  if c.code_hash is distinct from md5(v_phone || ':' || v_code) then
    update public.app_sms_codes
       set tries = coalesce(tries, 0) + 1
     where phone = v_phone
     returning tries into v_tries;

    if v_tries >= 5 then
      delete from public.app_sms_codes where phone = v_phone;
      return jsonb_build_object('ok', false, 'error', '验证码已过期，请重新获取');
    end if;

    return jsonb_build_object(
      'ok', false,
      'error', '验证码不对，还可以试 ' || (5 - v_tries) || ' 次',
      'tries_left', 5 - v_tries
    );
  end if;

  -- 通过验证前再查一次（这 10 分钟里号码可能被绑满 10 个账号）
  if public._phone_bound_count(v_phone, u.id) >= 10 then
    return jsonb_build_object('ok', false, 'error', '这个手机号暂时不能绑定更多账号，请联系管理员');
  end if;

  update public.app_users set phone = v_phone where id = u.id;
  delete from public.app_sms_codes where phone = v_phone;

  return jsonb_build_object('ok', true, 'phone', v_phone);
end;
$$;

-- ------------------------------------------------------------
-- 六、手机号验证码登录（无需登录，anon 可调）
-- ------------------------------------------------------------

-- 给已绑定的手机号发登录验证码
-- 号码下只要还有 ≥1 个 active 账号就能发；限频照 v43（60 秒防抖 + 3 小时 3 次）
create or replace function public.api_sms_login_send(p_phone text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_phone text;
  u       public.app_users;
  v_tpl   text;
  v_code  text;
  v_hash  text;
  v_q     jsonb;
  v_left  int;
begin
  v_phone := trim(coalesce(p_phone, ''));
  if v_phone !~ '^1[3-9][0-9]{9}$' then
    return jsonb_build_object('ok', false, 'error', '手机号格式不对，请输入 11 位手机号');
  end if;

  -- 同一号码可能绑了多个账号：取第一个 active 账号作为日志 / 限频主体
  select * into u
    from public.app_users x
   where x.phone = v_phone and x.status = 'active'
   order by x.created_at, x.username
   limit 1;

  if u.id is null then
    if exists (select 1 from public.app_users x where x.phone = v_phone) then
      return jsonb_build_object('ok', false, 'error', '账号已被停用，请联系管理员');
    end if;
    return jsonb_build_object('ok', false, 'error', '该手机号还没绑定账号');
  end if;

  -- 限频（60 秒防抖 + 3 小时 3 次）；user_id 用该号码第一个 active 账号
  v_q := public._sms_quota(u.id, v_phone);
  if not (v_q ->> 'ok')::boolean then
    return v_q;
  end if;
  v_left := coalesce((v_q ->> 'left')::int, 0);

  -- 通道检查（先检查后生成，没开通道不写码）
  v_tpl := public._sms_template();
  if v_tpl is null then
    return jsonb_build_object(
      'ok', false,
      'error', '短信通道未启用（请管理员在 Supabase 开启 pg_net 并配置模板编码）'
    );
  end if;
  if not public._sms_on() then
    return jsonb_build_object('ok', false, 'error', '短信验证码已被管理员关闭');
  end if;
  if not public._pg_net_ok() then
    return jsonb_build_object(
      'ok', false,
      'error', '短信通道未启用（请管理员在 Supabase 开启 pg_net 并配置模板编码）'
    );
  end if;

  v_code := lpad((floor(random() * 1000000))::int::text, 6, '0');
  v_hash := md5(v_phone || ':' || v_code);

  insert into public.app_sms_codes as c (phone, code_hash, expires_at, tries, sent_at)
  values (v_phone, v_hash, now() + interval '10 minutes', 0, now())
  on conflict (phone) do update
    set code_hash  = excluded.code_hash,
        expires_at = excluded.expires_at,
        tries      = 0,
        sent_at    = now();

  begin
    perform public._sms_push('https://push.spug.cc/sms/' || v_tpl,
                             jsonb_build_object('to', v_phone, 'code', v_code));
  exception when others then
    delete from public.app_sms_codes where phone = v_phone;
    return jsonb_build_object('ok', false, 'error', '短信发送失败，请稍后再试');
  end;

  insert into public.app_sms_log (user_id, phone) values (u.id, v_phone);

  return jsonb_build_object(
    'ok', true,
    'expires_in', 600,
    'left', greatest(0, v_left - 1)
  );
end;
$$;

-- 校验登录验证码：
--   1 个 active 账号 → 和 v43 一样直接建 7 天会话；
--   ≥2 个           → 不建会话，发一次性 ticket 让前端选账号。
create or replace function public.api_sms_login_verify(p_phone text, p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_phone    text;
  v_code     text;
  c          public.app_sms_codes;
  u          public.app_users;
  v_tries    int;
  v_tok      text;
  v_cnt      int;
  v_accounts jsonb;
  v_ticket   text;
begin
  v_phone := trim(coalesce(p_phone, ''));
  if v_phone !~ '^1[3-9][0-9]{9}$' then
    return jsonb_build_object('ok', false, 'error', '手机号格式不对，请输入 11 位手机号');
  end if;

  v_code := trim(coalesce(p_code, ''));
  if v_code !~ '^[0-9]{4,6}$' then
    return jsonb_build_object('ok', false, 'error', '验证码格式不对，请输入 4~6 位数字');
  end if;

  select * into c from public.app_sms_codes x where x.phone = v_phone;

  if c.phone is null then
    return jsonb_build_object('ok', false, 'error', '验证码已过期，请重新获取');
  end if;
  if c.expires_at is null or c.expires_at <= now() or coalesce(c.tries, 0) >= 5 then
    delete from public.app_sms_codes where phone = v_phone;
    return jsonb_build_object('ok', false, 'error', '验证码已过期，请重新获取');
  end if;

  if c.code_hash is distinct from md5(v_phone || ':' || v_code) then
    update public.app_sms_codes
       set tries = coalesce(tries, 0) + 1
     where phone = v_phone
     returning tries into v_tries;

    if v_tries >= 5 then
      delete from public.app_sms_codes where phone = v_phone;
      return jsonb_build_object('ok', false, 'error', '验证码已过期，请重新获取');
    end if;

    return jsonb_build_object(
      'ok', false,
      'error', '验证码不对，还可以试 ' || (5 - v_tries) || ' 次',
      'tries_left', 5 - v_tries
    );
  end if;

  -- 码对了：查这个号码下所有 active 账号（按注册时间稳定排序）
  select count(*)::int,
         coalesce(jsonb_agg(jsonb_build_object(
           'id',       x.id,
           'name',     coalesce(x.display_name, x.username),
           'username', x.username
         ) order by x.created_at, x.username), '[]'::jsonb)
    into v_cnt, v_accounts
    from public.app_users x
   where x.phone = v_phone
     and x.status = 'active';

  if v_cnt = 0 then
    if exists (select 1 from public.app_users x where x.phone = v_phone) then
      return jsonb_build_object('ok', false, 'error', '账号已被停用，请联系管理员');
    end if;
    return jsonb_build_object('ok', false, 'error', '该手机号还没绑定账号');
  end if;

  -- 验证码一次性：通过就删掉
  delete from public.app_sms_codes where phone = v_phone;

  -- 只有一个账号：照 v43 直接建会话
  if v_cnt = 1 then
    select * into u
      from public.app_users x
     where x.phone = v_phone and x.status = 'active'
     order by x.created_at, x.username
     limit 1;

    delete from public.app_sessions where expires_at < now();

    v_tok := encode(extensions.gen_random_bytes(32), 'hex');
    insert into public.app_sessions (token, user_id, expires_at)
    values (v_tok, u.id, now() + interval '7 days');

    update public.app_users
       set last_login_at    = now(),
           login_count      = login_count + 1,
           login_fail_count = 0,
           locked_until     = null
     where id = u.id;

    select * into u from public.app_users x where x.id = u.id;

    return jsonb_build_object(
      'ok', true,
      'token', v_tok,
      'profile', public._profile_json(u)
    );
  end if;

  -- 多个账号：发一次性 ticket（32 位十六进制，5 分钟有效）
  delete from public.app_sms_tickets where expires_at <= now();

  v_ticket := encode(extensions.gen_random_bytes(16), 'hex');

  insert into public.app_sms_tickets (ticket, phone, expires_at, tries)
  values (v_ticket, v_phone, now() + interval '5 minutes', 0);

  return jsonb_build_object(
    'ok', true,
    'need_choose', true,
    'accounts', v_accounts,
    'ticket', v_ticket,
    'expires_in', 300
  );
end;
$$;

-- 多账号时用 ticket + 账号 id 换 7 天会话
create or replace function public.api_sms_login_choose(p_ticket text, p_user_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_ticket text;
  t        public.app_sms_tickets;
  u        public.app_users;
  v_tries  int;
  v_tok    text;
begin
  v_ticket := trim(coalesce(p_ticket, ''));

  select * into t from public.app_sms_tickets x where x.ticket = v_ticket;

  if t.ticket is null then
    return jsonb_build_object('ok', false, 'error', '选择已过期，请重新获取验证码');
  end if;

  if t.expires_at is null or t.expires_at <= now() or coalesce(t.tries, 0) >= 5 then
    delete from public.app_sms_tickets where ticket = t.ticket;
    return jsonb_build_object('ok', false, 'error', '选择已过期，请重新获取验证码');
  end if;

  -- 账号必须还在这个号码名下且可用
  select * into u
    from public.app_users x
   where x.id = p_user_id
     and x.phone = t.phone
     and x.status = 'active';

  if u.id is null then
    update public.app_sms_tickets
       set tries = coalesce(tries, 0) + 1
     where ticket = t.ticket
     returning tries into v_tries;

    if v_tries >= 5 then
      delete from public.app_sms_tickets where ticket = t.ticket;
    end if;

    return jsonb_build_object('ok', false, 'error', '这个账号不能这样登录');
  end if;

  -- 一次性：选成功就删票
  delete from public.app_sms_tickets where ticket = t.ticket;

  delete from public.app_sessions where expires_at < now();

  v_tok := encode(extensions.gen_random_bytes(32), 'hex');
  insert into public.app_sessions (token, user_id, expires_at)
  values (v_tok, u.id, now() + interval '7 days');

  update public.app_users
     set last_login_at    = now(),
         login_count      = login_count + 1,
         login_fail_count = 0,
         locked_until     = null
   where id = u.id;

  -- 会话建立后重新取一遍，保证 last_login_at 等字段是最新的
  select * into u from public.app_users x where x.id = u.id;

  return jsonb_build_object(
    'ok', true,
    'token', v_tok,
    'profile', public._profile_json(u)
  );
end;
$$;

-- ------------------------------------------------------------
-- 七、修改密码：1 个月只能改一次 + 新密码通知管理端
--     保留旧校验：登录、当前密码、新密码至少 6 位、改完踢掉其他设备。
-- ------------------------------------------------------------
create or replace function public.api_change_password(p_token text, p_old_password text, p_new_password text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u       public.app_users;
  v_at    timestamptz;
  v_next  timestamptz;
  v_title text := '密码修改通知';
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

  -- 1 个月冷却（从上次成功改密算）
  if u.password_changed_at is not null
     and u.password_changed_at + interval '1 month' > now() then
    return jsonb_build_object(
      'ok', false,
      'error', '密码 1 个月只能改一次，下次可改时间：'
               || to_char((u.password_changed_at + interval '1 month')
                          at time zone 'Asia/Shanghai', 'YYYY-MM-DD')
    );
  end if;

  update public.app_users
     set password_hash      = extensions.crypt(p_new_password, extensions.gen_salt('bf', 10)),
         password_changed_at = now()
   where id = u.id
  returning password_changed_at into v_at;

  v_next := v_at + interval '1 month';

  -- 管理端通知：按需求写入新密码明文（管理端可见）
  insert into public.app_admin_notes (kind, user_id, title, content)
  values (
    'password',
    u.id,
    v_title,
    '账号 ' || coalesce(u.display_name, u.username) || '(' || u.username || ') 修改了密码，新密码：'
      || p_new_password || '，时间：'
      || to_char(now() at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
  );

  -- 改密后让其他设备上的会话失效，但保留当前这一个（照旧）
  delete from public.app_sessions
   where user_id = u.id and token <> p_token;

  return jsonb_build_object('ok', true, 'next_at', v_next);
end;
$$;

-- ------------------------------------------------------------
-- 八、管理端通知：列表 / 删除
-- ------------------------------------------------------------
create or replace function public.api_admin_notes(p_token text)
returns jsonb
language plpgsql
stable
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  items jsonb;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id',      t.id,
           'kind',    t.kind,
           'title',   t.title,
           'content', t.content,
           'at',      to_char(t.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
         ) order by t.created_at desc, t.id desc), '[]'::jsonb)
    into items
    from (
      select n.id, n.kind, n.title, n.content, n.created_at
        from public.app_admin_notes n
       order by n.created_at desc, n.id desc
       limit 100
    ) t;

  return jsonb_build_object('ok', true, 'items', items);
end;
$$;

create or replace function public.api_admin_notes_clear(p_token text, p_id bigint)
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

  delete from public.app_admin_notes where id = p_id;
  if not found then
    return jsonb_build_object('ok', false, 'error', '这条通知已经不存在了');
  end if;

  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 九、登录资料：照 v42 完整复制，末尾加 password_changed_at
-- ------------------------------------------------------------
create or replace function public._profile_json(u public.app_users)
returns jsonb
language sql
stable
as $$
  select jsonb_build_object(
    'id',            u.id,
    'username',      u.username,
    'role',          case when u.role = 'vip'
                            and u.vip_until is not null
                            and u.vip_until <= now() then 'user' else u.role end,
    'display_name',  u.display_name,
    'class_name',    u.class_name,
    'student_no',    u.student_no,
    'phone',         coalesce(u.phone, ''),
    'status',        u.status,
    'last_login_at', u.last_login_at,
    'avatar_url',    coalesce(u.avatar_url, ''),
    'avatar_set_at', u.avatar_set_at,
    'last_seen',     u.last_seen,
    'bg_url',        coalesce(u.bg_url, ''),
    'theme',         u.theme,
    'snow_bg',       u.snow_bg,
    'vip_until',     case when u.vip_until is null then null
                          else to_char(u.vip_until at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI') end,
    'member_plan_id',   case when u.role = 'vip'
                              and (u.vip_until is null or u.vip_until > now())
                             then u.member_plan_id else null end,
    'member_plan_name', case when u.role = 'vip'
                              and (u.vip_until is null or u.vip_until > now())
                             then (select p.name from public.app_member_plans p where p.id = u.member_plan_id)
                             else null end,
    'glass_nav',        case when u.role = 'vip'
                              and (u.vip_until is null or u.vip_until > now())
                             then coalesce((select p.glass_nav from public.app_member_plans p where p.id = u.member_plan_id), false)
                             else false end,
    'can_view_homework', case when u.role = 'vip'
                               and (u.vip_until is null or u.vip_until > now())
                              then coalesce((select p.can_view_homework from public.app_member_plans p where p.id = u.member_plan_id), false)
                              else false end,
    'black_orange',      case when u.role = 'vip'
                               and (u.vip_until is null or u.vip_until > now())
                              then coalesce((select p.black_orange from public.app_member_plans p where p.id = u.member_plan_id), false)
                              else false end,
    'gender',        u.gender,
    'gender_set_at', u.gender_set_at,
    'birth_year',    u.birth_year,
    'birth_month',   u.birth_month,
    'birth_day',     u.birth_day,
    'birthday_set_at', u.birthday_set_at,
    'bio',           u.bio,
    'bio_set_at',    u.bio_set_at,
    'ad_free_login', u.ad_free_login,
    'ad_free_grid',  u.ad_free_grid,
    'password_changed_at', case when u.password_changed_at is null then null
                                else to_char(u.password_changed_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD') end
  );
$$;

revoke all on function public._profile_json(public.app_users) from public, anon, authenticated;

-- ------------------------------------------------------------
-- 十、权限（照旧）
-- ------------------------------------------------------------
do $$
declare
  f text;
begin
  foreach f in array array[
    'api_set_phone(text,text)',
    'api_admin_set_phone(text,uuid,text)',
    'api_sms_send(text,text)',
    'api_sms_verify(text,text,text)',
    'api_sms_login_send(text)',
    'api_sms_login_verify(text,text)',
    'api_sms_login_choose(text,uuid)',
    'api_change_password(text,text,text)',
    'api_admin_notes(text)',
    'api_admin_notes_clear(text,bigint)'
  ] loop
    execute format('revoke all on function public.%s from public', f);
    execute format('grant execute on function public.%s to anon, authenticated', f);
  end loop;
end $$;

select '✅ v44 多账号与密码 已就绪（手机号最多绑 10 个账号 / 多账号登录选账号 / 密码 1 个月一次并通知管理端）' as result;



-- ==================== [0045] v45_排行榜扩展.sql ====================

-- ============================================================
-- v45：排行榜扩展（生日榜 / 加入时间榜）
-- ------------------------------------------------------------
-- 只改一个函数：public.api_extra_ranks(p_token text)
--   · gems    —— 宝石榜前 20，字段与排序完全不变
--   · checkin —— 签到榜前 20，字段与排序完全不变
--   · birthday —— 【新】填了生日的 active 用户，按年龄从大到小
--        { uid, name, birth: 'YYYY-MM-DD', age: int }
--        · 生日三列（birth_year / birth_month / birth_day）都非空才进榜
--        · 排序：birth_year 小的在前，同年比月，同月比日（不返回名次）
--        · age = 今天（Asia/Shanghai）减去生日得到的整岁：
--            没到今年的生日就少算 1 岁（生日当天算已满）
--   · joined —— 【新】所有 active 用户按 created_at 升序（加入早的在前）
--        { uid, name, joined_at: 'YYYY-MM-DD', rank: int }
--        · 取前 50，rank 从 1 开始连续编号
--        · joined_at 用 Asia/Shanghai 时区取日期
-- 返回结构：
--   { ok: true, gems: [...], checkin: [...], birthday: [...], joined: [...] }
-- 权限 / grant 不变（仍然 revoke all from public，再 grant 给 anon / authenticated）。
-- 全部可重复执行（create or replace）。
-- ============================================================

create or replace function public.api_extra_ranks(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u        public.app_users;
  v_today  date;
  gems     jsonb;
  chk      jsonb;
  bday     jsonb;
  joined   jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  -- 今天（按站内统一时区），年龄和加入时间都以它为准
  v_today := (now() at time zone 'Asia/Shanghai')::date;

  -- ------------------------------------------------------------
  -- 1) 宝石榜（原样保留：字段、排序、前 20 都不动）
  -- ------------------------------------------------------------
  select coalesce(jsonb_agg(jsonb_build_object(
           'uid', t.id,
           'name', t.nm,
           'gems', t.gems
         ) order by t.gems desc, t.nm), '[]'::jsonb)
    into gems
    from (
      select a.id,
             coalesce(a.display_name, a.username) as nm,
             coalesce(a.gems, 0) as gems
        from public.app_users a
       where a.status = 'active'
       order by coalesce(a.gems, 0) desc, nm
       limit 20
    ) t;

  -- ------------------------------------------------------------
  -- 2) 签到榜（原样保留）
  -- ------------------------------------------------------------
  select coalesce(jsonb_agg(jsonb_build_object(
           'uid', t.id,
           'name', t.nm,
           'streak', t.streak,
           'best', t.best
         ) order by t.streak desc, t.best desc, t.nm), '[]'::jsonb)
    into chk
    from (
      select a.id,
             coalesce(a.display_name, a.username) as nm,
             coalesce(a.ci_streak, 0) as streak,
             coalesce(a.ci_best, 0) as best
        from public.app_users a
       where a.status = 'active'
       order by coalesce(a.ci_streak, 0) desc, coalesce(a.ci_best, 0) desc, nm
       limit 20
    ) t;

  -- ------------------------------------------------------------
  -- 3) 生日榜：填了生日的 active 用户，年龄大的在前
  --    age 的算法（整岁，不用 make_date，脏数据也不会炸）：
  --      今年 - 出生年，若「今天(月,日)」还没到「生日(月,日)」再减 1
  -- ------------------------------------------------------------
  select coalesce(jsonb_agg(jsonb_build_object(
           'uid',  t.id,
           'name', t.nm,
           'birth', t.birth,
           'age',  t.age
         ) order by t.y0 asc, t.m0 asc, t.d0 asc), '[]'::jsonb)
    into bday
    from (
      select a.id,
             coalesce(a.display_name, a.username) as nm,
             lpad(a.birth_year::text,  4, '0') || '-' ||
             lpad(a.birth_month::text, 2, '0') || '-' ||
             lpad(a.birth_day::text,   2, '0') as birth,
             (extract(year from v_today)::int - a.birth_year
                - case when (extract(month from v_today)::int,
                             extract(day   from v_today)::int) <
                            (a.birth_month, a.birth_day)
                       then 1 else 0 end) as age,
             a.birth_year  as y0,
             a.birth_month as m0,
             a.birth_day   as d0
        from public.app_users a
       where a.status = 'active'
         and a.birth_year  is not null
         and a.birth_month is not null
         and a.birth_day   is not null
    ) t;

  -- ------------------------------------------------------------
  -- 4) 加入时间榜：active 用户按 created_at 升序，前 50，rank 连续
  -- ------------------------------------------------------------
  select coalesce(jsonb_agg(jsonb_build_object(
           'uid',       t.id,
           'name',      t.nm,
           'joined_at', t.joined_at,
           'rank',      t.rk
         ) order by t.rk), '[]'::jsonb)
    into joined
    from (
      select x.id,
             x.nm,
             x.joined_at,
             x.rk
        from (
          select b.id,
                 b.nm,
                 b.joined_at,
                 row_number() over (order by b.created_at asc, b.nm asc, b.id asc) as rk
            from (
              select a.id,
                     coalesce(a.display_name, a.username) as nm,
                     a.created_at,
                     to_char(a.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD') as joined_at
                from public.app_users a
               where a.status = 'active'
            ) b
        ) x
       order by x.rk
       limit 50
    ) t;

  return jsonb_build_object(
    'ok', true,
    'gems', gems,
    'checkin', chk,
    'birthday', bday,
    'joined', joined
  );
end;
$$;

-- ------------------------------------------------------------
-- 权限（跟 v41 一样，不变）
-- ------------------------------------------------------------
do $$
declare
  f text;
begin
  foreach f in array array[
    'api_extra_ranks(text)'
  ] loop
    execute format('revoke all on function public.%s from public', f);
    execute format('grant execute on function public.%s to anon, authenticated', f);
  end loop;
end $$;

select '✅ v45 排行榜扩展 已就绪（api_extra_ranks 新增生日榜 / 加入时间榜，宝石榜与签到榜不变）' as result;


-- ==================== [0046] v46_资料头像.sql ====================

-- ============================================================
-- v46：个人主页补头像 / 背景图 / 上次上线
-- 用法：在 v45 之后整段粘贴 → Run。可重复执行。
--
-- 背景：
--   v40 给 app_users 加了 avatar_url / last_seen，v42 又加了 bg_url，
--   但只把这三个字段塞进了 _profile_json（登录资料）和论坛列表；
--   api_user_profile（用户主页）从 v22 起就没再动过，
--   所以别人点进主页拿不到头像，前端只能显示默认头像。
--
-- 本文件：
--   1) 兜底建列（v40 / v42 没跑过也不会挂）
--   2) create or replace api_user_profile：
--      · 返回结构 / 所有旧字段 / 错误文案 / 权限 全部照 v22 原样保留
--      · user 对象里新增 avatar_url / bg_url / last_seen
--      · avatar_url / bg_url 用 coalesce(...,'')，没设置过就是空串
--      · last_seen 格式 YYYY-MM-DD HH24:MI（Asia/Shanghai），从没上线过为 null
-- ============================================================

alter table public.app_users add column if not exists avatar_url text default '';
alter table public.app_users add column if not exists bg_url     text default '';
alter table public.app_users add column if not exists last_seen  timestamptz;

-- ------------------------------------------------------------
-- 用户资料：v22 完整复制，只在 user 里多三个字段
-- ------------------------------------------------------------
create or replace function public.api_user_profile(p_token text, p_user_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  me   public.app_users;
  u    public.app_users;
  ban  public.app_bans;
  mu   timestamptz;
  mr   text;
  found boolean := false;
  muted boolean := false;
  muted_forever boolean := false;
begin
  me := public._session_user(p_token);
  if me.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into u from public.app_users where id = p_user_id;
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '这个人已经不存在了');
  end if;

  delete from public.app_bans where until is not null and until <= now();

  select * into ban from public.app_bans where user_id = u.id;

  select true, m.until, m.reason into found, mu, mr
    from public.app_mutes m where m.user_id = u.id;

  if coalesce(found, false) then
    if mu is null then            -- 永久禁言
      muted := true; muted_forever := true;
    elsif mu > now() then
      muted := true; muted_forever := false;
    end if;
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
      'is_me', u.id = me.id,
      'banned', ban.user_id is not null,
      'banned_forever', ban.user_id is not null and ban.until is null,
      'muted', muted,
      'muted_forever', muted_forever,
      -- ↓ v46 新增：主页头像 / 背景图 / 上次上线
      'avatar_url', coalesce(u.avatar_url, ''),
      'bg_url',     coalesce(u.bg_url, ''),
      'last_seen',  case when u.last_seen is null then null
                         else to_char(u.last_seen at time zone 'Asia/Shanghai',
                                      'YYYY-MM-DD HH24:MI') end
    ),
    'medals', public._medals_of(u.id)
  );
end;
$$;

-- ------------------------------------------------------------
-- 权限：照 v22 原样
-- ------------------------------------------------------------
revoke all on function public.api_user_profile(text, uuid) from public;
grant execute on function public.api_user_profile(text, uuid) to anon, authenticated;

select '✅ v46 个人主页头像 / 背景图 / 上次上线 已就绪' as result;


-- ==================== [0047] v47_跟评上限.sql ====================

-- ============================================================
-- v47：论坛跟评上限改版（个人 30 / 60 + 贴主 3 / 5，取消全帖总数上限）
-- 用法：在 v46 之后整段粘贴 → Run。可重复执行。
--
-- 背景：
--   v15 起的 api_forum_reply 是「每人每帖最多 3 条」（v38 加 +10 宝石，
--   v39 补屏蔽词），这个 3 条对普通用户太紧，也不是产品现在要的口径。
--
-- 本文件只改跟评数量限制，其余一律照旧：
--   1) 普通用户对同一帖子最多 30 条；VIP 最多 60 条
--      VIP 判定：role = 'vip' 或 vip_until > now()
--   2) 贴主在自己帖子下：普通最多 3 条，VIP 最多 5 条（单独计数）
--   3) 两者分开计算，不再有「全帖总共多少条」的上限
--   4) 去掉原来的「每人每帖最多 3 条」
--
-- 保留：登录校验 / 禁言 / 帖子存在 / 字数与空行 / 屏蔽词 / 成功 +10 宝石 /
--       返回 {ok,id,gems,reward} / 函数权限。
-- ============================================================

create or replace function public.api_forum_reply(p_token text, p_post_id uuid, p_body text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u        public.app_users;
  err      text;
  used     int;
  muted    text;
  newid    uuid;
  v_gems   int;
  is_vip   boolean;
  is_owner boolean;
  lim      int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  muted := public._mute_msg(u.id);
  if muted is not null then
    return jsonb_build_object('ok', false, 'error', muted);
  end if;

  if not exists (select 1 from public.app_forum_posts where id = p_post_id) then
    return jsonb_build_object('ok', false, 'error', '这条帖子已经不存在了');
  end if;

  err := public._forum_body_check(p_body, 200, '跟评');
  if err is not null then
    return jsonb_build_object('ok', false, 'error', err);
  end if;

  -- 屏蔽词
  if public._banned_hit(p_body) is not null then
    raise exception '包含违禁词语';
  end if;

  -- VIP：role='vip' 或会员还没到期，两种都算
  is_vip := (u.role = 'vip')
            or (u.vip_until is not null and u.vip_until > now());

  -- 当前用户在这条帖子下已经跟评了几条
  select count(*) into used
    from public.app_forum_replies
   where post_id = p_post_id and user_id = u.id;

  -- 贴主在自己帖子下：普通 3 条 / VIP 5 条（和普通用户的额度分开算）
  select (p.user_id = u.id) into is_owner
    from public.app_forum_posts p
   where p.id = p_post_id;

  if coalesce(is_owner, false) then
    lim := case when is_vip then 5 else 3 end;
    if used >= lim then
      return jsonb_build_object('ok', false, 'error', '贴主自己最多跟评 3 条（VIP 5 条）');
    end if;
  else
    -- 其他人：普通 30 条 / VIP 60 条，各算各的，没有全帖总数上限
    lim := case when is_vip then 60 else 30 end;
    if used >= lim then
      return jsonb_build_object('ok', false, 'error', '跟评太多了（普通最多 30 条，VIP 60 条）');
    end if;
  end if;

  insert into public.app_forum_replies (post_id, user_id, body)
  values (p_post_id, u.id, trim(p_body))
  returning id into newid;

  -- v38：每成功发一条评论 / 回复 +10 宝石（一次调用只加一次）
  update public.app_users
     set gems = coalesce(gems, 0) + 10
   where id = u.id
  returning gems into v_gems;

  return jsonb_build_object('ok', true, 'id', newid, 'gems', v_gems, 'reward', 10);
end;
$$;

revoke all on function public.api_forum_reply(text, uuid, text) from public;
grant execute on function public.api_forum_reply(text, uuid, text) to anon, authenticated;

select '✅ v47 论坛跟评上限（个人 30/60 + 贴主 3/5）已就绪' as result;


-- ==================== [0048] v48_重置资料.sql ====================

-- ============================================================
-- v48：管理端重置某个用户的资料
-- 用法：在 v47 之后整段粘贴 → Run。可重复执行。
--
-- 背景：
--   有同学的生日 / 个性签名 / 头像 / 背景图填错了，本人自己改又要等
--   （签名 30 天、生日 180 天各只能改一次），需要管理员能一键清掉。
--
-- 本文件只加一个函数 api_admin_reset_profile(p_token, p_user_id)：
--   1) admin 校验照 v44：_admin_id(p_token)，不是管理员 / 已停用 / 过期
--      一律返回「登录已过期，请重新登录」
--   2) 只清这七个字段：
--        birth_year / birth_month / birth_day / bio /
--        avatar_url / avatar_set_at / bg_url
--      display_name（用户名）、username（登录名）、password_hash（密码哈希）
--      以及其他所有字段（role / status / gems / phone / class_name …）都不动
--   3) 返回 {ok:true, user_id}；账号不存在返回 {ok:false, error}
--   4) 权限照旧：revoke public，grant 给 anon / authenticated
-- ============================================================

create or replace function public.api_admin_reset_profile(
  p_token   text,
  p_user_id uuid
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

  if p_user_id is null then
    return jsonb_build_object('ok', false, 'error', '请选择要重置资料的用户');
  end if;

  update public.app_users
     set birth_year    = null,
         birth_month   = null,
         birth_day     = null,
         bio           = '',
         avatar_url    = '',
         avatar_set_at = null,
         bg_url        = ''
   where id = p_user_id;

  if not found then
    return jsonb_build_object('ok', false, 'error', '这个账号已经不存在了');
  end if;

  return jsonb_build_object('ok', true, 'user_id', p_user_id);
end;
$$;

revoke all on function public.api_admin_reset_profile(text, uuid) from public;
grant execute on function public.api_admin_reset_profile(text, uuid) to anon, authenticated;

select '✅ v48 管理端重置资料（只清生日 / 签名 / 头像 / 背景）已就绪' as result;


-- ==================== [0049] v49_保护与上线.sql ====================

-- ============================================================
-- v49：忘签到保护涨价到 500 / 重置资料补「性别 + 头像冷却」/ 用户上线通知
-- 用法：在 v48 之后整段粘贴 → Run。可重复执行。
--
-- 本文件三件事：
--   一、api_shop_buy：忘签到保护 200 → 500 宝石
--      其余逻辑（登录校验 / 宝石不够的文案 / 装备数 / 返回值）与 v40 完全一致，
--      只把成本与返回的 cost 改成 500。
--   二、api_admin_reset_profile：在 v48 基础上补两处
--      · gender = ''（性别也一起清掉）
--      · avatar_set_at = null（头像冷却归零，重置后能立刻再改；改完仍按 30 天）
--      生日 / bio / avatar_url / bg_url 照 v48 清空；
--      display_name / username / password_hash / role / gems / phone 等一律不动。
--   三、api_login_notice：登录上线通知
--      同一用户 6 小时内只写一条 kind='login' 的 app_admin_notes：
--        title   = '用户上线'
--        content = '<display_name>(<username>) 在 YYYY-MM-DD HH24:MI 上线了（含免登录自动进入）'
--      用 v44 已建好的 app_admin_notes 表（这里再兜底建一次，v44 没跑过也不会挂）。
--
-- 权限照旧：revoke public，grant 给 anon / authenticated。
-- ============================================================

-- ------------------------------------------------------------
-- 零、兜底：管理端通知表（v44 已建，定义保持一致）
-- ------------------------------------------------------------
create table if not exists public.app_admin_notes (
  id         bigserial   primary key,
  kind       text        default 'password',
  user_id    uuid,
  title      text,
  content    text,
  created_at timestamptz default now()
);
create index if not exists app_admin_notes_created_idx on public.app_admin_notes (created_at desc);

-- ------------------------------------------------------------
-- 一、商城：忘签到保护 500 宝石（v40 原样，只改 cost）
-- ------------------------------------------------------------
create or replace function public.api_shop_buy(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  cost     int := 500;
  u        public.app_users;
  newgems  int;
  newowned int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into u from public.app_users where id = u.id for update;

  if coalesce(u.gems, 0) < cost then
    return jsonb_build_object(
      'ok', false,
      'error', '宝石不够，还差 ' || (cost - coalesce(u.gems, 0)) || ' 颗',
      'cost', cost,
      'gems', coalesce(u.gems, 0),
      'owned', coalesce(u.protect_owned, 0),
      'equipped', coalesce(u.protect_equipped, 0)
    );
  end if;

  newgems  := u.gems - cost;
  newowned := coalesce(u.protect_owned, 0) + 1;

  update public.app_users
     set gems = newgems,
         protect_owned = newowned
   where id = u.id;

  return jsonb_build_object(
    'ok', true,
    'cost', cost,
    'gems', newgems,
    'owned', newowned,
    'equipped', coalesce(u.protect_equipped, 0)
  );
end;
$$;

revoke all on function public.api_shop_buy(text) from public;
grant execute on function public.api_shop_buy(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 二、管理端重置资料：v48 + gender='' / avatar_set_at=null
-- ------------------------------------------------------------
create or replace function public.api_admin_reset_profile(
  p_token   text,
  p_user_id uuid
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

  if p_user_id is null then
    return jsonb_build_object('ok', false, 'error', '请选择要重置资料的用户');
  end if;

  update public.app_users
     set birth_year    = null,
         birth_month   = null,
         birth_day     = null,
         gender        = '',
         bio           = '',
         avatar_url    = '',
         avatar_set_at = null,   -- 头像冷却归零：重置后能立刻再改，改完仍按 30 天
         bg_url        = ''
   where id = p_user_id;

  if not found then
    return jsonb_build_object('ok', false, 'error', '这个账号已经不存在了');
  end if;

  return jsonb_build_object('ok', true, 'user_id', p_user_id);
end;
$$;

revoke all on function public.api_admin_reset_profile(text, uuid) from public;
grant execute on function public.api_admin_reset_profile(text, uuid) to anon, authenticated;

-- ------------------------------------------------------------
-- 三、登录上线通知：同一用户 6 小时内只记一条
--     免登录自动进入也会调这个接口，所以 content 里写明「含免登录自动进入」
-- ------------------------------------------------------------
create or replace function public.api_login_notice(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u       public.app_users;
  v_title text := '用户上线';
  v_body  text;
  v_ins   int := 0;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v_body := coalesce(nullif(trim(coalesce(u.display_name, '')), ''), u.username)
            || '(' || u.username || ') 在 '
            || to_char(now() at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
            || ' 上线了（含免登录自动进入）';

  /* 条件插入：6 小时内已经有 kind='login' 的记录就不写，靠 row_count 判断 created */
  insert into public.app_admin_notes (kind, user_id, title, content)
  select 'login', u.id, v_title, v_body
   where not exists (
     select 1
       from public.app_admin_notes n
      where n.kind = 'login'
        and n.user_id = u.id
        and n.created_at > now() - interval '6 hours'
   );

  get diagnostics v_ins = row_count;

  return jsonb_build_object('ok', true, 'created', v_ins > 0);
end;
$$;

revoke all on function public.api_login_notice(text) from public;
grant execute on function public.api_login_notice(text) to anon, authenticated;

select '✅ v49 保护 500 宝石 / 重置资料补性别与头像冷却 / 用户上线通知 已就绪' as result;


-- ==================== [0050] v51_收藏与周报.sql ====================

-- ============================================================
-- v51：收藏 / @我·回复我 / 商城（保护 + 置顶）/ 班级周报 / 排行榜去管理端
-- 用法：在 v49 之后整段粘贴 → Run。可重复执行（create table if not exists / create or replace）。
--
-- 本文件五件事：
--   一、帖子收藏：app_fav 表 + api_fav_toggle / api_my_favs
--   二、互动聚合：api_inbox_me（回复我的 + @我的）
--   三、商城扩展：api_shop_buy_kind
--   四、班级周报：api_weekly_report（周一 00:00 ~ 周日 24:00，不含管理端/附属端）
--   置顶列表：api_pinned_posts（前台放在第 1 页最上面）
-- ============================================================

-- ------------------------------------------------------------
-- 一、帖子收藏
-- ------------------------------------------------------------
create table if not exists public.app_fav (
  user_id    uuid        not null references public.app_users(id) on delete cascade,
  post_id    uuid        not null references public.app_forum_posts(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (user_id, post_id)
);
create index if not exists app_fav_user_idx on public.app_fav (user_id, created_at desc);

alter table public.app_fav enable row level security;
revoke all on public.app_fav from anon, authenticated;

create or replace function public.api_fav_toggle(p_token text, p_post_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  v_on  boolean;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if p_post_id is null then
    return jsonb_build_object('ok', false, 'error', '帖子不存在');
  end if;
  if not exists (select 1 from public.app_forum_posts where id = p_post_id) then
    return jsonb_build_object('ok', false, 'error', '帖子已经不在了');
  end if;

  if exists (select 1 from public.app_fav where user_id = u.id and post_id = p_post_id) then
    delete from public.app_fav where user_id = u.id and post_id = p_post_id;
    v_on := false;
  else
    insert into public.app_fav (user_id, post_id) values (u.id, p_post_id)
    on conflict do nothing;
    v_on := true;
  end if;

  return jsonb_build_object('ok', true, 'faved', v_on);
end;
$$;
revoke all on function public.api_fav_toggle(text, uuid) from public;
grant execute on function public.api_fav_toggle(text, uuid) to anon, authenticated;

create or replace function public.api_my_favs(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  items jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(x), '[]'::jsonb) into items from (
    select p.id,
           left(p.body, 80) as body,
           coalesce(au.display_name, au.username) as name,
           to_char(f.created_at at time zone 'Asia/Shanghai', 'MM-DD HH24:MI') as at
      from public.app_fav f
      join public.app_forum_posts p on p.id = f.post_id
      join public.app_users au on au.id = p.user_id
     where f.user_id = u.id
     order by f.created_at desc
     limit 50
  ) x;

  return jsonb_build_object('ok', true, 'items', items);
end;
$$;
revoke all on function public.api_my_favs(text) from public;
grant execute on function public.api_my_favs(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 二、互动聚合：回复我的 + @我的
-- ------------------------------------------------------------
create or replace function public.api_inbox_me(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u        public.app_users;
  replies  jsonb;
  mentions jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(x), '[]'::jsonb) into replies from (
    select r.post_id,
           left(p.body, 60) as post_body,
           coalesce(au.display_name, au.username) as name,
           left(r.body, 120) as body,
           to_char(r.created_at at time zone 'Asia/Shanghai', 'MM-DD HH24:MI') as at
      from public.app_forum_replies r
      join public.app_forum_posts p on p.id = r.post_id
      join public.app_users au on au.id = r.user_id
     where p.user_id = u.id
       and r.user_id <> u.id
     order by r.created_at desc
     limit 30
  ) x;

  select coalesce(jsonb_agg(y), '[]'::jsonb) into mentions from (
    select m.id as mail_id,
           left(m.body, 120) as body,
           to_char(m.created_at at time zone 'Asia/Shanghai', 'MM-DD HH24:MI') as at
      from public.app_mails m
      join public.app_mail_targets t on t.mail_id = m.id
     where t.user_id = u.id
       and m.subject = '有人 @ 了你'
     order by m.created_at desc
     limit 30
  ) y;

  return jsonb_build_object('ok', true, 'replies', replies, 'mentions', mentions);
end;
$$;
revoke all on function public.api_inbox_me(text) from public;
grant execute on function public.api_inbox_me(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 三、商城扩展 + 帖子置顶
-- ------------------------------------------------------------
alter table public.app_forum_posts add column if not exists pinned_until timestamptz;
create index if not exists app_forum_posts_pin_idx on public.app_forum_posts (pinned_until desc nulls last);

create or replace function public.api_shop_buy_kind(
  p_token text,
  p_kind  text,
  p_ref   uuid default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u        public.app_users;
  k        text;
  cost     int;
  ng       int;
  v_until  timestamptz;
  v_owned  int;
  v_cards  int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  k := lower(trim(coalesce(p_kind, '')));

  if k = 'protect' then cost := 500;
  elsif k = 'pin' then cost := 200;
  else
    return jsonb_build_object('ok', false, 'error', '没有这个商品');
  end if;

  select * into u from public.app_users where id = u.id for update;

  if k = 'pin' then
    if p_ref is null then
      return jsonb_build_object('ok', false, 'error', '要置顶哪条帖子？');
    end if;
    if not exists (select 1 from public.app_forum_posts where id = p_ref and user_id = u.id) then
      return jsonb_build_object('ok', false, 'error', '只能置顶自己的帖子');
    end if;
  end if;

  if coalesce(u.gems, 0) < cost then
    return jsonb_build_object(
      'ok', false,
      'error', '宝石不够，还差 ' || (cost - coalesce(u.gems, 0)) || ' 颗',
      'kind', k, 'cost', cost, 'gems', coalesce(u.gems, 0)
    );
  end if;

  ng := u.gems - cost;

  if k = 'protect' then
    v_owned := coalesce(u.protect_owned, 0) + 1;
    update public.app_users
       set gems = ng, protect_owned = v_owned
     where id = u.id;
    return jsonb_build_object('ok', true, 'kind', k, 'cost', cost, 'gems', ng,
      'owned', v_owned, 'equipped', coalesce(u.protect_equipped, 0));
  end if;




  /* pin：一天一天买，可以叠 */
  v_until := greatest(now(), coalesce((select pinned_until from public.app_forum_posts where id = p_ref), now()))
             + interval '1 day';
  update public.app_forum_posts set pinned_until = v_until where id = p_ref;
  update public.app_users set gems = ng where id = u.id;
  return jsonb_build_object('ok', true, 'kind', k, 'cost', cost, 'gems', ng,
    'until', to_char(v_until at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI'));
end;
$$;
revoke all on function public.api_shop_buy_kind(text, text, uuid) from public;
grant execute on function public.api_shop_buy_kind(text, text, uuid) to anon, authenticated;

create or replace function public.api_pinned_posts(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  items jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(x), '[]'::jsonb) into items from (
    select p.id,
           left(p.body, 80) as body,
           coalesce(au.display_name, au.username) as name,
           to_char(p.pinned_until at time zone 'Asia/Shanghai', 'MM-DD HH24:MI') as until_at
      from public.app_forum_posts p
      join public.app_users au on au.id = p.user_id
     where p.pinned_until > now()
     order by p.pinned_until desc
     limit 5
  ) x;

  return jsonb_build_object('ok', true, 'items', items);
end;
$$;
revoke all on function public.api_pinned_posts(text) from public;
grant execute on function public.api_pinned_posts(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 四、班级周报：本周一 00:00 ~ 本周日 24:00（北京时间）
--     不含管理端（admin）和附属端（staff）
-- ------------------------------------------------------------
create or replace function public.api_weekly_report(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u        public.app_users;
  ws       date;
  we       date;
  n_stu    int;
  n_post   int;
  n_rep    int;
  n_ci     int;
  n_act    int;
  n_new    int;
  top      jsonb;
  best     int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  ws := date_trunc('week', now() at time zone 'Asia/Shanghai')::date;   -- 周一
  we := ws + 6;                                                         -- 周日

  select count(*) into n_stu
    from public.app_users
   where coalesce(role, 'user') not in ('admin', 'staff')
     and coalesce(status, 'active') = 'active';

  select count(*) into n_post
    from public.app_forum_posts p
    join public.app_users au on au.id = p.user_id
   where coalesce(au.role, 'user') not in ('admin', 'staff')
     and (p.created_at at time zone 'Asia/Shanghai')::date between ws and we;

  select count(*) into n_rep
    from public.app_forum_replies r
    join public.app_users au on au.id = r.user_id
   where coalesce(au.role, 'user') not in ('admin', 'staff')
     and (r.created_at at time zone 'Asia/Shanghai')::date between ws and we;

  select count(*) into n_ci
    from public.app_checkin c
    join public.app_users au on au.id = c.user_id
   where coalesce(au.role, 'user') not in ('admin', 'staff')
     and c.day between ws and we;

  select count(distinct uid) into n_act from (
    select p.user_id as uid
      from public.app_forum_posts p
      join public.app_users au on au.id = p.user_id
     where coalesce(au.role, 'user') not in ('admin', 'staff')
       and (p.created_at at time zone 'Asia/Shanghai')::date between ws and we
    union
    select c.user_id
      from public.app_checkin c
      join public.app_users au on au.id = c.user_id
     where coalesce(au.role, 'user') not in ('admin', 'staff')
       and c.day between ws and we
  ) a;

  select count(*) into n_new
    from public.app_users
   where coalesce(role, 'user') not in ('admin', 'staff')
     and (created_at at time zone 'Asia/Shanghai')::date between ws and we;

  select coalesce(jsonb_agg(x), '[]'::jsonb) into top from (
    select coalesce(au.display_name, au.username) as name,
           count(*)::int as n
      from public.app_forum_posts p
      join public.app_users au on au.id = p.user_id
     where coalesce(au.role, 'user') not in ('admin', 'staff')
       and (p.created_at at time zone 'Asia/Shanghai')::date between ws and we
     group by au.id, au.display_name, au.username
     order by n desc
     limit 3
  ) x;

  select coalesce(max(ci_streak), 0) into best
    from public.app_users
   where coalesce(role, 'user') not in ('admin', 'staff');

  return jsonb_build_object(
    'ok', true,
    'week_start', to_char(ws, 'YYYY-MM-DD'),
    'week_end', to_char(we, 'YYYY-MM-DD'),
    'students', n_stu,
    'posts', n_post,
    'replies', n_rep,
    'checkins', n_ci,
    'checkin_rate', case when n_stu > 0 then round(n_ci * 100.0 / (n_stu * 7)) else 0 end,
    'active', n_act,
    'new_users', n_new,
    'best_streak', best,
    'top', top
  );
end;
$$;
revoke all on function public.api_weekly_report(text) from public;
grant execute on function public.api_weekly_report(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 五、排行榜：管理端 / 附属端 不进榜（宝石榜 / 签到榜 / 生日榜 / 加入顺序）
--     其余字段、排序、条数与 v45 完全一致，只在 where 里加了身份过滤
-- ------------------------------------------------------------
create or replace function public.api_extra_ranks(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u        public.app_users;
  v_today  date;
  gems     jsonb;
  chk      jsonb;
  bday     jsonb;
  joined   jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v_today := (now() at time zone 'Asia/Shanghai')::date;

  select coalesce(jsonb_agg(jsonb_build_object(
           'uid', t.id,
           'name', t.nm,
           'gems', t.gems
         ) order by t.gems desc, t.nm), '[]'::jsonb)
    into gems
    from (
      select a.id,
             coalesce(a.display_name, a.username) as nm,
             coalesce(a.gems, 0) as gems
        from public.app_users a
       where a.status = 'active'
         and coalesce(a.role, 'user') not in ('admin', 'staff')
       order by coalesce(a.gems, 0) desc, nm
       limit 20
    ) t;

  select coalesce(jsonb_agg(jsonb_build_object(
           'uid', t.id,
           'name', t.nm,
           'streak', t.streak,
           'best', t.best
         ) order by t.streak desc, t.best desc, t.nm), '[]'::jsonb)
    into chk
    from (
      select a.id,
             coalesce(a.display_name, a.username) as nm,
             coalesce(a.ci_streak, 0) as streak,
             coalesce(a.ci_best, 0) as best
        from public.app_users a
       where a.status = 'active'
         and coalesce(a.role, 'user') not in ('admin', 'staff')
       order by coalesce(a.ci_streak, 0) desc, coalesce(a.ci_best, 0) desc, nm
       limit 20
    ) t;

  select coalesce(jsonb_agg(jsonb_build_object(
           'uid',  t.id,
           'name', t.nm,
           'birth', t.birth,
           'age',  t.age
         ) order by t.y0 asc, t.m0 asc, t.d0 asc), '[]'::jsonb)
    into bday
    from (
      select a.id,
             coalesce(a.display_name, a.username) as nm,
             lpad(a.birth_year::text,  4, '0') || '-' ||
             lpad(a.birth_month::text, 2, '0') || '-' ||
             lpad(a.birth_day::text,   2, '0') as birth,
             (extract(year from v_today)::int - a.birth_year
                - case when (extract(month from v_today)::int,
                             extract(day   from v_today)::int) <
                            (a.birth_month, a.birth_day)
                       then 1 else 0 end) as age,
             a.birth_year  as y0,
             a.birth_month as m0,
             a.birth_day   as d0
        from public.app_users a
       where a.status = 'active'
         and coalesce(a.role, 'user') not in ('admin', 'staff')
         and a.birth_year  is not null
         and a.birth_month is not null
         and a.birth_day   is not null
    ) t;

  select coalesce(jsonb_agg(jsonb_build_object(
           'uid',       t.id,
           'name',      t.nm,
           'joined_at', t.joined_at,
           'rank',      t.rk
         ) order by t.rk), '[]'::jsonb)
    into joined
    from (
      select x.id,
             x.nm,
             x.joined_at,
             x.rk
        from (
          select b.id,
                 b.nm,
                 b.joined_at,
                 row_number() over (order by b.created_at asc, b.nm asc, b.id asc) as rk
            from (
              select a.id,
                     coalesce(a.display_name, a.username) as nm,
                     a.created_at,
                     to_char(a.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD') as joined_at
                from public.app_users a
               where a.status = 'active'
                 and coalesce(a.role, 'user') not in ('admin', 'staff')
            ) b
        ) x
       order by x.rk
       limit 50
    ) t;

  return jsonb_build_object(
    'ok', true,
    'gems', gems,
    'checkin', chk,
    'birthday', bday,
    'joined', joined
  );
end;
$$;
revoke all on function public.api_extra_ranks(text) from public;
grant execute on function public.api_extra_ranks(text) to anon, authenticated;

-- ------------------------------------------------------------
select '✅ v51 收藏 / 互动聚合 / 商城（保护 + 置顶）/ 周报 / 排行榜去管理端 已就绪' as result;


-- ==================== [0051] v52_管理端会员与手机号.sql ====================

-- ============================================================
-- v52：管理端用户列表带上手机号和会员剩余天数
-- 用法：在 v51 之后整段粘贴 → Run。可重复执行。
--
-- 只改一个函数：public.api_admin_list_users(p_token, p_search)
--   在原有字段（id / display_name / username / role / status / last_login_at / created_at）后面追加：
--     phone              text   绑定的手机号（没绑是空串）
--     vip_until          text   会员到期时间（Asia/Shanghai，YYYY-MM-DD HH24:MI），没开是 null
--     vip_days_left      int    还剩几天（向上取整；没开或已过期是 0）
--     member_plan_name   text   会员方案名（没有是空串）
--   · 用户端「我的」用的 api_resume / api_me 早就带 vip_until，这里只是让管理端也看得到
--   · 排序、搜索、总数、返回结构（ok / total / users）完全不变
-- ============================================================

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
    select u.id,
           u.display_name,
           u.username,
           u.role,
           u.status,
           u.last_login_at,
           u.created_at,
           coalesce(u.phone, '') as phone,
           case when u.vip_until is null then null
                else to_char(u.vip_until at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI') end as vip_until,
           case when u.vip_until is null or u.vip_until <= now() then 0
                else ceil(extract(epoch from (u.vip_until - now())) / 86400.0)::int end as vip_days_left,
           coalesce(mp.name, '') as member_plan_name
      from public.app_users u
      left join public.app_member_plans mp on mp.id = u.member_plan_id
     where kw = ''
        or u.username like '%' || kw || '%'
        or lower(coalesce(u.display_name, '')) like '%' || kw || '%'
     order by u.created_at desc
     limit 500
  ) x;

  return jsonb_build_object('ok', true, 'total', total, 'users', rows);
end;
$$;

revoke all on function public.api_admin_list_users(text, text) from public;
grant execute on function public.api_admin_list_users(text, text) to anon, authenticated;

select '✅ v52 管理端用户列表：手机号 + 会员剩余天数 已就绪' as result;


-- ==================== [0052] v53_跟评与生日榜.sql ====================

-- ============================================================
-- v53：跟评不再送宝石 / 忘签到保护 400 / 生日榜按年月日排 + 显示年份
-- 用法：在 v52 之后整段粘贴 → Run。可重复执行。
--
-- 本文件三件事：
--   一、api_forum_reply：跟评不再 +10 宝石（发帖仍然 +10）
--      数量上限、禁言、屏蔽词、返回结构照旧，只是 reward 变 0、宝石不动
--   二、api_shop_buy：忘签到保护 500 → 400
--   三、api_extra_ranks：生日榜排序修好
--      · 原来按月/日排序时类型不稳，会出现「12 月排在 9 月前面」
--      · 现在显式按 年 → 月 → 日 的数字顺序
--      · 其余（宝石榜 / 签到榜 / 加入顺序 / 排除管理端与附属端）完全不变
-- ============================================================

-- ------------------------------------------------------------
-- 一、跟评不送宝石
-- ------------------------------------------------------------
create or replace function public.api_forum_reply(p_token text, p_post_id uuid, p_body text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u        public.app_users;
  err      text;
  used     int;
  muted    text;
  newid    uuid;
  is_vip   boolean;
  is_owner boolean;
  lim      int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  muted := public._mute_msg(u.id);
  if muted is not null then
    return jsonb_build_object('ok', false, 'error', muted);
  end if;

  if not exists (select 1 from public.app_forum_posts where id = p_post_id) then
    return jsonb_build_object('ok', false, 'error', '这条帖子已经不存在了');
  end if;

  err := public._forum_body_check(p_body, 200, '跟评');
  if err is not null then
    return jsonb_build_object('ok', false, 'error', err);
  end if;

  if public._banned_hit(p_body) is not null then
    raise exception '包含违禁词语';
  end if;

  is_vip := (u.role = 'vip')
            or (u.vip_until is not null and u.vip_until > now());

  select count(*) into used
    from public.app_forum_replies
   where post_id = p_post_id and user_id = u.id;

  select (p.user_id = u.id) into is_owner
    from public.app_forum_posts p
   where p.id = p_post_id;

  if coalesce(is_owner, false) then
    lim := case when is_vip then 5 else 3 end;
    if used >= lim then
      return jsonb_build_object('ok', false, 'error', '贴主自己最多跟评 3 条（VIP 5 条）');
    end if;
  else
    lim := case when is_vip then 60 else 30 end;
    if used >= lim then
      return jsonb_build_object('ok', false, 'error', '跟评太多了（普通最多 30 条，VIP 60 条）');
    end if;
  end if;

  insert into public.app_forum_replies (post_id, user_id, body)
  values (p_post_id, u.id, trim(p_body))
  returning id into newid;

  /* 跟评不再加宝石（只有发帖 +10） */
  return jsonb_build_object('ok', true, 'id', newid, 'reward', 0);
end;
$$;

revoke all on function public.api_forum_reply(text, uuid, text) from public;
grant execute on function public.api_forum_reply(text, uuid, text) to anon, authenticated;

-- ------------------------------------------------------------
-- 二、忘签到保护 400 宝石
-- ------------------------------------------------------------
create or replace function public.api_shop_buy(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  cost     int := 400;
  u        public.app_users;
  newgems  int;
  newowned int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into u from public.app_users where id = u.id for update;

  if coalesce(u.gems, 0) < cost then
    return jsonb_build_object(
      'ok', false,
      'error', '宝石不够，还差 ' || (cost - coalesce(u.gems, 0)) || ' 颗',
      'cost', cost,
      'gems', coalesce(u.gems, 0),
      'owned', coalesce(u.protect_owned, 0),
      'equipped', coalesce(u.protect_equipped, 0)
    );
  end if;

  newgems  := u.gems - cost;
  newowned := coalesce(u.protect_owned, 0) + 1;

  update public.app_users
     set gems = newgems,
         protect_owned = newowned
   where id = u.id;

  return jsonb_build_object(
    'ok', true,
    'cost', cost,
    'gems', newgems,
    'owned', newowned,
    'equipped', coalesce(u.protect_equipped, 0)
  );
end;
$$;

revoke all on function public.api_shop_buy(text) from public;
grant execute on function public.api_shop_buy(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 三、生日榜：按 年 → 月 → 日 的数字顺序（并排除管理端 / 附属端）
-- ------------------------------------------------------------
create or replace function public.api_extra_ranks(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u        public.app_users;
  v_today  date;
  gems     jsonb;
  chk      jsonb;
  bday     jsonb;
  joined   jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v_today := (now() at time zone 'Asia/Shanghai')::date;

  select coalesce(jsonb_agg(jsonb_build_object(
           'uid', t.id,
           'name', t.nm,
           'gems', t.gems
         ) order by t.gems desc, t.nm), '[]'::jsonb)
    into gems
    from (
      select a.id,
             coalesce(a.display_name, a.username) as nm,
             coalesce(a.gems, 0) as gems
        from public.app_users a
       where a.status = 'active'
         and coalesce(a.role, 'user') not in ('admin', 'staff')
       order by coalesce(a.gems, 0) desc, nm
       limit 20
    ) t;

  select coalesce(jsonb_agg(jsonb_build_object(
           'uid', t.id,
           'name', t.nm,
           'streak', t.streak,
           'best', t.best
         ) order by t.streak desc, t.best desc, t.nm), '[]'::jsonb)
    into chk
    from (
      select a.id,
             coalesce(a.display_name, a.username) as nm,
             coalesce(a.ci_streak, 0) as streak,
             coalesce(a.ci_best, 0) as best
        from public.app_users a
       where a.status = 'active'
         and coalesce(a.role, 'user') not in ('admin', 'staff')
       order by coalesce(a.ci_streak, 0) desc, coalesce(a.ci_best, 0) desc, nm
       limit 20
    ) t;

  select coalesce(jsonb_agg(jsonb_build_object(
           'uid',  t.id,
           'name', t.nm,
           'birth', t.birth,
           'age',  t.age
         ) order by t.y0 asc, t.m0 asc, t.d0 asc), '[]'::jsonb)
    into bday
    from (
      select a.id,
             coalesce(a.display_name, a.username) as nm,
             lpad(a.birth_year::text,  4, '0') || '-' ||
             lpad(a.birth_month::text, 2, '0') || '-' ||
             lpad(a.birth_day::text,   2, '0') as birth,
             (extract(year from v_today)::int - a.birth_year
                - case when (extract(month from v_today)::int,
                             extract(day   from v_today)::int) <
                            (a.birth_month::int, a.birth_day::int)
                       then 1 else 0 end) as age,
             a.birth_year  as y0,
             a.birth_month::int as m0,
             a.birth_day::int   as d0
        from public.app_users a
       where a.status = 'active'
         and coalesce(a.role, 'user') not in ('admin', 'staff')
         and a.birth_year  is not null
         and a.birth_month is not null
         and a.birth_day   is not null
    ) t;

  select coalesce(jsonb_agg(jsonb_build_object(
           'uid',       t.id,
           'name',      t.nm,
           'joined_at', t.joined_at,
           'rank',      t.rk
         ) order by t.rk), '[]'::jsonb)
    into joined
    from (
      select x.id,
             x.nm,
             x.joined_at,
             x.rk
        from (
          select b.id,
                 b.nm,
                 b.joined_at,
                 row_number() over (order by b.created_at asc, b.nm asc, b.id asc) as rk
            from (
              select a.id,
                     coalesce(a.display_name, a.username) as nm,
                     a.created_at,
                     to_char(a.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD') as joined_at
                from public.app_users a
               where a.status = 'active'
                 and coalesce(a.role, 'user') not in ('admin', 'staff')
            ) b
        ) x
       order by x.rk
       limit 50
    ) t;

  return jsonb_build_object(
    'ok', true,
    'gems', gems,
    'checkin', chk,
    'birthday', bday,
    'joined', joined
  );
end;
$$;
revoke all on function public.api_extra_ranks(text) from public;
grant execute on function public.api_extra_ranks(text) to anon, authenticated;
select '✅ v53 跟评不加宝石 / 忘签到保护 400 / 生日榜按年月日排 已就绪' as result;


-- ==================== [0053] v54_热点投稿.sql ====================

-- ============================================================
-- v54：班级热点投稿 —— 每周最多 30 次，每条 +299 宝石
-- 用法：在 v53 之后整段粘贴 → Run。可重复执行。
--
-- 只改一个函数：public.api_news_apply(p_token, p_title, p_sub, p_content)
--   · 7 天内上限 10 → 30
--   · 投稿成功 +10 → +299 宝石
--   · 其余（登录 / 标题小字正文长度 / 屏蔽词 / 直接发布 / 返回结构）不变
--
-- 防刷提示写在发布弹窗里（前端），这里不额外拦内容，避免误伤正常长文。
-- ============================================================

create or replace function public.api_news_apply(
  p_token   text,
  p_title   text,
  p_sub     text,
  p_content text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u      public.app_users;
  tt     text;
  sb     text;
  body   text;
  used   int;
  newid  uuid;
  who    text;
  v_gems int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  tt   := trim(coalesce(p_title, ''));
  sb   := trim(coalesce(p_sub, ''));
  body := trim(coalesce(p_content, ''));

  if tt = '' then
    return jsonb_build_object('ok', false, 'error', '标题不能为空');
  end if;
  if length(tt) > 40 then
    return jsonb_build_object('ok', false, 'error', '标题最多 40 个字');
  end if;
  if length(sb) > 40 then
    return jsonb_build_object('ok', false, 'error', '小字最多 40 个字');
  end if;
  if length(coalesce(p_content, '')) > 2000 then
    return jsonb_build_object('ok', false, 'error', '正文最多 2000 字');
  end if;

  if public._banned_hit(tt) is not null
     or public._banned_hit(sb) is not null
     or public._banned_hit(body) is not null then
    raise exception '包含违禁词语';
  end if;

  /* 每周上限：最近 7 天最多 30 条 */
  select count(*) into used from public.app_news_applies
   where user_id = u.id and created_at > now() - interval '7 days';
  if used >= 30 then
    return jsonb_build_object('ok', false, 'error', '7 天内最多投稿 30 次，下周再来吧');
  end if;

  insert into public.app_news_applies (user_id, title, sub, content, status, decided_at)
  values (u.id, left(tt, 40), left(sb, 40), coalesce(p_content, ''), 'approved', now())
  returning id into newid;

  who := coalesce(u.display_name, u.username);
  insert into public.app_announcements (title, sub, content, pinned, author)
  values (left(tt, 40), left(sb, 40),
          case when body = '' then left(tt, 40) else coalesce(p_content, '') end,
          false, who);

  /* 投稿成功 +299 宝石 */
  update public.app_users
     set gems = coalesce(gems, 0) + 299
   where id = u.id
  returning gems into v_gems;

  return jsonb_build_object(
    'ok', true,
    'id', newid,
    'auto', true,
    'status', 'approved',
    'gems', v_gems,
    'reward', 299
  );
end;
$$;

revoke all on function public.api_news_apply(text, text, text, text) from public;
grant execute on function public.api_news_apply(text, text, text, text) to anon, authenticated;

select '✅ v54 热点投稿：每周 30 次、每条 +299 宝石 已就绪' as result;


-- ==================== [0054] v55_我的名次与提醒.sql ====================

-- ============================================================
-- v55：我的名次 / 券被用过的提示 / 热点防重复 / 会员到期提醒
-- 用法：在 v54 之后整段粘贴 → Run。可重复执行。
--
-- 一、api_rank_board：多返回 my_rank / total / next_score（普通榜的「我的名次」）
-- 二、api_coupon_preview：券被兑换过时返回 {ok:true, used:true, used_by, used_at}，
--     不再只给一句“已经被用过了”，前端能显示谁、什么时候
-- 三、api_news_apply：10 分钟内同标题直接拒（防拆段刷 299）
-- 四、api_extra_ranks：多返回 me（宝石榜/签到榜的我的名次、总人数）
-- 五、api_member_expiry_notice：会员到期前 3 天发一封站内信，每天最多一封
-- ============================================================

-- ------------------------------------------------------------
-- 一、普通榜：我的名次
-- ------------------------------------------------------------
create or replace function public.api_rank_board(p_token text, p_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u      public.app_users;
  b      public.app_rank_boards;
  rows   jsonb;
  mine   int;
  myrank int := 0;
  total  int := 0;
  nexts  int;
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

  select count(*) into total
    from public.app_rank_scores s
    join public.app_users a on a.id = s.user_id
   where s.board_id = p_id and s.score <> 0 and a.status = 'active';

  if mine > 0 then
    select count(*) + 1, min(s.score)
      into myrank, nexts
      from public.app_rank_scores s
      join public.app_users a on a.id = s.user_id
     where s.board_id = p_id and s.score > mine and s.score <> 0 and a.status = 'active';
  end if;

  return jsonb_build_object(
    'ok', true,
    'board', jsonb_build_object('id', b.id, 'name', b.name, 'sub', b.sub,
                                'unit', b.unit, 'unit_desc', b.unit_desc),
    'rows', rows,
    'my_score', mine,
    'my_rank', myrank,
    'total', total,
    'next_score', nexts
  );
end;
$$;
revoke all on function public.api_rank_board(text, uuid) from public;
grant execute on function public.api_rank_board(text, uuid) to anon, authenticated;

-- ------------------------------------------------------------
-- 二、券预览：被用过时告诉你是谁、什么时候
-- ------------------------------------------------------------
create or replace function public.api_coupon_preview(p_token text, p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u   public.app_users;
  cd  text;
  c   public.app_vip_coupons;
  pl  public.app_member_plans;
  k   text;
  who text;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  cd := upper(trim(coalesce(p_code, '')));
  if cd !~ '^[A-Z0-9_-]{4,40}$' then
    return jsonb_build_object('ok', false, 'error', '这不是有效的奖券编号');
  end if;

  select * into c from public.app_vip_coupons where code = cd;
  if c.id is null then
    return jsonb_build_object('ok', false, 'error', '没有这张奖券，请核对编号');
  end if;

  if c.redeemed_at is not null then
    select coalesce(display_name, username) into who
      from public.app_users where id = c.redeemed_by;
    return jsonb_build_object(
      'ok', true,
      'used', true,
      'code', c.code,
      'name', c.name,
      'used_by', coalesce(who, ''),
      'used_at', to_char(c.redeemed_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
    );
  end if;

  k := coalesce(c.kind, 'vip');
  if k = 'vip' then
    select * into pl from public.app_member_plans where id = c.plan_id;
  end if;

  return jsonb_build_object(
    'ok', true,
    'used', false,
    'code', c.code,
    'name', c.name,
    'kind', k,
    'gems', coalesce(c.gems, 0),
    'days', coalesce(c.days, 0),
    'plan_name', case when k = 'gems' then '宝石' else coalesce(pl.name, '会员') end,
    'plan_id', c.plan_id
  );
end;
$$;
revoke all on function public.api_coupon_preview(text, text) from public;
grant execute on function public.api_coupon_preview(text, text) to anon, authenticated;

-- ------------------------------------------------------------
-- 三、热点：10 分钟内同标题拒绝（防拆段刷宝石）
-- ------------------------------------------------------------
create or replace function public.api_news_apply(
  p_token   text,
  p_title   text,
  p_sub     text,
  p_content text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u      public.app_users;
  tt     text;
  sb     text;
  body   text;
  used   int;
  newid  uuid;
  who    text;
  v_gems int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  tt   := trim(coalesce(p_title, ''));
  sb   := trim(coalesce(p_sub, ''));
  body := trim(coalesce(p_content, ''));

  if tt = '' then
    return jsonb_build_object('ok', false, 'error', '标题不能为空');
  end if;
  if length(tt) > 40 then
    return jsonb_build_object('ok', false, 'error', '标题最多 40 个字');
  end if;
  if length(sb) > 40 then
    return jsonb_build_object('ok', false, 'error', '小字最多 40 个字');
  end if;
  if length(coalesce(p_content, '')) > 2000 then
    return jsonb_build_object('ok', false, 'error', '正文最多 2000 字');
  end if;

  if public._banned_hit(tt) is not null
     or public._banned_hit(sb) is not null
     or public._banned_hit(body) is not null then
    raise exception '包含违禁词语';
  end if;

  /* 防刷：10 分钟内同标题 */
  if exists (
    select 1 from public.app_news_applies n
     where n.user_id = u.id
       and lower(n.title) = lower(left(tt, 40))
       and n.created_at > now() - interval '10 minutes'
  ) then
    return jsonb_build_object('ok', false, 'error', '10 分钟内发过同标题的热点，别重复投稿');
  end if;

  select count(*) into used from public.app_news_applies
   where user_id = u.id and created_at > now() - interval '7 days';
  if used >= 30 then
    return jsonb_build_object('ok', false, 'error', '7 天内最多投稿 30 次，下周再来吧');
  end if;

  insert into public.app_news_applies (user_id, title, sub, content, status, decided_at)
  values (u.id, left(tt, 40), left(sb, 40), coalesce(p_content, ''), 'approved', now())
  returning id into newid;

  who := coalesce(u.display_name, u.username);
  insert into public.app_announcements (title, sub, content, pinned, author)
  values (left(tt, 40), left(sb, 40),
          case when body = '' then left(tt, 40) else coalesce(p_content, '') end,
          false, who);

  update public.app_users
     set gems = coalesce(gems, 0) + 299
   where id = u.id
  returning gems into v_gems;

  return jsonb_build_object(
    'ok', true, 'id', newid, 'auto', true, 'status', 'approved',
    'gems', v_gems, 'reward', 299
  );
end;
$$;
revoke all on function public.api_news_apply(text, text, text, text) from public;
grant execute on function public.api_news_apply(text, text, text, text) to anon, authenticated;

-- ------------------------------------------------------------
-- 五、会员到期前 3 天：发一封站内信（每天最多一封）
-- ------------------------------------------------------------
create or replace function public.api_member_expiry_notice(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  d     int;
  mid   uuid;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if u.vip_until is null or u.vip_until <= now()
     or u.vip_until > now() + interval '3 days' then
    return jsonb_build_object('ok', true, 'created', false);
  end if;

  d := ceil(extract(epoch from (u.vip_until - now())) / 86400.0)::int;

  if exists (
    select 1 from public.app_mails m
    join public.app_mail_targets t on t.mail_id = m.id
    where t.user_id = u.id and m.subject = '会员快到期'
      and m.created_at > now() - interval '1 day'
  ) then
    return jsonb_build_object('ok', true, 'created', false, 'days', d);
  end if;

  insert into public.app_mails (subject, body, allow_reply, to_all, created_by)
  values ('会员快到期',
          '你的会员还剩 ' || d || ' 天（到 ' ||
          to_char(u.vip_until at time zone 'Asia/Shanghai', 'YYYY-MM-DD') ||
          '）。要续费可以在搜索页「会员」里下单。',
          false, false, '系统')
  returning id into mid;

  insert into public.app_mail_targets (mail_id, user_id) values (mid, u.id);

  return jsonb_build_object('ok', true, 'created', true, 'days', d);
end;
$$;
revoke all on function public.api_member_expiry_notice(text) from public;
grant execute on function public.api_member_expiry_notice(text) to anon, authenticated;

-- 四、api_extra_ranks（带 my 名次）在下面追加

-- ------------------------------------------------------------
-- 四、排行榜：宝石榜 / 签到榜带「我的名次」（排除管理端与附属端）
-- ------------------------------------------------------------
create or replace function public.api_extra_ranks(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u        public.app_users;
  v_today  date;
  gems     jsonb;
  chk      jsonb;
  bday     jsonb;
  joined   jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v_today := (now() at time zone 'Asia/Shanghai')::date;

  select coalesce(jsonb_agg(jsonb_build_object(
           'uid', t.id,
           'name', t.nm,
           'gems', t.gems
         ) order by t.gems desc, t.nm), '[]'::jsonb)
    into gems
    from (
      select a.id,
             coalesce(a.display_name, a.username) as nm,
             coalesce(a.gems, 0) as gems
        from public.app_users a
       where a.status = 'active'
         and coalesce(a.role, 'user') not in ('admin', 'staff')
       order by coalesce(a.gems, 0) desc, nm
       limit 20
    ) t;

  select coalesce(jsonb_agg(jsonb_build_object(
           'uid', t.id,
           'name', t.nm,
           'streak', t.streak,
           'best', t.best
         ) order by t.streak desc, t.best desc, t.nm), '[]'::jsonb)
    into chk
    from (
      select a.id,
             coalesce(a.display_name, a.username) as nm,
             coalesce(a.ci_streak, 0) as streak,
             coalesce(a.ci_best, 0) as best
        from public.app_users a
       where a.status = 'active'
         and coalesce(a.role, 'user') not in ('admin', 'staff')
       order by coalesce(a.ci_streak, 0) desc, coalesce(a.ci_best, 0) desc, nm
       limit 20
    ) t;

  select coalesce(jsonb_agg(jsonb_build_object(
           'uid',  t.id,
           'name', t.nm,
           'birth', t.birth,
           'age',  t.age
         ) order by t.y0 asc, t.m0 asc, t.d0 asc), '[]'::jsonb)
    into bday
    from (
      select a.id,
             coalesce(a.display_name, a.username) as nm,
             lpad(a.birth_year::text,  4, '0') || '-' ||
             lpad(a.birth_month::text, 2, '0') || '-' ||
             lpad(a.birth_day::text,   2, '0') as birth,
             (extract(year from v_today)::int - a.birth_year
                - case when (extract(month from v_today)::int,
                             extract(day   from v_today)::int) <
                            (a.birth_month, a.birth_day)
                       then 1 else 0 end) as age,
             a.birth_year  as y0,
             a.birth_month as m0,
             a.birth_day   as d0
        from public.app_users a
       where a.status = 'active'
         and coalesce(a.role, 'user') not in ('admin', 'staff')
         and a.birth_year  is not null
         and a.birth_month is not null
         and a.birth_day   is not null
    ) t;

  select coalesce(jsonb_agg(jsonb_build_object(
           'uid',       t.id,
           'name',      t.nm,
           'joined_at', t.joined_at,
           'rank',      t.rk
         ) order by t.rk), '[]'::jsonb)
    into joined
    from (
      select x.id,
             x.nm,
             x.joined_at,
             x.rk
        from (
          select b.id,
                 b.nm,
                 b.joined_at,
                 row_number() over (order by b.created_at asc, b.nm asc, b.id asc) as rk
            from (
              select a.id,
                     coalesce(a.display_name, a.username) as nm,
                     a.created_at,
                     to_char(a.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD') as joined_at
                from public.app_users a
               where a.status = 'active'
                 and coalesce(a.role, 'user') not in ('admin', 'staff')
            ) b
        ) x
       order by x.rk
       limit 50
    ) t;

  return jsonb_build_object(
    'ok', true,
    'gems', gems,
    'checkin', chk,
    'birthday', bday,
    'joined', joined,
    'me', jsonb_build_object(
      'gems', coalesce(u.gems, 0),
      'gems_rank', case when coalesce(u.gems, 0) = 0 then 0 else
        (select count(*) + 1 from public.app_users a
          where a.status = 'active' and coalesce(a.role, 'user') not in ('admin', 'staff')
            and coalesce(a.gems, 0) > coalesce(u.gems, 0)) end,
      'checkin', coalesce(u.ci_streak, 0),
      'checkin_rank', case when coalesce(u.ci_streak, 0) = 0 then 0 else
        (select count(*) + 1 from public.app_users a
          where a.status = 'active' and coalesce(a.role, 'user') not in ('admin', 'staff')
            and coalesce(a.ci_streak, 0) > coalesce(u.ci_streak, 0)) end,
      'total', (select count(*) from public.app_users a
        where a.status = 'active' and coalesce(a.role, 'user') not in ('admin', 'staff'))
    )
  );
end;
$$;
revoke all on function public.api_extra_ranks(text) from public;
grant execute on function public.api_extra_ranks(text) to anon, authenticated;
select '✅ v55 我的名次 / 券使用提示 / 热点防重复 / 会员到期提醒 已就绪' as result;


-- ==================== [0055] v57_登录地点查看.sql ====================

-- ============================================================
-- v57 · 管理端「查看登录地点」
-- ------------------------------------------------------------
-- 1) api_admin_geo_overview：每个人最近一次登录的位置（一屏看完）
-- 2) api_admin_user_geo  ：某个人登录过的所有位置（按时间倒序）
-- 依赖 v42 的 app_login_geo 表 / _session_user()
-- 可重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 一、每个人最近一次的位置
--    city 有值 = 网络定位（只能参考）；city 为空 = 手机定位（准）
-- ------------------------------------------------------------
create or replace function public.api_admin_geo_overview(p_token text)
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
  if u.role not in ('admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;

  return jsonb_build_object('ok', true, 'items', coalesce((
    select jsonb_agg(jsonb_build_object(
             'uid',  t.user_id,
             'name', coalesce(nullif(au.display_name, ''), au.username, '同学'),
             'city', coalesce(t.city, ''),
             'lat',  t.lat,
             'lng',  t.lng,
             'ip',   coalesce(t.ip, ''),
             'at',   to_char(t.at, 'MM-DD HH24:MI')
           ) order by t.at desc)
    from (
      select distinct on (g.user_id) g.*
        from public.app_login_geo g
       where g.at > now() - interval '180 days'
       order by g.user_id, g.at desc
    ) t
    left join public.app_users au on au.id = t.user_id
  ), '[]'::jsonb));
end
$$;

grant execute on function public.api_admin_geo_overview(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 二、某个人的位置历史
-- ------------------------------------------------------------
create or replace function public.api_admin_user_geo(
  p_token   text,
  p_user_id uuid,
  p_limit   int default 40
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u   public.app_users;
  lim int := greatest(1, least(coalesce(p_limit, 40), 100));
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if u.role not in ('admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;

  return jsonb_build_object('ok', true, 'items', coalesce((
    select jsonb_agg(jsonb_build_object(
             'city', coalesce(g.city, ''),
             'lat',  g.lat,
             'lng',  g.lng,
             'ip',   coalesce(g.ip, ''),
             'at',   to_char(g.at, 'YYYY-MM-DD HH24:MI')
           ) order by g.at desc)
    from (
      select * from public.app_login_geo
       where user_id = p_user_id
       order by at desc
       limit lim
    ) g
  ), '[]'::jsonb));
end
$$;

grant execute on function public.api_admin_user_geo(text, uuid, int) to anon, authenticated;

-- ------------------------------------------------------------
-- 三、查一下有没有数据（可选，只是自己想看）
-- select * from public.app_login_geo order by at desc limit 20;
-- ------------------------------------------------------------


-- ==================== [0056] v58_商城与相册删除.sql ====================

-- ============================================================
-- v58 · 商城（按会员方案分档 + 购买额度 + 管理端配置）
-- ------------------------------------------------------------
-- 1) 表：app_shop_items（商品）、app_shop_buys（购买记录）
--    app_member_plans 加 shop_quota：每个方案最多买几件（0 = 不限）
-- 2) 用户端：api_shop_page / api_shop_buy
-- 3) 管理端：api_admin_shop_page / item_save / item_delete /
--            shop_quota / shop_reset
-- 4) 管理端删相册照片：api_admin_album_delete
-- 规则：只能买「自己这一档」和更低档的商品（免费档人人可买），
--       不能向上越级；每个方案按人计额度，买满后该方案商品全灰，
--       管理员点「重置额度」把这个人该方案的已购记录清掉。
-- 可重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 一、表
-- ------------------------------------------------------------
alter table public.app_member_plans
  add column if not exists shop_quota int not null default 0;

create table if not exists public.app_shop_items (
  id         uuid        primary key default gen_random_uuid(),
  plan_id    uuid        references public.app_member_plans(id) on delete set null,
  name       text        not null,
  image_url  text        not null default '',
  price      int         not null default 0,   -- 现价（宝石）
  price_old  int         not null default 0,   -- 原价（宝石，0 = 不显示划线）
  note       text        not null default '',
  effect     text        not null default '',  -- '' | 'protect'（忘签到保护）
  on_sale    boolean     not null default true,
  sort       int         not null default 100,
  created_at timestamptz not null default now()
);
create index if not exists app_shop_items_plan_idx on public.app_shop_items (plan_id, sort);
alter table public.app_shop_items enable row level security;
revoke all on public.app_shop_items from anon, authenticated;

create table if not exists public.app_shop_buys (
  id      bigserial   primary key,
  user_id uuid        not null,
  item_id uuid,
  plan_id uuid,
  price   int         not null default 0,
  at      timestamptz not null default now()
);
create index if not exists app_shop_buys_user_idx on public.app_shop_buys (user_id, plan_id);
alter table public.app_shop_buys enable row level security;
revoke all on public.app_shop_buys from anon, authenticated;

-- ------------------------------------------------------------
-- 二、用户端：商城页
--     每个人拿到的 items 里已经算好 locked / used / left，前端只渲染
-- ------------------------------------------------------------
create or replace function public.api_shop_page(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u      public.app_users;
  my_idx int;
  plans  jsonb;
  items  jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  /* 方案顺序跟「会员」页一致：sort、created_at 升序，越靠前越高档 */
  select t.idx into my_idx
    from (select p.id,
                 (row_number() over (order by p.sort, p.created_at) - 1) as idx
            from public.app_member_plans p) t
   where t.id = u.member_plan_id;
  my_idx := coalesce(my_idx, -1);

  select coalesce(jsonb_agg(jsonb_build_object(
           'id',    p.id,
           'name',  p.name,
           'sort',  p.sort,
           'idx',   p.idx,
           'quota', coalesce(p.shop_quota, 0)
         ) order by p.idx), '[]'::jsonb)
    into plans
    from (select pp.*,
                 (row_number() over (order by pp.sort, pp.created_at) - 1) as idx
            from public.app_member_plans pp) p;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id',        i.id,
           'name',      i.name,
           'image_url', i.image_url,
           'price',     i.price,
           'price_old', i.price_old,
           'note',      i.note,
           'effect',    i.effect,
           'plan_id',   i.plan_id,
           'plan_name', coalesce(i.plan_name, '免费'),
           'plan_idx',  coalesce(i.plan_idx, -1),
           'locked',    (coalesce(i.plan_idx, -1) > my_idx),
           'owned',     coalesce(used.owned, 0),
           'used',      coalesce(pu.n, 0),
           'quota',     coalesce(i.quota, 0),
           'left',      case when coalesce(i.quota, 0) > 0
                             then greatest(0, i.quota - coalesce(pu.n, 0))
                             else -1 end,
           'soldout',   (coalesce(i.quota, 0) > 0 and coalesce(pu.n, 0) >= i.quota)
         ) order by coalesce(i.plan_idx, -1), i.sort, i.created_at), '[]'::jsonb)
    into items
    from (
      select s.*,
             p.name as plan_name,
             p.idx  as plan_idx,
             p.shop_quota as quota
        from public.app_shop_items s
        left join (select pp.*,
                          (row_number() over (order by pp.sort, pp.created_at) - 1) as idx
                     from public.app_member_plans pp) p on p.id = s.plan_id
       where s.on_sale
    ) i
    left join (
      select b.item_id, count(*) as owned
        from public.app_shop_buys b
       where b.user_id = u.id
       group by b.item_id
    ) used on used.item_id = i.id
    left join (
      select b.plan_id, count(*) as n
        from public.app_shop_buys b
       where b.user_id = u.id and b.plan_id is not null
       group by b.plan_id
    ) pu on pu.plan_id = i.plan_id;

  return jsonb_build_object(
    'ok', true,
    'gems', coalesce(u.gems, 0),
    'my_plan_id', u.member_plan_id,
    'my_idx', my_idx,
    'plans', plans,
    'items', items
  );
end
$$;

revoke all on function public.api_shop_page(text) from public;
grant execute on function public.api_shop_page(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 三、用户端：买
-- ------------------------------------------------------------
create or replace function public.api_shop_buy_item(p_token text, p_item_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u        public.app_users;
  it       public.app_shop_items;
  my_idx   int;
  item_idx int;
  quota    int := 0;
  used_n   int := 0;
  price    int := 0;
  newgems  int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into it from public.app_shop_items where id = p_item_id;
  if it.id is null then
    return jsonb_build_object('ok', false, 'error', '这个商品已经不在了');
  end if;
  if not it.on_sale then
    return jsonb_build_object('ok', false, 'error', '这个商品已经下架了');
  end if;

  select * into u from public.app_users where id = u.id for update;

  select t.idx into my_idx
    from (select p.id,
                 (row_number() over (order by p.sort, p.created_at) - 1) as idx
            from public.app_member_plans p) t
   where t.id = u.member_plan_id;
  my_idx := coalesce(my_idx, -1);

  if it.plan_id is not null then
    select t.idx, coalesce(t.shop_quota, 0)
      into item_idx, quota
      from (select p.*,
                   (row_number() over (order by p.sort, p.created_at) - 1) as idx
              from public.app_member_plans p) t
     where t.id = it.plan_id;
    item_idx := coalesce(item_idx, -1);

    if item_idx > my_idx then
      return jsonb_build_object('ok', false, 'error', '这个商品只有更高档的会员才能买');
    end if;

    if quota > 0 then
      select count(*) into used_n
        from public.app_shop_buys
       where user_id = u.id and plan_id = it.plan_id;
      if used_n >= quota then
        return jsonb_build_object(
          'ok', false,
          'error', '这个方案的名额已经用完了（' || used_n || '/' || quota || '），找管理员重置',
          'used', used_n, 'quota', quota, 'soldout', true
        );
      end if;
    end if;
  end if;

  price := greatest(0, coalesce(it.price, 0));
  if coalesce(u.gems, 0) < price then
    return jsonb_build_object(
      'ok', false,
      'error', '宝石不够，还差 ' || (price - coalesce(u.gems, 0)) || ' 颗',
      'gems', coalesce(u.gems, 0), 'price', price
    );
  end if;

  newgems := coalesce(u.gems, 0) - price;
  update public.app_users set gems = newgems where id = u.id;

  insert into public.app_shop_buys (user_id, item_id, plan_id, price)
  values (u.id, it.id, it.plan_id, price);

  if it.effect = 'protect' then
    update public.app_users
       set protect_owned = coalesce(protect_owned, 0) + 1
     where id = u.id;
  end if;

  select count(*) into used_n
    from public.app_shop_buys
   where user_id = u.id and item_id = it.id;

  return jsonb_build_object(
    'ok', true,
    'gems', newgems,
    'price', price,
    'owned', used_n,
    'effect', it.effect,
    'used', (select count(*) from public.app_shop_buys where user_id = u.id and plan_id is not distinct from it.plan_id),
    'quota', quota
  );
end
$$;

revoke all on function public.api_shop_buy_item(text, uuid) from public;
grant execute on function public.api_shop_buy_item(text, uuid) to anon, authenticated;

-- ------------------------------------------------------------
-- 四、管理端：商城页（商品 + 每个方案额度）
-- ------------------------------------------------------------
create or replace function public.api_admin_shop_page(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  plans jsonb;
  items jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if u.role not in ('admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', p.id, 'name', p.name, 'idx', p.idx,
           'quota', coalesce(p.shop_quota, 0)
         ) order by p.idx), '[]'::jsonb)
    into plans
    from (select pp.*,
                 (row_number() over (order by pp.sort, pp.created_at) - 1) as idx
            from public.app_member_plans pp) p;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', i.id, 'name', i.name, 'image_url', i.image_url,
           'price', i.price, 'price_old', i.price_old, 'note', i.note,
           'effect', i.effect, 'on_sale', i.on_sale, 'sort', i.sort,
           'plan_id', i.plan_id, 'plan_name', coalesce(i.plan_name, '免费'),
           'plan_idx', coalesce(i.plan_idx, -1),
           'sold', (select count(*) from public.app_shop_buys b where b.item_id = i.id)
         ) order by coalesce(i.plan_idx, -1), i.sort, i.created_at), '[]'::jsonb)
    into items
    from (
      select s.*, p.name as plan_name, p.idx as plan_idx
        from public.app_shop_items s
        left join (select pp.*,
                          (row_number() over (order by pp.sort, pp.created_at) - 1) as idx
                     from public.app_member_plans pp) p on p.id = s.plan_id
    ) i;

  return jsonb_build_object('ok', true, 'plans', plans, 'items', items);
end
$$;

revoke all on function public.api_admin_shop_page(text) from public;
grant execute on function public.api_admin_shop_page(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 五、管理端：商品增改 / 删除
-- ------------------------------------------------------------
create or replace function public.api_admin_shop_item_save(
  p_token   text,
  p_id      uuid,
  p_plan_id uuid,
  p_name    text,
  p_image   text,
  p_price   int,
  p_old     int,
  p_note    text,
  p_effect  text,
  p_on_sale boolean,
  p_sort    int
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  nm   text;
  newid uuid;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if u.role not in ('admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;

  nm := left(trim(coalesce(p_name, '')), 40);
  if nm = '' then
    return jsonb_build_object('ok', false, 'error', '商品名字要填');
  end if;

  if p_id is null then
    insert into public.app_shop_items
      (plan_id, name, image_url, price, price_old, note, effect, on_sale, sort)
    values
      (p_plan_id, nm, coalesce(p_image, ''), greatest(0, coalesce(p_price, 0)),
       greatest(0, coalesce(p_old, 0)), left(coalesce(p_note, ''), 120),
       coalesce(nullif(trim(coalesce(p_effect, '')), ''), ''),
       coalesce(p_on_sale, true), coalesce(p_sort, 100))
    returning id into newid;
  else
    newid := p_id;
    update public.app_shop_items
       set plan_id   = p_plan_id,
           name      = nm,
           image_url = coalesce(p_image, image_url),
           price     = greatest(0, coalesce(p_price, price)),
           price_old = greatest(0, coalesce(p_old, price_old)),
           note      = left(coalesce(p_note, ''), 120),
           effect    = coalesce(nullif(trim(coalesce(p_effect, '')), ''), ''),
           on_sale   = coalesce(p_on_sale, true),
           sort      = coalesce(p_sort, sort)
     where id = p_id;
    if not found then
      return jsonb_build_object('ok', false, 'error', '这个商品已经不在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', newid);
end
$$;

revoke all on function public.api_admin_shop_item_save(text, uuid, uuid, text, text, int, int, text, text, boolean, int) from public;
grant execute on function public.api_admin_shop_item_save(text, uuid, uuid, text, text, int, int, text, text, boolean, int) to anon, authenticated;

create or replace function public.api_admin_shop_item_delete(p_token text, p_id uuid)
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
  if u.role not in ('admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;

  delete from public.app_shop_items where id = p_id;
  return jsonb_build_object('ok', true);
end
$$;

revoke all on function public.api_admin_shop_item_delete(text, uuid) from public;
grant execute on function public.api_admin_shop_item_delete(text, uuid) to anon, authenticated;

-- ------------------------------------------------------------
-- 六、管理端：每个方案最多买几件（0 = 不限）
-- ------------------------------------------------------------
create or replace function public.api_admin_shop_quota(
  p_token   text,
  p_plan_id uuid,
  p_quota   int
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  n int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if u.role not in ('admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;

  n := greatest(0, least(coalesce(p_quota, 0), 999));

  if p_plan_id is null then
    return jsonb_build_object('ok', false, 'error', '免费档不用设额度');
  end if;

  update public.app_member_plans set shop_quota = n where id = p_plan_id;
  if not found then
    return jsonb_build_object('ok', false, 'error', '没有这个方案');
  end if;

  return jsonb_build_object('ok', true, 'quota', n);
end
$$;

revoke all on function public.api_admin_shop_quota(text, uuid, int) from public;
grant execute on function public.api_admin_shop_quota(text, uuid, int) to anon, authenticated;

-- ------------------------------------------------------------
-- 七、管理端：重置某个人某个方案的已购额度
-- ------------------------------------------------------------
create or replace function public.api_admin_shop_reset(
  p_token    text,
  p_user_id  uuid,
  p_plan_id  uuid
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  n int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if u.role not in ('admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;

  if p_user_id is null then
    return jsonb_build_object('ok', false, 'error', '先选一个人');
  end if;

  with d as (
    delete from public.app_shop_buys
     where user_id = p_user_id
       and (p_plan_id is null or plan_id is not distinct from p_plan_id)
    returning 1
  )
  select count(*) into n from d;

  return jsonb_build_object('ok', true, 'cleared', n);
end
$$;

revoke all on function public.api_admin_shop_reset(text, uuid, uuid) from public;
grant execute on function public.api_admin_shop_reset(text, uuid, uuid) to anon, authenticated;

-- ------------------------------------------------------------
-- 八、管理端删班级相册的照片
-- ------------------------------------------------------------
create or replace function public.api_admin_album_delete(p_token text, p_id bigint)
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
  if u.role not in ('admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;

  delete from public.app_album where id = p_id;
  return jsonb_build_object('ok', true);
end
$$;

revoke all on function public.api_admin_album_delete(text, bigint) from public;
grant execute on function public.api_admin_album_delete(text, bigint) to anon, authenticated;

select '✅ v58 商城 / 额度 / 相册删除 已就绪' as result;


-- ==================== [0057] v59_商城现金支付.sql ====================

-- ============================================================
-- v59 · 商城现金支付（线下收款，管理员确认）
-- ------------------------------------------------------------
-- 1) app_shop_items 加现金价：cash_price / cash_old / cash_on
-- 2) app_shop_orders：现金订单（待确认 / 已确认 / 已取消）
-- 3) 用户：api_shop_cash_items / api_shop_cash_order
-- 4) 管理端：api_admin_shop_orders / api_admin_shop_order_decide
--    · 功能价还是宝石价那套；现金走线下，管理员点确认才算买成
--    · 现金订单确认后同样记一条购买记录（占该方案额度、忘签到保护照样加）
-- 可重复执行。
-- ============================================================

alter table public.app_shop_items
  add column if not exists cash_price int not null default 0;
alter table public.app_shop_items
  add column if not exists cash_old int not null default 0;
alter table public.app_shop_items
  add column if not exists cash_on boolean not null default false;

create table if not exists public.app_shop_orders (
  id         bigserial   primary key,
  user_id    uuid        not null,
  item_id    uuid,
  price      int         not null default 0,
  status     text        not null default 'pending',   -- pending | paid | cancel
  note       text        not null default '',
  at         timestamptz not null default now(),
  decided_at timestamptz,
  decided_by uuid
);
create index if not exists app_shop_orders_status_idx on public.app_shop_orders (status, at desc);
create index if not exists app_shop_orders_user_idx on public.app_shop_orders (user_id, at desc);
alter table public.app_shop_orders enable row level security;
revoke all on public.app_shop_orders from anon, authenticated;

-- ------------------------------------------------------------
-- 一、用户端：能现金买的商品（带档位和待确认状态）
-- ------------------------------------------------------------
create or replace function public.api_shop_cash_items(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u      public.app_users;
  my_idx int;
  items  jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select t.idx into my_idx
    from (select p.id,
                 (row_number() over (order by p.sort, p.created_at) - 1) as idx
            from public.app_member_plans p) t
   where t.id = u.member_plan_id;
  my_idx := coalesce(my_idx, -1);

  select coalesce(jsonb_agg(jsonb_build_object(
           'id',         i.id,
           'cash_price', i.cash_price,
           'cash_old',   i.cash_old,
           'plan_idx',   coalesce(i.plan_idx, -1),
           'locked',     (coalesce(i.plan_idx, -1) > my_idx),
           'pending',    exists (select 1 from public.app_shop_orders o
                                  where o.item_id = i.id and o.user_id = u.id
                                    and o.status = 'pending'),
           'paid',       exists (select 1 from public.app_shop_orders o
                                  where o.item_id = i.id and o.user_id = u.id
                                    and o.status = 'paid'),
           'soldout',    (coalesce(i.quota, 0) > 0 and coalesce(pu.n, 0) >= i.quota)
         ) order by coalesce(i.plan_idx, -1), i.sort, i.created_at), '[]'::jsonb)
    into items
    from (
      select s.*,
             p.idx as plan_idx,
             p.shop_quota as quota
        from public.app_shop_items s
        left join (select pp.*,
                          (row_number() over (order by pp.sort, pp.created_at) - 1) as idx
                     from public.app_member_plans pp) p on p.id = s.plan_id
       where s.on_sale and s.cash_on and s.cash_price > 0
    ) i
    left join (
      select b.plan_id, count(*) as n
        from public.app_shop_buys b
       where b.user_id = u.id and b.plan_id is not null
       group by b.plan_id
    ) pu on pu.plan_id = i.plan_id;

  return jsonb_build_object('ok', true, 'items', items);
end
$$;

revoke all on function public.api_shop_cash_items(text) from public;
grant execute on function public.api_shop_cash_items(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 二、用户端：下现金单
-- ------------------------------------------------------------
create or replace function public.api_shop_cash_order(p_token text, p_item_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u        public.app_users;
  it       public.app_shop_items;
  my_idx   int;
  item_idx int;
  quota    int := 0;
  used_n   int := 0;
  oid      uuid;
  pend     int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into it from public.app_shop_items where id = p_item_id;
  if it.id is null or not it.on_sale then
    return jsonb_build_object('ok', false, 'error', '这个商品已经下架了');
  end if;
  if not it.cash_on or coalesce(it.cash_price, 0) <= 0 then
    return jsonb_build_object('ok', false, 'error', '这个商品不支持现金支付');
  end if;

  select count(*) into pend
    from public.app_shop_orders
   where user_id = u.id and item_id = it.id and status = 'pending';
  if pend > 0 then
    return jsonb_build_object('ok', false, 'error', '已经下过单了，等管理员确认收款');
  end if;

  select t.idx into my_idx
    from (select p.id,
                 (row_number() over (order by p.sort, p.created_at) - 1) as idx
            from public.app_member_plans p) t
   where t.id = u.member_plan_id;
  my_idx := coalesce(my_idx, -1);

  if it.plan_id is not null then
    select t.idx, coalesce(t.shop_quota, 0)
      into item_idx, quota
      from (select p.*,
                   (row_number() over (order by p.sort, p.created_at) - 1) as idx
              from public.app_member_plans p) t
     where t.id = it.plan_id;
    item_idx := coalesce(item_idx, -1);
    if item_idx > my_idx then
      return jsonb_build_object('ok', false, 'error', '这个商品只有更高档的会员才能买');
    end if;
    if quota > 0 then
      select count(*) into used_n
        from public.app_shop_buys
       where user_id = u.id and plan_id = it.plan_id;
      if used_n >= quota then
        return jsonb_build_object('ok', false, 'error', '这个方案的名额已经用完了，找管理员重置');
      end if;
    end if;
  end if;

  insert into public.app_shop_orders (user_id, item_id, price, status)
  values (u.id, it.id, greatest(0, coalesce(it.cash_price, 0)), 'pending')
  returning id::text into oid;

  return jsonb_build_object(
    'ok', true,
    'order_id', oid,
    'price', it.cash_price,
    'name', it.name
  );
end
$$;

revoke all on function public.api_shop_cash_order(text, uuid) from public;
grant execute on function public.api_shop_cash_order(text, uuid) to anon, authenticated;

-- ------------------------------------------------------------
-- 三、管理端：现金订单列表
-- ------------------------------------------------------------
create or replace function public.api_admin_shop_orders(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  items jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if u.role not in ('admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id',       o.id::text,
           'name',     coalesce(si.name, '商品已删除'),
           'who',      coalesce(au.display_name, au.username, '同学'),
           'username', coalesce(au.username, ''),
           'price',    o.price,
           'status',   o.status,
           'at',       to_char(o.at, 'MM-DD HH24:MI')
         ) order by o.at desc), '[]'::jsonb)
    into items
    from public.app_shop_orders o
    left join public.app_shop_items si on si.id = o.item_id
    left join public.app_users au on au.id = o.user_id
   where o.status = 'pending';
  return jsonb_build_object('ok', true, 'items', items);
end
$$;

revoke all on function public.api_admin_shop_orders(text) from public;
grant execute on function public.api_admin_shop_orders(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 四、管理端：确认收款 / 取消
-- ------------------------------------------------------------
create or replace function public.api_admin_shop_order_decide(
  p_token text,
  p_id    uuid,
  p_ok    boolean
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u   public.app_users;
  o   public.app_shop_orders;
  it  public.app_shop_items;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if u.role not in ('admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;

  select * into o from public.app_shop_orders where id = p_id for update;
  if o.id is null then
    return jsonb_build_object('ok', false, 'error', '这个订单不在了');
  end if;
  if o.status <> 'pending' then
    return jsonb_build_object('ok', false, 'error', '这单已经处理过了');
  end if;

  if not coalesce(p_ok, false) then
    update public.app_shop_orders
       set status = 'cancel', decided_at = now(), decided_by = u.id
     where id = o.id;
    return jsonb_build_object('ok', true, 'status', 'cancel');
  end if;

  select * into it from public.app_shop_items where id = o.item_id;

  update public.app_shop_orders
     set status = 'paid', decided_at = now(), decided_by = u.id
   where id = o.id;

  insert into public.app_shop_buys (user_id, item_id, plan_id, price)
  values (o.user_id, o.item_id, coalesce(it.plan_id, null), o.price);

  if it.id is not null and it.effect = 'protect' then
    update public.app_users
       set protect_owned = coalesce(protect_owned, 0) + 1
     where id = o.user_id;
  end if;

  return jsonb_build_object('ok', true, 'status', 'paid');
end
$$;

revoke all on function public.api_admin_shop_order_decide(text, uuid, boolean) from public;
grant execute on function public.api_admin_shop_order_decide(text, uuid, boolean) to anon, authenticated;

-- ------------------------------------------------------------
-- 五、管理端：商品的现金价（列表单独取，省得重写 v58 的大函数）
-- ------------------------------------------------------------
create or replace function public.api_admin_shop_cash(p_token text)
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
  if u.role not in ('admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;
  return jsonb_build_object('ok', true, 'items', coalesce((
    select jsonb_agg(jsonb_build_object(
             'id', s.id, 'cash_on', s.cash_on,
             'cash_price', s.cash_price, 'cash_old', s.cash_old))
      from public.app_shop_items s
  ), '[]'::jsonb));
end
$$;

revoke all on function public.api_admin_shop_cash(text) from public;
grant execute on function public.api_admin_shop_cash(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 六、管理端：保存商品（加现金价三件套）
-- ------------------------------------------------------------
drop function if exists public.api_admin_shop_item_save(text, uuid, uuid, text, text, int, int, text, text, boolean, int);

create or replace function public.api_admin_shop_item_save(
  p_token    text,
  p_id       uuid,
  p_plan_id  uuid,
  p_name     text,
  p_image    text,
  p_price    int,
  p_old      int,
  p_note     text,
  p_effect   text,
  p_on_sale  boolean,
  p_sort     int,
  p_cash_on  boolean default false,
  p_cash     int default 0,
  p_cash_old int default 0
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  nm    text;
  newid uuid;
  con   boolean := coalesce(p_cash_on, false);
  cpr   int := greatest(0, coalesce(p_cash, 0));
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if u.role not in ('admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;

  nm := left(trim(coalesce(p_name, '')), 40);
  if nm = '' then
    return jsonb_build_object('ok', false, 'error', '商品名字要填');
  end if;
  if con and cpr <= 0 then
    return jsonb_build_object('ok', false, 'error', '开了现金支付，现金现价要大于 0');
  end if;

  if p_id is null then
    insert into public.app_shop_items
      (plan_id, name, image_url, price, price_old, note, effect, on_sale, sort,
       cash_on, cash_price, cash_old)
    values
      (p_plan_id, nm, coalesce(p_image, ''), greatest(0, coalesce(p_price, 0)),
       greatest(0, coalesce(p_old, 0)), left(coalesce(p_note, ''), 120),
       coalesce(nullif(trim(coalesce(p_effect, '')), ''), ''),
       coalesce(p_on_sale, true), coalesce(p_sort, 100),
       con, cpr, greatest(0, coalesce(p_cash_old, 0)))
    returning id into newid;
  else
    newid := p_id;
    update public.app_shop_items
       set plan_id    = p_plan_id,
           name       = nm,
           image_url  = coalesce(p_image, image_url),
           price      = greatest(0, coalesce(p_price, price)),
           price_old  = greatest(0, coalesce(p_old, price_old)),
           note       = left(coalesce(p_note, ''), 120),
           effect     = coalesce(nullif(trim(coalesce(p_effect, '')), ''), ''),
           on_sale    = coalesce(p_on_sale, true),
           sort       = coalesce(p_sort, sort),
           cash_on    = con,
           cash_price = cpr,
           cash_old   = greatest(0, coalesce(p_cash_old, 0))
     where id = p_id;
    if not found then
      return jsonb_build_object('ok', false, 'error', '这个商品已经不在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', newid);
end
$$;

revoke all on function public.api_admin_shop_item_save(text, uuid, uuid, text, text, int, int, text, text, boolean, int, boolean, int, int) from public;
grant execute on function public.api_admin_shop_item_save(text, uuid, uuid, text, text, int, int, text, text, boolean, int, boolean, int, int) to anon, authenticated;

select '✅ v59 商城现金支付 已就绪' as result;


-- ==================== [0058] v60_商品详情.sql ====================

-- ============================================================
-- v60 · 商品详细说明（列表只看名字，点进去才看说明）
-- ------------------------------------------------------------
-- 1) app_shop_items.detail：长说明
-- 2) api_shop_detail：点进商品时取详情 + 能不能买
-- 3) 重写保存函数，加 p_detail
-- 可重复执行。
-- ============================================================

alter table public.app_shop_items
  add column if not exists detail text not null default '';

create or replace function public.api_shop_detail(p_token text, p_item_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u        public.app_users;
  it       public.app_shop_items;
  my_idx   int;
  item_idx int;
  quota    int := 0;
  used_n   int := 0;
  pend     int := 0;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into it from public.app_shop_items where id = p_item_id;
  if it.id is null then
    return jsonb_build_object('ok', false, 'error', '这个商品已经不在了');
  end if;

  select t.idx into my_idx
    from (select p.id,
                 (row_number() over (order by p.sort, p.created_at) - 1) as idx
            from public.app_member_plans p) t
   where t.id = u.member_plan_id;
  my_idx := coalesce(my_idx, -1);

  if it.plan_id is not null then
    select t.idx, coalesce(t.shop_quota, 0)
      into item_idx, quota
      from (select p.*,
                   (row_number() over (order by p.sort, p.created_at) - 1) as idx
              from public.app_member_plans p) t
     where t.id = it.plan_id;
    item_idx := coalesce(item_idx, -1);
    select count(*) into used_n
      from public.app_shop_buys
     where user_id = u.id and plan_id = it.plan_id;
  end if;

  select count(*) into pend
    from public.app_shop_orders
   where user_id = u.id and item_id = it.id and status = 'pending';

  return jsonb_build_object(
    'ok', true,
    'item', jsonb_build_object(
      'id', it.id,
      'name', it.name,
      'detail', it.detail,
      'note', it.note,
      'image_url', it.image_url,
      'price', it.price,
      'price_old', it.price_old,
      'cash_on', it.cash_on,
      'cash_price', it.cash_price,
      'cash_old', it.cash_old,
      'effect', it.effect,
      'on_sale', it.on_sale
    ),
    'gems', coalesce(u.gems, 0),
    'locked', (coalesce(item_idx, -1) > my_idx),
    'soldout', (quota > 0 and used_n >= quota),
    'pending', (pend > 0),
    'quota', quota,
    'used', used_n,
    'owned', (select count(*) from public.app_shop_buys b where b.user_id = u.id and b.item_id = it.id)
  );
end
$$;

revoke all on function public.api_shop_detail(text, uuid) from public;
grant execute on function public.api_shop_detail(text, uuid) to anon, authenticated;

drop function if exists public.api_admin_shop_item_save(text, uuid, uuid, text, text, int, int, text, text, boolean, int, boolean, int, int);

create or replace function public.api_admin_shop_item_save(
  p_token    text,
  p_id       uuid,
  p_plan_id  uuid,
  p_name     text,
  p_image    text,
  p_price    int,
  p_old      int,
  p_note     text,
  p_effect   text,
  p_on_sale  boolean,
  p_sort     int,
  p_cash_on  boolean default false,
  p_cash     int default 0,
  p_cash_old int default 0,
  p_detail   text default ''
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  nm    text;
  newid uuid;
  con   boolean := coalesce(p_cash_on, false);
  cpr   int := greatest(0, coalesce(p_cash, 0));
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if u.role not in ('admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;

  nm := left(trim(coalesce(p_name, '')), 40);
  if nm = '' then
    return jsonb_build_object('ok', false, 'error', '商品名字要填');
  end if;
  if con and cpr <= 0 then
    return jsonb_build_object('ok', false, 'error', '开了现金支付，现金现价要大于 0');
  end if;

  if p_id is null then
    insert into public.app_shop_items
      (plan_id, name, image_url, price, price_old, note, effect, on_sale, sort,
       cash_on, cash_price, cash_old, detail)
    values
      (p_plan_id, nm, coalesce(p_image, ''), greatest(0, coalesce(p_price, 0)),
       greatest(0, coalesce(p_old, 0)), left(coalesce(p_note, ''), 120),
       coalesce(nullif(trim(coalesce(p_effect, '')), ''), ''),
       coalesce(p_on_sale, true), coalesce(p_sort, 100),
       con, cpr, greatest(0, coalesce(p_cash_old, 0)),
       left(coalesce(p_detail, ''), 1000))
    returning id into newid;
  else
    newid := p_id;
    update public.app_shop_items
       set plan_id    = p_plan_id,
           name       = nm,
           image_url  = coalesce(p_image, image_url),
           price      = greatest(0, coalesce(p_price, price)),
           price_old  = greatest(0, coalesce(p_old, price_old)),
           note       = left(coalesce(p_note, ''), 120),
           effect     = coalesce(nullif(trim(coalesce(p_effect, '')), ''), ''),
           on_sale    = coalesce(p_on_sale, true),
           sort       = coalesce(p_sort, sort),
           cash_on    = con,
           cash_price = cpr,
           cash_old   = greatest(0, coalesce(p_cash_old, 0)),
           detail     = left(coalesce(p_detail, ''), 1000)
     where id = p_id;
    if not found then
      return jsonb_build_object('ok', false, 'error', '这个商品已经不在了');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'id', newid);
end
$$;

revoke all on function public.api_admin_shop_item_save(text, uuid, uuid, text, text, int, int, text, text, boolean, int, boolean, int, int, text) from public;
grant execute on function public.api_admin_shop_item_save(text, uuid, uuid, text, text, int, int, text, text, boolean, int, boolean, int, int, text) to anon, authenticated;

create or replace function public.api_admin_shop_cash(p_token text)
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
  if u.role not in ('admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;
  return jsonb_build_object('ok', true, 'items', coalesce((
    select jsonb_agg(jsonb_build_object(
             'id', s.id, 'cash_on', s.cash_on,
             'cash_price', s.cash_price, 'cash_old', s.cash_old,
             'detail', s.detail))
      from public.app_shop_items s
  ), '[]'::jsonb));
end
$$;

revoke all on function public.api_admin_shop_cash(text) from public;
grant execute on function public.api_admin_shop_cash(text) to anon, authenticated;

select '✅ v60 商品详细说明 已就绪' as result;


-- ==================== [0059] v61_商城打折.sql ====================

-- v61 商城整店打折开关（不按折扣算：商品建好时已经填了原价和现价）
-- 活动开着 → 显示并收取「现价」；关着 → 显示并收取「原价」
create table if not exists public.app_shop_campaign (
  id int primary key default 1,
  name text not null default '',
  start_at timestamptz,
  end_at timestamptz,
  enabled boolean not null default false
);
alter table public.app_shop_campaign drop column if exists rate;
alter table public.app_shop_campaign enable row level security;
revoke all on public.app_shop_campaign from anon, authenticated;
insert into public.app_shop_campaign (id) values (1) on conflict (id) do nothing;

create or replace function public._shop_sale_on()
returns boolean language sql stable as $$
  select (c.enabled
          and (c.start_at is null or now() >= c.start_at)
          and (c.end_at is null or now() <= c.end_at))
    from public.app_shop_campaign c where c.id = 1
$$;

create or replace function public.api_shop_campaign()
returns jsonb language plpgsql security definer set search_path = public, extensions
as $$
declare c public.app_shop_campaign; on_ boolean;
begin
  select * into c from public.app_shop_campaign where id = 1;
  on_ := coalesce(public._shop_sale_on(), false);
  return jsonb_build_object('ok', true, 'on', on_, 'name', coalesce(c.name, ''),
    'start_at', c.start_at, 'end_at', c.end_at);
end $$;
revoke all on function public.api_shop_campaign() from public;
grant execute on function public.api_shop_campaign() to anon, authenticated;

create or replace function public.api_admin_shop_campaign(p_token text)
returns jsonb language plpgsql security definer set search_path = public, extensions
as $$
declare u public.app_users; c public.app_shop_campaign;
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期'); end if;
  if u.role not in ('admin', 'staff') then return jsonb_build_object('ok', false, 'error', '没有权限'); end if;
  select * into c from public.app_shop_campaign where id = 1;
  return jsonb_build_object('ok', true, 'name', coalesce(c.name, ''),
    'start_at', c.start_at, 'end_at', c.end_at, 'enabled', coalesce(c.enabled, false),
    'on', coalesce(public._shop_sale_on(), false));
end $$;
revoke all on function public.api_admin_shop_campaign(text) from public;
grant execute on function public.api_admin_shop_campaign(text) to anon, authenticated;

create or replace function public.api_admin_shop_campaign_save(
  p_token text, p_name text, p_start timestamptz, p_end timestamptz, p_on boolean)
returns jsonb language plpgsql security definer set search_path = public, extensions
as $$
declare u public.app_users; n text;
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期'); end if;
  if u.role not in ('admin', 'staff') then return jsonb_build_object('ok', false, 'error', '没有权限'); end if;
  n := left(trim(coalesce(p_name, '')), 20);
  if coalesce(p_on, false) and n = '' then
    return jsonb_build_object('ok', false, 'error', '打折名称要填，比如「双十二」');
  end if;
  update public.app_shop_campaign set name = n,
    start_at = p_start, end_at = p_end, enabled = coalesce(p_on, false) where id = 1;
  return jsonb_build_object('ok', true);
end $$;
revoke all on function public.api_admin_shop_campaign_save(text, text, timestamptz, timestamptz, boolean) from public;
grant execute on function public.api_admin_shop_campaign_save(text, text, timestamptz, timestamptz, boolean) to anon, authenticated;

-- 宝石买：活动开 → 现价；关 → 原价
create or replace function public.api_shop_buy_item(p_token text, p_item_id uuid)
returns jsonb language plpgsql security definer set search_path = public, extensions
as $$
declare u public.app_users; it public.app_shop_items; my_idx int; item_idx int;
  quota int := 0; used_n int := 0; price int := 0; newgems int; sale boolean;
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录'); end if;
  select * into it from public.app_shop_items where id = p_item_id;
  if it.id is null then return jsonb_build_object('ok', false, 'error', '这个商品已经不在了'); end if;
  if not it.on_sale then return jsonb_build_object('ok', false, 'error', '这个商品已经下架了'); end if;
  select * into u from public.app_users where id = u.id for update;
  select t.idx into my_idx from (select p.id, (row_number() over (order by p.sort, p.created_at) - 1) as idx
    from public.app_member_plans p) t where t.id = u.member_plan_id;
  my_idx := coalesce(my_idx, -1);
  if it.plan_id is not null then
    select t.idx, coalesce(t.shop_quota, 0) into item_idx, quota
      from (select p.*, (row_number() over (order by p.sort, p.created_at) - 1) as idx
              from public.app_member_plans p) t where t.id = it.plan_id;
    item_idx := coalesce(item_idx, -1);
    if item_idx > my_idx then return jsonb_build_object('ok', false, 'error', '这个商品只有更高档的会员才能买'); end if;
    if quota > 0 then
      select count(*) into used_n from public.app_shop_buys where user_id = u.id and plan_id = it.plan_id;
      if used_n >= quota then
        return jsonb_build_object('ok', false, 'error', '这个方案的名额用完了，找管理员重置');
      end if;
    end if;
  end if;
  sale := coalesce(public._shop_sale_on(), false);
  price := case when sale then coalesce(it.price, 0)
                else coalesce(nullif(it.price_old, 0), it.price, 0) end;
  price := greatest(0, price);
  if coalesce(u.gems, 0) < price then
    return jsonb_build_object('ok', false, 'error', '宝石不够，还差 ' || (price - coalesce(u.gems, 0)) || ' 颗');
  end if;
  newgems := coalesce(u.gems, 0) - price;
  update public.app_users set gems = newgems where id = u.id;
  insert into public.app_shop_buys (user_id, item_id, plan_id, price) values (u.id, it.id, it.plan_id, price);
  if it.effect = 'protect' then
    update public.app_users set protect_owned = coalesce(protect_owned, 0) + 1 where id = u.id;
  end if;
  select count(*) into used_n from public.app_shop_buys where user_id = u.id and item_id = it.id;
  return jsonb_build_object('ok', true, 'gems', newgems, 'price', price, 'sale', sale,
    'owned', used_n, 'effect', it.effect,
    'used', (select count(*) from public.app_shop_buys where user_id = u.id and plan_id is not distinct from it.plan_id),
    'quota', quota);
end $$;
revoke all on function public.api_shop_buy_item(text, uuid) from public;
grant execute on function public.api_shop_buy_item(text, uuid) to anon, authenticated;

-- 现金下单：活动开 → 现金现价；关 → 现金原价
create or replace function public.api_shop_cash_order(p_token text, p_item_id uuid)
returns jsonb language plpgsql security definer set search_path = public, extensions
as $$
declare u public.app_users; it public.app_shop_items; my_idx int; item_idx int;
  quota int := 0; used_n int := 0; oid uuid; pend int; sale boolean; cprice int;
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录'); end if;
  select * into it from public.app_shop_items where id = p_item_id;
  if it.id is null or not it.on_sale then return jsonb_build_object('ok', false, 'error', '这个商品已经下架了'); end if;
  if not it.cash_on or coalesce(it.cash_price, 0) <= 0 then
    return jsonb_build_object('ok', false, 'error', '这个商品不支持现金支付');
  end if;
  select count(*) into pend from public.app_shop_orders
   where user_id = u.id and item_id = it.id and status = 'pending';
  if pend > 0 then return jsonb_build_object('ok', false, 'error', '已经下过单了，等管理员确认收款'); end if;
  select t.idx into my_idx from (select p.id, (row_number() over (order by p.sort, p.created_at) - 1) as idx
    from public.app_member_plans p) t where t.id = u.member_plan_id;
  my_idx := coalesce(my_idx, -1);
  if it.plan_id is not null then
    select t.idx, coalesce(t.shop_quota, 0) into item_idx, quota
      from (select p.*, (row_number() over (order by p.sort, p.created_at) - 1) as idx
              from public.app_member_plans p) t where t.id = it.plan_id;
    item_idx := coalesce(item_idx, -1);
    if item_idx > my_idx then return jsonb_build_object('ok', false, 'error', '这个商品只有更高档的会员才能买'); end if;
    if quota > 0 then
      select count(*) into used_n from public.app_shop_buys where user_id = u.id and plan_id = it.plan_id;
      if used_n >= quota then return jsonb_build_object('ok', false, 'error', '这个方案的名额已经用完了'); end if;
    end if;
  end if;
  sale := coalesce(public._shop_sale_on(), false);
  cprice := case when sale then coalesce(it.cash_price, 0)
                 else coalesce(nullif(it.cash_old, 0), it.cash_price, 0) end;
  cprice := greatest(0, cprice);
  insert into public.app_shop_orders (user_id, item_id, price, status)
  values (u.id, it.id, cprice, 'pending') returning id::text into oid;
  return jsonb_build_object('ok', true, 'order_id', oid, 'price', cprice, 'name', it.name, 'sale', sale);
end $$;
revoke all on function public.api_shop_cash_order(text, uuid) from public;
grant execute on function public.api_shop_cash_order(text, uuid) to anon, authenticated;

select '✅ v61 商城打折开关 已就绪' as result;


-- ==================== [0060] v62_宝石支付档位.sql ====================

-- v62 支付方式按档位：只有最高档会员能用宝石买，其它档（含免费）只能现金
create or replace function public.api_shop_buy_item(p_token text, p_item_id uuid)
returns jsonb language plpgsql security definer set search_path = public, extensions
as $$
declare u public.app_users; it public.app_shop_items; my_idx int; item_idx int;
  quota int := 0; used_n int := 0; price int := 0; newgems int; sale boolean;
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录'); end if;

  /* 只有最高档会员能宝石买 */
  select t.idx into my_idx from (select p.id, (row_number() over (order by p.sort, p.created_at) - 1) as idx
    from public.app_member_plans p) t where t.id = u.member_plan_id;
  my_idx := coalesce(my_idx, -1);
  if my_idx <> 0 then
    return jsonb_build_object('ok', false, 'error', '你这个档位只能用现金买，宝石支付只对最高档会员开放');
  end if;

  select * into it from public.app_shop_items where id = p_item_id;
  if it.id is null then return jsonb_build_object('ok', false, 'error', '这个商品已经不在了'); end if;
  if not it.on_sale then return jsonb_build_object('ok', false, 'error', '这个商品已经下架了'); end if;
  select * into u from public.app_users where id = u.id for update;

  if it.plan_id is not null then
    select t.idx, coalesce(t.shop_quota, 0) into item_idx, quota
      from (select p.*, (row_number() over (order by p.sort, p.created_at) - 1) as idx
              from public.app_member_plans p) t where t.id = it.plan_id;
    item_idx := coalesce(item_idx, -1);
    if item_idx > my_idx then return jsonb_build_object('ok', false, 'error', '这个商品只有更高档的会员才能买'); end if;
    if quota > 0 then
      select count(*) into used_n from public.app_shop_buys where user_id = u.id and plan_id = it.plan_id;
      if used_n >= quota then
        return jsonb_build_object('ok', false, 'error', '这个方案的名额用完了，找管理员重置');
      end if;
    end if;
  end if;

  sale := coalesce(public._shop_sale_on(), false);
  price := case when sale then coalesce(it.price, 0)
                else coalesce(nullif(it.price_old, 0), it.price, 0) end;
  price := greatest(0, price);
  if coalesce(u.gems, 0) < price then
    return jsonb_build_object('ok', false, 'error', '宝石不够，还差 ' || (price - coalesce(u.gems, 0)) || ' 颗');
  end if;
  newgems := coalesce(u.gems, 0) - price;
  update public.app_users set gems = newgems where id = u.id;
  insert into public.app_shop_buys (user_id, item_id, plan_id, price) values (u.id, it.id, it.plan_id, price);
  if it.effect = 'protect' then
    update public.app_users set protect_owned = coalesce(protect_owned, 0) + 1 where id = u.id;
  end if;
  select count(*) into used_n from public.app_shop_buys where user_id = u.id and item_id = it.id;
  return jsonb_build_object('ok', true, 'gems', newgems, 'price', price, 'sale', sale,
    'owned', used_n, 'effect', it.effect,
    'used', (select count(*) from public.app_shop_buys where user_id = u.id and plan_id is not distinct from it.plan_id),
    'quota', quota);
end $$;
revoke all on function public.api_shop_buy_item(text, uuid) from public;
grant execute on function public.api_shop_buy_item(text, uuid) to anon, authenticated;

select '✅ v62 宝石支付只给最高档会员 已就绪' as result;


-- ==================== [0061] v63_现金小数.sql ====================

-- v63 现金价支持小数（两位）
alter table public.app_shop_items
  alter column cash_price type numeric(10,2) using coalesce(cash_price, 0)::numeric(10,2);
alter table public.app_shop_items
  alter column cash_old type numeric(10,2) using coalesce(cash_old, 0)::numeric(10,2);
alter table public.app_shop_orders
  alter column price type numeric(10,2) using coalesce(price, 0)::numeric(10,2);

drop function if exists public.api_admin_shop_item_save(text, uuid, uuid, text, text, int, int, text, text, boolean, int, boolean, int, int, text);

create or replace function public.api_admin_shop_item_save(
  p_token    text, p_id uuid, p_plan_id uuid, p_name text, p_image text,
  p_price int, p_old int, p_note text, p_effect text, p_on_sale boolean, p_sort int,
  p_cash_on boolean default false, p_cash numeric default 0, p_cash_old numeric default 0,
  p_detail text default ''
)
returns jsonb language plpgsql security definer set search_path = public, extensions
as $$
declare u public.app_users; nm text; newid uuid;
  con boolean := coalesce(p_cash_on, false);
  cpr numeric := round(greatest(0, coalesce(p_cash, 0)), 2);
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期'); end if;
  if u.role not in ('admin', 'staff') then return jsonb_build_object('ok', false, 'error', '没有权限'); end if;
  nm := left(trim(coalesce(p_name, '')), 40);
  if nm = '' then return jsonb_build_object('ok', false, 'error', '商品名字要填'); end if;
  if con and cpr <= 0 then return jsonb_build_object('ok', false, 'error', '开了现金支付，现金现价要大于 0'); end if;

  if p_id is null then
    insert into public.app_shop_items
      (plan_id, name, image_url, price, price_old, note, effect, on_sale, sort,
       cash_on, cash_price, cash_old, detail)
    values (p_plan_id, nm, coalesce(p_image, ''), greatest(0, coalesce(p_price, 0)),
       greatest(0, coalesce(p_old, 0)), left(coalesce(p_note, ''), 120),
       coalesce(nullif(trim(coalesce(p_effect, '')), ''), ''),
       coalesce(p_on_sale, true), coalesce(p_sort, 100),
       con, cpr, round(greatest(0, coalesce(p_cash_old, 0)), 2),
       left(coalesce(p_detail, ''), 1000))
    returning id into newid;
  else
    newid := p_id;
    update public.app_shop_items set plan_id = p_plan_id, name = nm,
      image_url = coalesce(p_image, image_url),
      price = greatest(0, coalesce(p_price, price)),
      price_old = greatest(0, coalesce(p_old, price_old)),
      note = left(coalesce(p_note, ''), 120),
      effect = coalesce(nullif(trim(coalesce(p_effect, '')), ''), ''),
      on_sale = coalesce(p_on_sale, true), sort = coalesce(p_sort, sort),
      cash_on = con, cash_price = cpr,
      cash_old = round(greatest(0, coalesce(p_cash_old, 0)), 2),
      detail = left(coalesce(p_detail, ''), 1000)
     where id = p_id;
    if not found then return jsonb_build_object('ok', false, 'error', '这个商品已经不在了'); end if;
  end if;
  return jsonb_build_object('ok', true, 'id', newid);
end $$;
revoke all on function public.api_admin_shop_item_save(text, uuid, uuid, text, text, int, int, text, text, boolean, int, boolean, numeric, numeric, text) from public;
grant execute on function public.api_admin_shop_item_save(text, uuid, uuid, text, text, int, int, text, text, boolean, int, boolean, numeric, numeric, text) to anon, authenticated;

create or replace function public.api_shop_cash_order(p_token text, p_item_id uuid)
returns jsonb language plpgsql security definer set search_path = public, extensions
as $$
declare u public.app_users; it public.app_shop_items; my_idx int; item_idx int;
  quota int := 0; used_n int := 0; oid uuid; pend int; sale boolean; cprice numeric;
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期'); end if;
  select * into it from public.app_shop_items where id = p_item_id;
  if it.id is null or not it.on_sale then return jsonb_build_object('ok', false, 'error', '这个商品已经下架了'); end if;
  if not it.cash_on or coalesce(it.cash_price, 0) <= 0 then
    return jsonb_build_object('ok', false, 'error', '这个商品不支持现金支付');
  end if;
  select count(*) into pend from public.app_shop_orders
   where user_id = u.id and item_id = it.id and status = 'pending';
  if pend > 0 then return jsonb_build_object('ok', false, 'error', '已经下过单了，等管理员确认收款'); end if;
  select t.idx into my_idx from (select p.id, (row_number() over (order by p.sort, p.created_at) - 1) as idx
    from public.app_member_plans p) t where t.id = u.member_plan_id;
  my_idx := coalesce(my_idx, -1);
  if it.plan_id is not null then
    select t.idx, coalesce(t.shop_quota, 0) into item_idx, quota
      from (select p.*, (row_number() over (order by p.sort, p.created_at) - 1) as idx
              from public.app_member_plans p) t where t.id = it.plan_id;
    item_idx := coalesce(item_idx, -1);
    if item_idx > my_idx then return jsonb_build_object('ok', false, 'error', '这个商品只有更高档的会员才能买'); end if;
    if quota > 0 then
      select count(*) into used_n from public.app_shop_buys where user_id = u.id and plan_id = it.plan_id;
      if used_n >= quota then return jsonb_build_object('ok', false, 'error', '这个方案的名额用完了'); end if;
    end if;
  end if;
  sale := coalesce(public._shop_sale_on(), false);
  cprice := case when sale then coalesce(it.cash_price, 0)
                 else coalesce(nullif(it.cash_old, 0), it.cash_price, 0) end;
  cprice := round(greatest(0, cprice), 2);
  insert into public.app_shop_orders (user_id, item_id, price, status)
  values (u.id, it.id, cprice, 'pending') returning id::text into oid;
  return jsonb_build_object('ok', true, 'order_id', oid, 'price', cprice, 'name', it.name, 'sale', sale);
end $$;
revoke all on function public.api_shop_cash_order(text, uuid) from public;
grant execute on function public.api_shop_cash_order(text, uuid) to anon, authenticated;

select '✅ v63 现金价支持小数 已就绪' as result;


-- ==================== [0062] v64_免费档宝石购买.sql ====================

-- v64 免费档商品任何人都能用宝石买（会员档仍只给最高档用宝石）
create or replace function public.api_shop_buy_item(p_token text, p_item_id uuid)
returns jsonb language plpgsql security definer set search_path = public, extensions
as $$
declare u public.app_users; it public.app_shop_items; my_idx int; item_idx int;
  quota int := 0; used_n int := 0; price int := 0; newgems int; sale boolean;
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录'); end if;

  select * into it from public.app_shop_items where id = p_item_id;
  if it.id is null then return jsonb_build_object('ok', false, 'error', '这个商品已经不在了'); end if;
  if not it.on_sale then return jsonb_build_object('ok', false, 'error', '这个商品已经下架了'); end if;

  select t.idx into my_idx from (select p.id, (row_number() over (order by p.sort, p.created_at) - 1) as idx
    from public.app_member_plans p) t where t.id = u.member_plan_id;
  my_idx := coalesce(my_idx, -1);

  /* 会员档商品：只有最高档能用宝石；免费档商品谁都能用宝石 */
  if it.plan_id is not null and my_idx <> 0 then
    return jsonb_build_object('ok', false, 'error', '这个档位只能用现金买，宝石支付只对最高档会员开放');
  end if;

  select * into u from public.app_users where id = u.id for update;

  if it.plan_id is not null then
    select t.idx, coalesce(t.shop_quota, 0) into item_idx, quota
      from (select p.*, (row_number() over (order by p.sort, p.created_at) - 1) as idx
              from public.app_member_plans p) t where t.id = it.plan_id;
    item_idx := coalesce(item_idx, -1);
    if item_idx > my_idx then return jsonb_build_object('ok', false, 'error', '这个商品只有更高档的会员才能买'); end if;
    if quota > 0 then
      select count(*) into used_n from public.app_shop_buys where user_id = u.id and plan_id = it.plan_id;
      if used_n >= quota then return jsonb_build_object('ok', false, 'error', '这个方案的名额用完了，找管理员重置'); end if;
    end if;
  end if;

  sale := coalesce(public._shop_sale_on(), false);
  price := case when sale then coalesce(it.price, 0)
                else coalesce(nullif(it.price_old, 0), it.price, 0) end;
  price := greatest(0, price);
  if coalesce(u.gems, 0) < price then
    return jsonb_build_object('ok', false, 'error', '宝石不够，还差 ' || (price - coalesce(u.gems, 0)) || ' 颗');
  end if;
  newgems := coalesce(u.gems, 0) - price;
  update public.app_users set gems = newgems where id = u.id;
  insert into public.app_shop_buys (user_id, item_id, plan_id, price) values (u.id, it.id, it.plan_id, price);
  if it.effect = 'protect' then
    update public.app_users set protect_owned = coalesce(protect_owned, 0) + 1 where id = u.id;
  end if;
  select count(*) into used_n from public.app_shop_buys where user_id = u.id and item_id = it.id;
  return jsonb_build_object('ok', true, 'gems', newgems, 'price', price, 'sale', sale,
    'owned', used_n, 'effect', it.effect,
    'used', (select count(*) from public.app_shop_buys where user_id = u.id and plan_id is not distinct from it.plan_id),
    'quota', quota);
end $$;
revoke all on function public.api_shop_buy_item(text, uuid) from public;
grant execute on function public.api_shop_buy_item(text, uuid) to anon, authenticated;

select '✅ v64 免费档商品全员可宝石买 已就绪' as result;


-- ==================== [0063] v65_管理端改生日.sql ====================

-- v65 管理端改别人的生日
create or replace function public.api_admin_set_birthday(
  p_token text, p_user_id uuid, p_year int, p_month int, p_day int)
returns jsonb language plpgsql security definer set search_path = public, extensions
as $$
declare u public.app_users; y int; m int; d int;
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录'); end if;
  if u.role not in ('admin', 'staff') then return jsonb_build_object('ok', false, 'error', '没有权限'); end if;
  if p_user_id is null then return jsonb_build_object('ok', false, 'error', '先选一个人'); end if;

  y := nullif(p_year, 0);
  m := nullif(p_month, 0);
  d := nullif(p_day, 0);
  if y is not null and (y < 1990 or y > 2025) then
    return jsonb_build_object('ok', false, 'error', '年份看着不对');
  end if;
  if m is not null and (m < 1 or m > 12) then
    return jsonb_build_object('ok', false, 'error', '月份要是 1-12');
  end if;
  if d is not null and (d < 1 or d > 31) then
    return jsonb_build_object('ok', false, 'error', '日期要是 1-31');
  end if;
  if y is null and (m is not null or d is not null) then
    return jsonb_build_object('ok', false, 'error', '只填月日的话也要选年份');
  end if;

  update public.app_users
     set birth_year = y, birth_month = m, birth_day = d, birthday_set_at = now()
   where id = p_user_id;
  if not found then return jsonb_build_object('ok', false, 'error', '这个账号不在了'); end if;
  return jsonb_build_object('ok', true, 'year', y, 'month', m, 'day', d);
end $$;
revoke all on function public.api_admin_set_birthday(text, uuid, int, int, int) from public;
grant execute on function public.api_admin_set_birthday(text, uuid, int, int, int) to anon, authenticated;

select '✅ v65 管理端改生日 已就绪' as result;


-- ==================== [0064] v66_软件市场.sql ====================

-- ============================================================
-- v66 · 其他 xkyctp 软件（应用市场）
-- ------------------------------------------------------------
-- 1) app_apps：应用（名称 + 介绍）
-- 2) app_app_variants：每个应用下的类型（安卓/苹果/鸿蒙/Mac/Windows），
--    每种类型单独价格、小字、安装包（直传地址或外链）
-- 3) app_app_orders：下单记录（线下收款，管理员确认）
-- 4) 用户端：api_apps_list / api_app_order
-- 5) 管理端：api_admin_apps / api_admin_app_save / api_admin_app_delete /
--            api_admin_app_orders / api_admin_app_order_decide
-- 确认收款后才返回安装包地址。
-- 可重复执行。
-- ============================================================

create table if not exists public.app_apps (
  id         uuid        primary key default gen_random_uuid(),
  name       text        not null,
  intro      text        not null default '',
  cover_url  text        not null default '',
  on_sale    boolean     not null default true,
  sort       int         not null default 100,
  created_at timestamptz not null default now()
);
alter table public.app_apps enable row level security;
revoke all on public.app_apps from anon, authenticated;

create table if not exists public.app_app_variants (
  id        uuid        primary key default gen_random_uuid(),
  app_id    uuid        not null references public.app_apps(id) on delete cascade,
  kind      text        not null,              -- apk | ios | harmony | mac | win
  price     numeric(10,2) not null default 0,
  note      text        not null default '',
  pkg_url   text        not null default '',   -- 直传地址或外链
  is_link   boolean     not null default false,
  sort      int         not null default 100
);
create index if not exists app_app_variants_app_idx on public.app_app_variants (app_id, sort);
alter table public.app_app_variants enable row level security;
revoke all on public.app_app_variants from anon, authenticated;

create table if not exists public.app_app_orders (
  id         bigserial   primary key,
  user_id    uuid        not null,
  app_id     uuid,
  variant_id uuid,
  price      numeric(10,2) not null default 0,
  status     text        not null default 'pending',   -- pending | paid | cancel
  at         timestamptz not null default now(),
  decided_at timestamptz,
  decided_by uuid
);
create index if not exists app_app_orders_user_idx on public.app_app_orders (user_id, at desc);
create index if not exists app_app_orders_status_idx on public.app_app_orders (status, at desc);
alter table public.app_app_orders enable row level security;
revoke all on public.app_app_orders from anon, authenticated;

-- ------------------------------------------------------------
-- 用户端：应用列表（含各类型、价格、我的订单状态）
-- ------------------------------------------------------------
create or replace function public.api_apps_list(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  apps  jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', a.id,
           'name', a.name,
           'intro', a.intro,
           'cover_url', a.cover_url,
           'variants', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', v.id,
                      'kind', v.kind,
                      'price', v.price,
                      'note', v.note,
                      'pkg_url', case when paid.id is not null then v.pkg_url else '' end,
                      'is_link', v.is_link,
                      'pending', exists (select 1 from public.app_app_orders o
                                          where o.variant_id = v.id and o.user_id = u.id and o.status = 'pending'),
                      'paid', (paid.id is not null)
                    ) order by v.sort, v.id)
               from public.app_app_variants v
               left join lateral (
                 select o.id from public.app_app_orders o
                  where o.variant_id = v.id and o.user_id = u.id and o.status = 'paid'
                  limit 1
               ) paid on true
              where v.app_id = a.id
           ), '[]'::jsonb)
         ) order by a.sort, a.created_at), '[]'::jsonb)
    into apps
    from public.app_apps a
   where a.on_sale;

  return jsonb_build_object('ok', true, 'items', apps);
end
$$;

revoke all on function public.api_apps_list(text) from public;
grant execute on function public.api_apps_list(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 用户端：下单（线下收款）
-- ------------------------------------------------------------
create or replace function public.api_app_order(p_token text, p_variant_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u   public.app_users;
  v   public.app_app_variants;
  a   public.app_apps;
  oid uuid;
  pend int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into v from public.app_app_variants where id = p_variant_id;
  if v.id is null then
    return jsonb_build_object('ok', false, 'error', '这个类型不在了');
  end if;

  select * into a from public.app_apps where id = v.app_id;
  if a.id is null or not a.on_sale then
    return jsonb_build_object('ok', false, 'error', '这个应用已经下架了');
  end if;

  if exists (select 1 from public.app_app_orders o
              where o.variant_id = v.id and o.user_id = u.id and o.status = 'paid') then
    return jsonb_build_object('ok', false, 'error', '你已经买过这个了');
  end if;

  select count(*) into pend from public.app_app_orders
   where variant_id = v.id and user_id = u.id and status = 'pending';
  if pend > 0 then
    return jsonb_build_object('ok', false, 'error', '已经下过单了，等管理员确认收款');
  end if;

  insert into public.app_app_orders (user_id, app_id, variant_id, price, status)
  values (u.id, v.app_id, v.id, coalesce(v.price, 0), 'pending')
  returning id::text into oid;

  return jsonb_build_object('ok', true, 'order_id', oid,
    'price', v.price, 'name', a.name, 'kind', v.kind);
end
$$;

revoke all on function public.api_app_order(text, uuid) from public;
grant execute on function public.api_app_order(text, uuid) to anon, authenticated;

-- ------------------------------------------------------------
-- 管理端：列表（含下架、所有类型、已卖数量）
-- ------------------------------------------------------------
create or replace function public.api_admin_apps(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  apps jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if u.role not in ('admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', a.id, 'name', a.name, 'intro', a.intro,
           'cover_url', a.cover_url, 'on_sale', a.on_sale, 'sort', a.sort,
           'variants', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', v.id, 'kind', v.kind, 'price', v.price, 'note', v.note,
                      'pkg_url', v.pkg_url, 'is_link', v.is_link,
                      'sold', (select count(*) from public.app_app_orders o
                                where o.variant_id = v.id and o.status = 'paid')
                    ) order by v.sort, v.id)
               from public.app_app_variants v where v.app_id = a.id
           ), '[]'::jsonb)
         ) order by a.sort, a.created_at), '[]'::jsonb)
    into apps
    from public.app_apps a;

  return jsonb_build_object('ok', true, 'items', apps);
end
$$;

revoke all on function public.api_admin_apps(text) from public;
grant execute on function public.api_admin_apps(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 管理端：新建 / 编辑（类型整组覆盖）
-- ------------------------------------------------------------
create or replace function public.api_admin_app_save(
  p_token  text,
  p_id     uuid,
  p_name   text,
  p_intro  text,
  p_cover  text,
  p_on_sale boolean,
  p_sort   int,
  p_variants jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  nm    text;
  aid   uuid;
  it    jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if u.role not in ('admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;

  nm := left(trim(coalesce(p_name, '')), 40);
  if nm = '' then
    return jsonb_build_object('ok', false, 'error', '应用名字要填');
  end if;

  if p_id is null then
    insert into public.app_apps (name, intro, cover_url, on_sale, sort)
    values (nm, left(coalesce(p_intro, ''), 4000), coalesce(p_cover, ''),
            coalesce(p_on_sale, true), coalesce(p_sort, 100))
    returning id into aid;
  else
    aid := p_id;
    update public.app_apps
       set name = nm,
           intro = left(coalesce(p_intro, ''), 4000),
           cover_url = coalesce(p_cover, cover_url),
           on_sale = coalesce(p_on_sale, true),
           sort = coalesce(p_sort, sort)
     where id = p_id;
    if not found then
      return jsonb_build_object('ok', false, 'error', '这个应用不在了');
    end if;
    delete from public.app_app_variants where app_id = p_id;
  end if;

  if p_variants is not null and jsonb_typeof(p_variants) = 'array' then
    for it in select * from jsonb_array_elements(p_variants) loop
      insert into public.app_app_variants (app_id, kind, price, note, pkg_url, is_link, sort)
      values (
        aid,
        left(coalesce(it->>'kind', ''), 20),
        greatest(0, coalesce((it->>'price')::numeric, 0)),
        left(coalesce(it->>'note', ''), 60),
        coalesce(it->>'pkg_url', ''),
        coalesce((it->>'is_link')::boolean, false),
        coalesce((it->>'sort')::int, 100)
      );
    end loop;
  end if;

  return jsonb_build_object('ok', true, 'id', aid);
end
$$;

revoke all on function public.api_admin_app_save(text, uuid, text, text, text, boolean, int, jsonb) from public;
grant execute on function public.api_admin_app_save(text, uuid, text, text, text, boolean, int, jsonb) to anon, authenticated;

create or replace function public.api_admin_app_delete(p_token text, p_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare u public.app_users;
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期'); end if;
  if u.role not in ('admin', 'staff') then return jsonb_build_object('ok', false, 'error', '没有权限'); end if;
  delete from public.app_apps where id = p_id;
  return jsonb_build_object('ok', true);
end
$$;
revoke all on function public.api_admin_app_delete(text, uuid) from public;
grant execute on function public.api_admin_app_delete(text, uuid) to anon, authenticated;

-- ------------------------------------------------------------
-- 管理端：待确认订单
-- ------------------------------------------------------------
create or replace function public.api_admin_app_orders(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  items jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期'); end if;
  if u.role not in ('admin', 'staff') then return jsonb_build_object('ok', false, 'error', '没有权限'); end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', o.id::text,
           'app', coalesce(a.name, '应用已删'),
           'kind', coalesce(v.kind, ''),
           'who', coalesce(au.display_name, au.username, '同学'),
           'username', coalesce(au.username, ''),
           'price', o.price,
           'at', to_char(o.at, 'MM-DD HH24:MI')
         ) order by o.at desc), '[]'::jsonb)
    into items
    from public.app_app_orders o
    left join public.app_apps a on a.id = o.app_id
    left join public.app_app_variants v on v.id = o.variant_id
    left join public.app_users au on au.id = o.user_id
   where o.status = 'pending';

  return jsonb_build_object('ok', true, 'items', items);
end
$$;
revoke all on function public.api_admin_app_orders(text) from public;
grant execute on function public.api_admin_app_orders(text) to anon, authenticated;

create or replace function public.api_admin_app_order_decide(p_token text, p_id uuid, p_ok boolean)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  o public.app_app_orders;
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期'); end if;
  if u.role not in ('admin', 'staff') then return jsonb_build_object('ok', false, 'error', '没有权限'); end if;

  select * into o from public.app_app_orders where id = p_id for update;
  if o.id is null then return jsonb_build_object('ok', false, 'error', '这个订单不在了'); end if;
  if o.status <> 'pending' then return jsonb_build_object('ok', false, 'error', '这单已经处理过了'); end if;

  update public.app_app_orders
     set status = case when coalesce(p_ok, false) then 'paid' else 'cancel' end,
         decided_at = now(), decided_by = u.id
   where id = o.id;

  return jsonb_build_object('ok', true, 'status', case when coalesce(p_ok, false) then 'paid' else 'cancel' end);
end
$$;
revoke all on function public.api_admin_app_order_decide(text, uuid, boolean) from public;
grant execute on function public.api_admin_app_order_decide(text, uuid, boolean) to anon, authenticated;

select '✅ v66 其他 xkyctp 软件 已就绪' as result;


-- ==================== [0065] v67_应用下单修复.sql ====================

-- v67 修复应用下单报错（订单号类型）+ 价格小数确保两位
create or replace function public.api_app_order(p_token text, p_variant_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  v    public.app_app_variants;
  a    public.app_apps;
  oid  text;
  pend int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into v from public.app_app_variants where id = p_variant_id;
  if v.id is null then
    return jsonb_build_object('ok', false, 'error', '这个类型不在了');
  end if;

  select * into a from public.app_apps where id = v.app_id;
  if a.id is null or not a.on_sale then
    return jsonb_build_object('ok', false, 'error', '这个应用已经下架了');
  end if;

  if exists (select 1 from public.app_app_orders o
              where o.variant_id = v.id and o.user_id = u.id and o.status = 'paid') then
    return jsonb_build_object('ok', false, 'error', '你已经买过这个了');
  end if;

  select count(*) into pend from public.app_app_orders
   where variant_id = v.id and user_id = u.id and status = 'pending';
  if pend > 0 then
    return jsonb_build_object('ok', false, 'error', '已经下过单了，等管理员确认收款');
  end if;

  insert into public.app_app_orders (user_id, app_id, variant_id, price, status)
  values (u.id, v.app_id, v.id, round(greatest(0, coalesce(v.price, 0)), 2), 'pending')
  returning id::text into oid;

  return jsonb_build_object('ok', true, 'order_id', oid,
    'price', round(greatest(0, coalesce(v.price, 0)), 2), 'name', a.name, 'kind', v.kind);
end
$$;

revoke all on function public.api_app_order(text, uuid) from public;
grant execute on function public.api_app_order(text, uuid) to anon, authenticated;

select '✅ v67 应用下单修复 已就绪' as result;


-- ==================== [0066] v68_应用截图.sql ====================

-- v68 应用支持多张截图
alter table public.app_apps add column if not exists shots jsonb not null default '[]'::jsonb;

create or replace function public.api_apps_list(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  apps jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', a.id, 'name', a.name, 'intro', a.intro,
           'cover_url', a.cover_url, 'shots', coalesce(a.shots, '[]'::jsonb),
           'variants', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', v.id, 'kind', v.kind, 'price', v.price, 'note', v.note,
                      'pkg_url', case when paid.id is not null then v.pkg_url else '' end,
                      'is_link', v.is_link,
                      'pending', exists (select 1 from public.app_app_orders o
                                          where o.variant_id = v.id and o.user_id = u.id and o.status = 'pending'),
                      'paid', (paid.id is not null)
                    ) order by v.sort, v.id)
               from public.app_app_variants v
               left join lateral (
                 select o.id from public.app_app_orders o
                  where o.variant_id = v.id and o.user_id = u.id and o.status = 'paid' limit 1
               ) paid on true
              where v.app_id = a.id
           ), '[]'::jsonb)
         ) order by a.sort, a.created_at), '[]'::jsonb)
    into apps
    from public.app_apps a
   where a.on_sale;

  return jsonb_build_object('ok', true, 'items', apps);
end
$$;
revoke all on function public.api_apps_list(text) from public;
grant execute on function public.api_apps_list(text) to anon, authenticated;

create or replace function public.api_admin_apps(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  apps jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期'); end if;
  if u.role not in ('admin', 'staff') then return jsonb_build_object('ok', false, 'error', '没有权限'); end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', a.id, 'name', a.name, 'intro', a.intro,
           'cover_url', a.cover_url, 'shots', coalesce(a.shots, '[]'::jsonb),
           'on_sale', a.on_sale, 'sort', a.sort,
           'variants', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', v.id, 'kind', v.kind, 'price', v.price, 'note', v.note,
                      'pkg_url', v.pkg_url, 'is_link', v.is_link,
                      'sold', (select count(*) from public.app_app_orders o
                                where o.variant_id = v.id and o.status = 'paid')
                    ) order by v.sort, v.id)
               from public.app_app_variants v where v.app_id = a.id
           ), '[]'::jsonb)
         ) order by a.sort, a.created_at), '[]'::jsonb)
    into apps
    from public.app_apps a;

  return jsonb_build_object('ok', true, 'items', apps);
end
$$;
revoke all on function public.api_admin_apps(text) from public;
grant execute on function public.api_admin_apps(text) to anon, authenticated;

create or replace function public.api_admin_app_save(
  p_token text, p_id uuid, p_name text, p_intro text, p_cover text,
  p_on_sale boolean, p_sort int, p_variants jsonb, p_shots jsonb default '[]'::jsonb)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u   public.app_users;
  nm  text;
  aid uuid;
  it  jsonb;
  sh  jsonb := case when p_shots is null then '[]'::jsonb else p_shots end;
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期'); end if;
  if u.role not in ('admin', 'staff') then return jsonb_build_object('ok', false, 'error', '没有权限'); end if;

  nm := left(trim(coalesce(p_name, '')), 40);
  if nm = '' then return jsonb_build_object('ok', false, 'error', '应用名字要填'); end if;
  if jsonb_typeof(sh) <> 'array' then sh := '[]'::jsonb; end if;

  if p_id is null then
    insert into public.app_apps (name, intro, cover_url, on_sale, sort, shots)
    values (nm, left(coalesce(p_intro, ''), 4000), coalesce(p_cover, ''),
            coalesce(p_on_sale, true), coalesce(p_sort, 100), sh)
    returning id into aid;
  else
    aid := p_id;
    update public.app_apps
       set name = nm, intro = left(coalesce(p_intro, ''), 4000),
           cover_url = coalesce(p_cover, cover_url),
           on_sale = coalesce(p_on_sale, true),
           sort = coalesce(p_sort, sort),
           shots = sh
     where id = p_id;
    if not found then return jsonb_build_object('ok', false, 'error', '这个应用不在了'); end if;
    delete from public.app_app_variants where app_id = p_id;
  end if;

  if p_variants is not null and jsonb_typeof(p_variants) = 'array' then
    for it in select * from jsonb_array_elements(p_variants) loop
      insert into public.app_app_variants (app_id, kind, price, note, pkg_url, is_link, sort)
      values (aid, left(coalesce(it->>'kind', ''), 20),
              round(greatest(0, coalesce((it->>'price')::numeric, 0)), 2),
              left(coalesce(it->>'note', ''), 60),
              coalesce(it->>'pkg_url', ''),
              coalesce((it->>'is_link')::boolean, false),
              coalesce((it->>'sort')::int, 100));
    end loop;
  end if;

  return jsonb_build_object('ok', true, 'id', aid);
end
$$;
revoke all on function public.api_admin_app_save(text, uuid, text, text, text, boolean, int, jsonb, jsonb) from public;
grant execute on function public.api_admin_app_save(text, uuid, text, text, text, boolean, int, jsonb, jsonb) to anon, authenticated;

drop function if exists public.api_admin_app_save(text, uuid, text, text, text, boolean, int, jsonb);

select '✅ v68 应用截图 已就绪' as result;


-- ==================== [0067] v69_订单确认修复.sql ====================

-- v69 修复：应用/商城 现金订单确认报错（订单号是 bigint，函数参数却是 uuid）
create or replace function public.api_admin_app_order_decide(p_token text, p_id text, p_ok boolean)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  o public.app_app_orders;
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期'); end if;
  if u.role not in ('admin', 'staff') then return jsonb_build_object('ok', false, 'error', '没有权限'); end if;

  select * into o from public.app_app_orders where id = p_id::bigint for update;
  if o.id is null then return jsonb_build_object('ok', false, 'error', '这个订单不在了'); end if;
  if o.status <> 'pending' then return jsonb_build_object('ok', false, 'error', '这单已经处理过了'); end if;

  update public.app_app_orders
     set status = case when coalesce(p_ok, false) then 'paid' else 'cancel' end,
         decided_at = now(), decided_by = u.id
   where id = o.id;

  return jsonb_build_object('ok', true, 'status', case when coalesce(p_ok, false) then 'paid' else 'cancel' end);
end
$$;

drop function if exists public.api_admin_app_order_decide(text, uuid, boolean);
revoke all on function public.api_admin_app_order_decide(text, text, boolean) from public;
grant execute on function public.api_admin_app_order_decide(text, text, boolean) to anon, authenticated;

-- 商城现金订单同样的问题
create or replace function public.api_admin_shop_order_decide(p_token text, p_id text, p_ok boolean)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  o public.app_shop_orders;
  it public.app_shop_items;
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期'); end if;
  if u.role not in ('admin', 'staff') then return jsonb_build_object('ok', false, 'error', '没有权限'); end if;

  select * into o from public.app_shop_orders where id = p_id::bigint for update;
  if o.id is null then return jsonb_build_object('ok', false, 'error', '这个订单不在了'); end if;
  if o.status <> 'pending' then return jsonb_build_object('ok', false, 'error', '这单已经处理过了'); end if;

  if not coalesce(p_ok, false) then
    update public.app_shop_orders
       set status = 'cancel', decided_at = now(), decided_by = u.id
     where id = o.id;
    return jsonb_build_object('ok', true, 'status', 'cancel');
  end if;

  select * into it from public.app_shop_items where id = o.item_id;

  update public.app_shop_orders
     set status = 'paid', decided_at = now(), decided_by = u.id
   where id = o.id;

  insert into public.app_shop_buys (user_id, item_id, plan_id, price)
  values (o.user_id, o.item_id, coalesce(it.plan_id, null), o.price);

  if it.id is not null and it.effect = 'protect' then
    update public.app_users set protect_owned = coalesce(protect_owned, 0) + 1 where id = o.user_id;
  end if;

  return jsonb_build_object('ok', true, 'status', 'paid');
end
$$;

drop function if exists public.api_admin_shop_order_decide(text, uuid, boolean);
revoke all on function public.api_admin_shop_order_decide(text, text, boolean) from public;
grant execute on function public.api_admin_shop_order_decide(text, text, boolean) to anon, authenticated;

select '✅ v69 订单确认修复 已就绪' as result;


-- ==================== [0068] v70_排序调整.sql ====================

-- ============================================================
-- v70 · 管理端调整商品 / 应用顺序
-- ------------------------------------------------------------
-- 1) api_admin_shop_sort(p_token, p_ids)：按数组顺序重写商品 sort
-- 2) api_admin_app_sort(p_token, p_ids)：按数组顺序重写应用 sort
-- 只改 sort 一个字段，价格、上架、档位、安装包都不动。
-- 写入规则：10, 20, 30 ……（越靠前越小）。
-- 可重复执行。
-- ============================================================

-- ---------- 商品 ----------
create or replace function public.api_admin_shop_sort(p_token text, p_ids jsonb)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  x text;
  i int := 0;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if u.role not in ('admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;
  if p_ids is null or jsonb_typeof(p_ids) <> 'array' then
    return jsonb_build_object('ok', false, 'error', '数据不对，刷新后再试');
  end if;

  for x in select jsonb_array_elements_text(p_ids) loop
    i := i + 1;
    update public.app_shop_items
       set sort = i * 10
     where id::text = x;
  end loop;

  return jsonb_build_object('ok', true, 'n', i);
end
$$;

revoke all on function public.api_admin_shop_sort(text, jsonb) from public;
grant execute on function public.api_admin_shop_sort(text, jsonb) to anon, authenticated;

-- ---------- 应用 ----------
create or replace function public.api_admin_app_sort(p_token text, p_ids jsonb)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  x text;
  i int := 0;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if u.role not in ('admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;
  if p_ids is null or jsonb_typeof(p_ids) <> 'array' then
    return jsonb_build_object('ok', false, 'error', '数据不对，刷新后再试');
  end if;

  for x in select jsonb_array_elements_text(p_ids) loop
    i := i + 1;
    update public.app_apps
       set sort = i * 10
     where id::text = x;
  end loop;

  return jsonb_build_object('ok', true, 'n', i);
end
$$;

revoke all on function public.api_admin_app_sort(text, jsonb) from public;
grant execute on function public.api_admin_app_sort(text, jsonb) to anon, authenticated;

select '✅ v70 排序调整 已就绪' as result;


-- ==================== [0069] v71_订单确认提醒.sql ====================

-- ============================================================
-- v71 · 订单确认后给买家发站内信
-- ------------------------------------------------------------
-- 1) api_admin_app_order_decide：确认收款后，给买家发一封「软件已开通」
-- 2) api_admin_shop_order_decide：确认收款后，给买家发一封「商品已到账」
-- 站内信是「只发给这一个人」的那种（to_all = false + app_mail_targets）。
-- 可重复执行。
-- ============================================================

-- ---------- 应用订单 ----------
create or replace function public.api_admin_app_order_decide(p_token text, p_id text, p_ok boolean)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  o    public.app_app_orders;
  a    public.app_apps;
  v    public.app_app_variants;
  mid  uuid;
  body text;
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期'); end if;
  if u.role not in ('admin', 'staff') then return jsonb_build_object('ok', false, 'error', '没有权限'); end if;

  select * into o from public.app_app_orders where id = p_id::bigint for update;
  if o.id is null then return jsonb_build_object('ok', false, 'error', '这个订单不在了'); end if;
  if o.status <> 'pending' then return jsonb_build_object('ok', false, 'error', '这单已经处理过了'); end if;

  update public.app_app_orders
     set status = case when coalesce(p_ok, false) then 'paid' else 'cancel' end,
         decided_at = now(), decided_by = u.id
   where id = o.id;

  if coalesce(p_ok, false) then
    select * into a from public.app_apps where id = o.app_id;
    select * into v from public.app_app_variants where id = o.variant_id;

    body := '你买的「' || coalesce(a.name, '软件') || '」' ||
            case v.kind
              when 'apk' then '（安卓）'
              when 'ios' then '（苹果）'
              when 'harmony' then '（鸿蒙）'
              when 'mac' then '（Mac）'
              when 'win' then '（Windows）'
              when 'linux' then '（Linux）'
              else ''
            end ||
            ' 管理员已经确认收款。' || E'\n\n' ||
            '现在可以下载了：打开「更多 → 其他 xkyctp 软件」，点开这个应用，' ||
            '在对应类型那一行点「下载」就行。';

    insert into public.app_mails (subject, body, allow_reply, to_all, created_by)
    values ('软件已开通：' || coalesce(a.name, '软件'), body, false, false, '系统')
    returning id into mid;

    insert into public.app_mail_targets (mail_id, user_id) values (mid, o.user_id);
  end if;

  return jsonb_build_object('ok', true, 'status', case when coalesce(p_ok, false) then 'paid' else 'cancel' end);
end
$$;

drop function if exists public.api_admin_app_order_decide(text, uuid, boolean);
revoke all on function public.api_admin_app_order_decide(text, text, boolean) from public;
grant execute on function public.api_admin_app_order_decide(text, text, boolean) to anon, authenticated;

-- ---------- 商城现金订单 ----------
create or replace function public.api_admin_shop_order_decide(p_token text, p_id text, p_ok boolean)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  o    public.app_shop_orders;
  it   public.app_shop_items;
  mid  uuid;
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期'); end if;
  if u.role not in ('admin', 'staff') then return jsonb_build_object('ok', false, 'error', '没有权限'); end if;

  select * into o from public.app_shop_orders where id = p_id::bigint for update;
  if o.id is null then return jsonb_build_object('ok', false, 'error', '这个订单不在了'); end if;
  if o.status <> 'pending' then return jsonb_build_object('ok', false, 'error', '这单已经处理过了'); end if;

  if not coalesce(p_ok, false) then
    update public.app_shop_orders
       set status = 'cancel', decided_at = now(), decided_by = u.id
     where id = o.id;
    return jsonb_build_object('ok', true, 'status', 'cancel');
  end if;

  select * into it from public.app_shop_items where id = o.item_id;

  update public.app_shop_orders
     set status = 'paid', decided_at = now(), decided_by = u.id
   where id = o.id;

  insert into public.app_shop_buys (user_id, item_id, plan_id, price)
  values (o.user_id, o.item_id, coalesce(it.plan_id, null), o.price);

  if it.id is not null and it.effect = 'protect' then
    update public.app_users set protect_owned = coalesce(protect_owned, 0) + 1 where id = o.user_id;
  end if;

  insert into public.app_mails (subject, body, allow_reply, to_all, created_by)
  values ('商品已到账：' || coalesce(it.name, '商品'),
          '你现金购买的「' || coalesce(it.name, '商品') || '」管理员已经确认收款，已经记到你的账号里了。' ||
          E'\n\n' || '可以在「商城」里看到「已拥有」。',
          false, false, '系统')
  returning id into mid;

  insert into public.app_mail_targets (mail_id, user_id) values (mid, o.user_id);

  return jsonb_build_object('ok', true, 'status', 'paid');
end
$$;

drop function if exists public.api_admin_shop_order_decide(text, uuid, boolean);
revoke all on function public.api_admin_shop_order_decide(text, text, boolean) from public;
grant execute on function public.api_admin_shop_order_decide(text, text, boolean) to anon, authenticated;

select '✅ v71 订单确认发站内信 已就绪' as result;


-- ==================== [0070] v72_邮箱绑定.sql ====================

-- ============================================================
-- v72 · 邮箱绑定（验证码邮件）
-- ------------------------------------------------------------
-- 1) app_users 增加 email / email_at
-- 2) app_email_codes：每个账号一条待验证的验证码（15 分钟有效）
-- 3) api_email_status       查当前绑定的邮箱
-- 4) api_email_send_code    生成 6 位验证码（前端用推送链接发邮件）
-- 5) api_email_bind         校验验证码并绑定
-- 说明：邮件由前端调用 push.spug.cc 的模板链接发送，所以验证码会返回给
--       当前登录的本人；数据库只负责生成、限频和校验。
-- 可重复执行。
-- ============================================================

alter table public.app_users add column if not exists email    text default '';
alter table public.app_users add column if not exists email_at timestamptz;

update public.app_users set email = '' where email is null;
alter table public.app_users alter column email set default '';

-- 一个邮箱只能绑一个账号（空串不算）
create unique index if not exists app_users_email_uniq
  on public.app_users (lower(email)) where coalesce(email, '') <> '';

create table if not exists public.app_email_codes (
  user_id    uuid        primary key references public.app_users(id) on delete cascade,
  email      text        not null,
  code       text        not null,
  tries      int         not null default 0,
  expires_at timestamptz not null,
  sent_at    timestamptz not null default now()
);
alter table public.app_email_codes enable row level security;
revoke all on public.app_email_codes from anon, authenticated;

-- ------------------------------------------------------------
-- 查状态
-- ------------------------------------------------------------
create or replace function public.api_email_status(p_token text)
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
  return jsonb_build_object(
    'ok', true,
    'email', coalesce(u.email, ''),
    'email_at', case when u.email_at is null then null
                    else to_char(u.email_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI') end
  );
end
$$;
revoke all on function public.api_email_status(text) from public;
grant execute on function public.api_email_status(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 发验证码（只生成，不真发邮件）
-- ------------------------------------------------------------
create or replace function public.api_email_send_code(p_token text, p_email text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  c    public.app_email_codes;
  v    text;
  vc   text;
  wait int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if u.status <> 'active' then
    return jsonb_build_object('ok', false, 'error', '这个账号已被停用');
  end if;

  v := lower(trim(coalesce(p_email, '')));
  if v = '' then
    return jsonb_build_object('ok', false, 'error', '请先填邮箱');
  end if;
  if length(v) > 120 or v !~ '^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$' then
    return jsonb_build_object('ok', false, 'error', '邮箱格式不对');
  end if;
  if exists (select 1 from public.app_users x
              where lower(coalesce(x.email, '')) = v and x.id <> u.id) then
    return jsonb_build_object('ok', false, 'error', '这个邮箱已经绑定了别的账号');
  end if;

  select * into c from public.app_email_codes where user_id = u.id;
  if c.user_id is not null then
    wait := greatest(0, 60 - floor(extract(epoch from (now() - c.sent_at)))::int);
    if wait > 0 then
      return jsonb_build_object('ok', false, 'error', '发得太快了，' || wait || ' 秒后再试', 'wait', wait);
    end if;
  end if;

  vc := lpad((floor(random() * 1000000))::int::text, 6, '0');

  insert into public.app_email_codes as t (user_id, email, code, tries, expires_at, sent_at)
  values (u.id, v, vc, 0, now() + interval '15 minutes', now())
  on conflict (user_id) do update
    set email = excluded.email, code = excluded.code, tries = 0,
        expires_at = excluded.expires_at, sent_at = excluded.sent_at;

  return jsonb_build_object('ok', true, 'email', v, 'code', vc, 'minute', 15);
end
$$;
revoke all on function public.api_email_send_code(text, text) from public;
grant execute on function public.api_email_send_code(text, text) to anon, authenticated;

-- ------------------------------------------------------------
-- 校验并绑定
-- ------------------------------------------------------------
create or replace function public.api_email_bind(p_token text, p_email text, p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  c public.app_email_codes;
  v text;
  k text;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v := lower(trim(coalesce(p_email, '')));
  k := trim(coalesce(p_code, ''));

  select * into c from public.app_email_codes where user_id = u.id for update;
  if c.user_id is null then
    return jsonb_build_object('ok', false, 'error', '先点「获取验证码」');
  end if;
  if lower(c.email) <> v then
    return jsonb_build_object('ok', false, 'error', '邮箱和收验证码的不一样，重新获取');
  end if;
  if c.expires_at <= now() then
    delete from public.app_email_codes where user_id = u.id;
    return jsonb_build_object('ok', false, 'error', '验证码过期了，重新获取');
  end if;
  if c.tries >= 6 then
    delete from public.app_email_codes where user_id = u.id;
    return jsonb_build_object('ok', false, 'error', '错太多次了，重新获取验证码');
  end if;
  if c.code <> k then
    update public.app_email_codes set tries = tries + 1 where user_id = u.id;
    return jsonb_build_object('ok', false, 'error', '验证码不对，还可以试 ' || (5 - c.tries) || ' 次');
  end if;

  if exists (select 1 from public.app_users x
              where lower(coalesce(x.email, '')) = v and x.id <> u.id) then
    return jsonb_build_object('ok', false, 'error', '这个邮箱已经绑定了别的账号');
  end if;

  update public.app_users set email = v, email_at = now() where id = u.id;
  delete from public.app_email_codes where user_id = u.id;

  return jsonb_build_object('ok', true, 'email', v);
end
$$;
revoke all on function public.api_email_bind(text, text, text) from public;
grant execute on function public.api_email_bind(text, text, text) to anon, authenticated;

select '✅ v72 邮箱绑定 已就绪' as result;


-- ==================== [0071] v73_免费领取.sql ====================

-- ============================================================
-- v73 · 免费软件直接领取
-- ------------------------------------------------------------
-- 1) api_app_claim(p_token, p_variant_id)：免费类型点「领取」直接入库，
--    不生成待确认订单，管理端收不到。
-- 2) api_app_order：付费类型专用；免费的被拦住，提示去点「领取」。
-- 领取记录仍然是 app_app_orders 里一条 status='paid'、price=0 的记录，
-- 这样 api_apps_list 的 paid / pkg_url 逻辑不用改。
-- 可重复执行。
-- ============================================================

-- ---------- 免费领取 ----------
create or replace function public.api_app_claim(p_token text, p_variant_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u   public.app_users;
  v   public.app_app_variants;
  a   public.app_apps;
  oid bigint;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into v from public.app_app_variants where id = p_variant_id;
  if v.id is null then
    return jsonb_build_object('ok', false, 'error', '这个类型不在了');
  end if;

  select * into a from public.app_apps where id = v.app_id;
  if a.id is null or not a.on_sale then
    return jsonb_build_object('ok', false, 'error', '这个应用已经下架了');
  end if;

  if coalesce(v.price, 0) > 0 then
    return jsonb_build_object('ok', false, 'error', '这个是付费的，点「购买」下单');
  end if;

  if exists (select 1 from public.app_app_orders o
              where o.variant_id = v.id and o.user_id = u.id and o.status = 'paid') then
    return jsonb_build_object('ok', false, 'error', '这个已经在你的软件库里了');
  end if;

  insert into public.app_app_orders (user_id, app_id, variant_id, price, status, decided_at)
  values (u.id, v.app_id, v.id, 0, 'paid', now())
  returning id into oid;

  return jsonb_build_object(
    'ok', true,
    'name', a.name,
    'kind', v.kind,
    'pkg_url', v.pkg_url,
    'is_link', coalesce(v.is_link, false)
  );
end
$$;

revoke all on function public.api_app_claim(text, uuid) from public;
grant execute on function public.api_app_claim(text, uuid) to anon, authenticated;

-- ---------- 下单：只接受付费类型 ----------
create or replace function public.api_app_order(p_token text, p_variant_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u   public.app_users;
  v   public.app_app_variants;
  a   public.app_apps;
  oid text;
  pend int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into v from public.app_app_variants where id = p_variant_id;
  if v.id is null then
    return jsonb_build_object('ok', false, 'error', '这个类型不在了');
  end if;

  select * into a from public.app_apps where id = v.app_id;
  if a.id is null or not a.on_sale then
    return jsonb_build_object('ok', false, 'error', '这个应用已经下架了');
  end if;

  if coalesce(v.price, 0) <= 0 then
    return jsonb_build_object('ok', false, 'error', '免费软件直接点「领取」就行');
  end if;

  if exists (select 1 from public.app_app_orders o
              where o.variant_id = v.id and o.user_id = u.id and o.status = 'paid') then
    return jsonb_build_object('ok', false, 'error', '你已经买过这个了');
  end if;

  select count(*) into pend from public.app_app_orders
   where variant_id = v.id and user_id = u.id and status = 'pending';
  if pend > 0 then
    return jsonb_build_object('ok', false, 'error', '已经下过单了，等管理员确认收款');
  end if;

  insert into public.app_app_orders (user_id, app_id, variant_id, price, status)
  values (u.id, v.app_id, v.id, coalesce(v.price, 0), 'pending')
  returning id::text into oid;

  return jsonb_build_object('ok', true, 'order_id', oid,
    'price', v.price, 'name', a.name, 'kind', v.kind);
end
$$;

revoke all on function public.api_app_order(text, uuid) from public;
grant execute on function public.api_app_order(text, uuid) to anon, authenticated;

select '✅ v73 免费软件领取 已就绪' as result;


-- ==================== [0072] v74_邮箱登录.sql ====================

-- ============================================================
-- v74 · 邮箱验证码登录
-- ------------------------------------------------------------
-- 1) api_email_login_send(p_email)   生成登录验证码（前端用推送链接发邮件）
-- 2) api_email_login_verify(p_email, p_code)  校验并建 7 天会话
-- 用 app_email_codes 存码（和绑定邮箱共用，同一时间只保留一条）。
-- 可重复执行。
-- ============================================================

create or replace function public.api_email_login_send(p_email text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v    text;
  u    public.app_users;
  c    public.app_email_codes;
  vc   text;
  wait int;
begin
  v := lower(trim(coalesce(p_email, '')));
  if v = '' or length(v) > 120 or v !~ '^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$' then
    return jsonb_build_object('ok', false, 'error', '邮箱格式不对');
  end if;

  select * into u from public.app_users x
   where lower(coalesce(x.email, '')) = v
   limit 1;

  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '这个邮箱还没绑定账号');
  end if;
  if u.status <> 'active' then
    return jsonb_build_object('ok', false, 'error', '账号已被停用，请联系管理员');
  end if;

  select * into c from public.app_email_codes where user_id = u.id;
  if c.user_id is not null then
    wait := greatest(0, 60 - floor(extract(epoch from (now() - c.sent_at)))::int);
    if wait > 0 then
      return jsonb_build_object('ok', false, 'error', '发得太快了，' || wait || ' 秒后再试', 'wait', wait);
    end if;
  end if;

  vc := lpad((floor(random() * 1000000))::int::text, 6, '0');

  insert into public.app_email_codes as t (user_id, email, code, tries, expires_at, sent_at)
  values (u.id, v, vc, 0, now() + interval '15 minutes', now())
  on conflict (user_id) do update
    set email = excluded.email, code = excluded.code, tries = 0,
        expires_at = excluded.expires_at, sent_at = excluded.sent_at;

  return jsonb_build_object('ok', true, 'email', v, 'code', vc, 'minute', 15);
end
$$;
revoke all on function public.api_email_login_send(text) from public;
grant execute on function public.api_email_login_send(text) to anon, authenticated;

create or replace function public.api_email_login_verify(p_email text, p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v      text;
  k      text;
  u      public.app_users;
  c      public.app_email_codes;
  v_tok  text;
begin
  v := lower(trim(coalesce(p_email, '')));
  k := trim(coalesce(p_code, ''));

  if v = '' or v !~ '^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$' then
    return jsonb_build_object('ok', false, 'error', '邮箱格式不对');
  end if;
  if k !~ '^[0-9]{6}$' then
    return jsonb_build_object('ok', false, 'error', '请输入 6 位验证码');
  end if;

  select * into u from public.app_users x
   where lower(coalesce(x.email, '')) = v
   limit 1;
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '这个邮箱还没绑定账号');
  end if;
  if u.status <> 'active' then
    return jsonb_build_object('ok', false, 'error', '账号已被停用，请联系管理员');
  end if;

  select * into c from public.app_email_codes where user_id = u.id;
  if c.user_id is null then
    return jsonb_build_object('ok', false, 'error', '验证码已过期，请重新获取');
  end if;
  if lower(c.email) <> v then
    return jsonb_build_object('ok', false, 'error', '邮箱和收验证码的不一样，重新获取');
  end if;
  if c.expires_at <= now() or coalesce(c.tries, 0) >= 6 then
    delete from public.app_email_codes where user_id = u.id;
    return jsonb_build_object('ok', false, 'error', '验证码已过期，请重新获取');
  end if;

  if c.code <> k then
    update public.app_email_codes set tries = coalesce(tries, 0) + 1 where user_id = u.id;
    return jsonb_build_object(
      'ok', false,
      'error', '验证码不对，还可以试 ' || (5 - coalesce(c.tries, 0)) || ' 次',
      'tries_left', 5 - coalesce(c.tries, 0)
    );
  end if;

  delete from public.app_email_codes where user_id = u.id;

  delete from public.app_sessions where expires_at < now();

  v_tok := encode(extensions.gen_random_bytes(32), 'hex');
  insert into public.app_sessions (token, user_id, expires_at)
  values (v_tok, u.id, now() + interval '7 days');

  update public.app_users
     set last_login_at    = now(),
         login_count      = login_count + 1,
         login_fail_count = 0,
         locked_until     = null
   where id = u.id;

  select * into u from public.app_users x where x.id = u.id;

  return jsonb_build_object(
    'ok', true,
    'token', v_tok,
    'profile', public._profile_json(u)
  );
end
$$;
revoke all on function public.api_email_login_verify(text, text) from public;
grant execute on function public.api_email_login_verify(text, text) to anon, authenticated;

select '✅ v74 邮箱验证码登录 已就绪' as result;


-- ==================== [0073] v79_会员四档.sql ====================

-- v79 会员四档改名（Pro / Work / ProMax / HP）+ 价格写库 + 别人的档位接口
-- 幂等：重复执行不会出问题；不会删除任何方案，也不会动任何人的 member_plan_id，
-- 所以已经开通的会员一个都不会掉。

-- 1) 价格列（原来没有这一列，订单里的价格一直是空串）
alter table public.app_member_plans
  add column if not exists price numeric(10,2);

-- 2) 按老名字改名（先改名，再写价格，避免重复执行时互相影响）
update public.app_member_plans set name = 'HP'
 where name ~* 'super\s*work';
update public.app_member_plans set name = 'ProMax'
 where name ~* 'super' and name !~* 'lite|work|max';
update public.app_member_plans set name = 'Work'
 where name ~* '作业|work' and name !~* 'super|hp|promax';
update public.app_member_plans set name = 'Pro'
 where name ~* 'lite';

-- 3) 价格和档位顺序（sort 越小档位越高：HP > ProMax > Work > Pro）
update public.app_member_plans set price = 24.9, sort = 1 where name = 'HP';
update public.app_member_plans set price = 14.9, sort = 2 where name = 'ProMax';
update public.app_member_plans set price = 12.9, sort = 3 where name = 'Work';
update public.app_member_plans set price =  9.9, sort = 4 where name = 'Pro';

-- 3.1) 专属能力跟着档位走：
--      Pro     什么额外的都没有
--      Work    看作业参考答案
--      ProMax  毛玻璃底栏 + 黑橙主题
--      HP      毛玻璃 + 黑橙 + 参考答案（全都有）
update public.app_member_plans
   set glass_nav         = (name in ('ProMax', 'HP')),
       black_orange      = (name in ('ProMax', 'HP')),
       can_view_homework = (name in ('Work', 'HP'))
 where name in ('Pro', 'Work', 'ProMax', 'HP');

-- 4) 别人的档位：论坛、评论区要显示「他是哪一档」
create or replace function public.api_user_tiers(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  u   public.app_users;
  res jsonb := '{}'::jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_object_agg(x.id::text, coalesce(mp.name, '')), '{}'::jsonb)
    into res
    from public.app_users x
    left join public.app_member_plans mp on mp.id = x.member_plan_id
   where x.role is distinct from 'admin';

  return jsonb_build_object('ok', true, 'tiers', res);
end $$;

revoke all on function public.api_user_tiers(text) from public;
grant execute on function public.api_user_tiers(text) to anon, authenticated;

-- 5) 管理端不能再改价格/权益：只保留「看谁在用」
--    （前端已经把编辑入口去掉，这里再兜一层，防止旧页面还能提交）
create or replace function public.api_admin_member_plan_save(
  p_token text, p_id uuid, p_name text,
  p_glass boolean default false,
  p_homework boolean default false,
  p_black_orange boolean default false
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare u public.app_users;
begin
  u := public._session_user(p_token);
  if u.id is null or u.role <> 'admin' then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;
  return jsonb_build_object('ok', false, 'error', '会员档位已经固定，价格和权益不能再改，只能看谁在用');
end $$;

revoke all on function public.api_admin_member_plan_save(text, uuid, text, boolean, boolean, boolean) from public;
grant execute on function public.api_admin_member_plan_save(text, uuid, text, boolean, boolean, boolean) to anon, authenticated;

-- 6) 下单时允许客户端把「年卡折后价」传进来（原来的函数只会读方案表里的月价）
create or replace function public.api_order_create(
  p_token    text,
  p_plan_id  uuid,
  p_days     int,
  p_note     text default '',
  p_price    text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u       public.app_users;
  pl      public.app_member_plans;
  d       int;
  used    int;
  price   text := '';
  note    text;
  newid   bigint;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if p_plan_id is null then
    return jsonb_build_object('ok', false, 'error', '请选择一个会员方案');
  end if;

  select * into pl from public.app_member_plans where id = p_plan_id;
  if pl.id is null then
    return jsonb_build_object('ok', false, 'error', '这个会员方案已经不存在了');
  end if;

  d := coalesce(p_days, 0);
  if d < 1 or d > 3650 then
    return jsonb_build_object('ok', false, 'error', '天数要在 1-3650 之间');
  end if;

  select count(*) into used
    from public.app_orders
   where user_id = u.id and status = 'pending';
  if used >= 3 then
    return jsonb_build_object('ok', false, 'error', '已经有 3 个待处理订单，等管理员处理完再下吧');
  end if;

  /* 优先用客户端传过来的价格（年卡 8 折），没有就用方案表里的月价 */
  price := coalesce(nullif(trim(coalesce(p_price, '')), ''),
                    coalesce(to_jsonb(pl) ->> 'price', ''));
  note  := left(trim(coalesce(p_note, '')), 200);

  insert into public.app_orders (user_id, plan_id, days, price, note, status)
  values (u.id, p_plan_id, d, price, note, 'pending')
  returning id into newid;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

-- 旧的四参数版本会和新的重载打架，删掉
drop function if exists public.api_order_create(text, uuid, int, text);

revoke all on function public.api_order_create(text, uuid, int, text, text) from public;
grant execute on function public.api_order_create(text, uuid, int, text, text) to anon, authenticated;

select name, price, sort from public.app_member_plans order by sort;


-- ==================== [0074] v80_登录地点只看GPS.sql ====================

-- ============================================================
-- v80 · 管理端「查看登录地点」：只显示手机定位（GPS）
-- ------------------------------------------------------------
-- 在 v57 基础上改了两个函数：总览 / 历史都只取 city 为空（手机定位）的记录，
-- 网络定位（city 有城市名）在数据库这一层就过滤掉，前端也同步过滤。
-- 可重复执行，不影响已有的位置数据。
-- ============================================================

-- ============================================================
-- v57 · 管理端「查看登录地点」
-- ------------------------------------------------------------
-- 1) api_admin_geo_overview：每个人最近一次登录的位置（一屏看完）
-- 2) api_admin_user_geo  ：某个人登录过的所有位置（按时间倒序）
-- 依赖 v42 的 app_login_geo 表 / _session_user()
-- 可重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 一、每个人最近一次的位置
--    city 有值 = 网络定位（只能参考）；city 为空 = 手机定位（准）
-- ------------------------------------------------------------
create or replace function public.api_admin_geo_overview(p_token text)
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
  if u.role not in ('admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;

  return jsonb_build_object('ok', true, 'items', coalesce((
    select jsonb_agg(jsonb_build_object(
             'uid',  t.user_id,
             'name', coalesce(nullif(au.display_name, ''), au.username, '同学'),
             'city', coalesce(t.city, ''),
             'lat',  t.lat,
             'lng',  t.lng,
             'ip',   coalesce(t.ip, ''),
             'at',   to_char(t.at, 'MM-DD HH24:MI')
           ) order by t.at desc)
    from (
      select distinct on (g.user_id) g.*
        from public.app_login_geo g
       where g.at > now() - interval '180 days'
         and coalesce(g.city, '') = ''          /* 只取手机定位（GPS），网络定位不展示 */
       order by g.user_id, g.at desc
    ) t
    left join public.app_users au on au.id = t.user_id
  ), '[]'::jsonb));
end
$$;

grant execute on function public.api_admin_geo_overview(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 二、某个人的位置历史
-- ------------------------------------------------------------
create or replace function public.api_admin_user_geo(
  p_token   text,
  p_user_id uuid,
  p_limit   int default 40
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u   public.app_users;
  lim int := greatest(1, least(coalesce(p_limit, 40), 100));
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if u.role not in ('admin', 'staff') then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;

  return jsonb_build_object('ok', true, 'items', coalesce((
    select jsonb_agg(jsonb_build_object(
             'city', coalesce(g.city, ''),
             'lat',  g.lat,
             'lng',  g.lng,
             'ip',   coalesce(g.ip, ''),
             'at',   to_char(g.at, 'YYYY-MM-DD HH24:MI')
           ) order by g.at desc)
    from (
      select * from public.app_login_geo
       where user_id = p_user_id
         and coalesce(city, '') = ''            /* 只取手机定位（GPS），网络定位不展示 */
       order by at desc
       limit lim
    ) g
  ), '[]'::jsonb));
end
$$;

grant execute on function public.api_admin_user_geo(text, uuid, int) to anon, authenticated;

-- ------------------------------------------------------------
-- 三、查一下有没有数据（可选，只是自己想看）
-- select * from public.app_login_geo order by at desc limit 20;
-- ------------------------------------------------------------


-- ==================== [0075] v81_管理端用户列表带邮箱.sql ====================

-- ============================================================
-- v81：管理端用户列表带上绑定的邮箱（在 v52 基础上追加一个字段）
-- 用法：在 v80 之后整段粘贴 → Run。可重复执行。
--
-- 只改一个函数：public.api_admin_list_users(p_token, p_search)
--   在 v52 的字段后面追加：
--     email              text   绑定的邮箱（没绑是空串）
--   · 依赖 v72 给 app_users 加的 email 列；没跑过 v72 的话先跑 v72
--   · 排序、搜索、总数、返回结构（ok / total / users）完全不变
-- ============================================================

-- ============================================================
-- v52：管理端用户列表带上手机号和会员剩余天数
-- 用法：在 v51 之后整段粘贴 → Run。可重复执行。
--
-- 只改一个函数：public.api_admin_list_users(p_token, p_search)
--   在原有字段（id / display_name / username / role / status / last_login_at / created_at）后面追加：
--     phone              text   绑定的手机号（没绑是空串）
--     vip_until          text   会员到期时间（Asia/Shanghai，YYYY-MM-DD HH24:MI），没开是 null
--     vip_days_left      int    还剩几天（向上取整；没开或已过期是 0）
--     member_plan_name   text   会员方案名（没有是空串）
--   · 用户端「我的」用的 api_resume / api_me 早就带 vip_until，这里只是让管理端也看得到
--   · 排序、搜索、总数、返回结构（ok / total / users）完全不变
-- ============================================================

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
    select u.id,
           u.display_name,
           u.username,
           u.role,
           u.status,
           u.last_login_at,
           u.created_at,
           coalesce(u.phone, '') as phone,
           coalesce(u.email, '') as email,
           case when u.vip_until is null then null
                else to_char(u.vip_until at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI') end as vip_until,
           case when u.vip_until is null or u.vip_until <= now() then 0
                else ceil(extract(epoch from (u.vip_until - now())) / 86400.0)::int end as vip_days_left,
           coalesce(mp.name, '') as member_plan_name
      from public.app_users u
      left join public.app_member_plans mp on mp.id = u.member_plan_id
     where kw = ''
        or u.username like '%' || kw || '%'
        or lower(coalesce(u.display_name, '')) like '%' || kw || '%'
     order by u.created_at desc
     limit 500
  ) x;

  return jsonb_build_object('ok', true, 'total', total, 'users', rows);
end;
$$;

revoke all on function public.api_admin_list_users(text, text) from public;
grant execute on function public.api_admin_list_users(text, text) to anon, authenticated;

select '✅ v81 管理端用户列表：已带绑定邮箱' as result;


-- ==================== [0076] v82_成绩.sql ====================

-- ============================================================
-- v82 · 班级 · 成绩分析（学生自己填自己的成绩）
-- 用法：Supabase → SQL Editor → 整段粘贴 → Run。可重复执行。
--
-- 1) app_grades：一个人一行，data 存 3 次考试的成绩
--    格式：{"m1":{"chinese":{"score":128,"class_rank":5,"school_rank":42}, ...}, ...}
--    考试 key：m1 = 第一次月考、m2 = 第二次月考、final = 期末考
--    科目 key：chinese 语文、math 数学、english 英语
-- 2) api_grades_get(p_token)           读自己的成绩
-- 3) api_grades_save(p_token, p_data)  保存（至少 2 次考试填完整，满分 150）
-- ============================================================

create table if not exists public.app_grades (
  user_id    uuid        primary key references public.app_users(id) on delete cascade,
  data       jsonb       not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);

alter table public.app_grades enable row level security;
revoke all on public.app_grades from anon, authenticated;

-- ------------------------------------------------------------
-- 读自己的成绩
-- ------------------------------------------------------------
create or replace function public.api_grades_get(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  g public.app_grades;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into g from public.app_grades where user_id = u.id;

  return jsonb_build_object(
    'ok', true,
    'data', coalesce(g.data, '{}'::jsonb),
    'updated_at', case when g.updated_at is null then null
                       else to_char(g.updated_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI') end
  );
end;
$$;

-- ------------------------------------------------------------
-- 保存自己的成绩（服务端校验：至少 2 次完整考试，每科三项齐全）
-- ------------------------------------------------------------
create or replace function public.api_grades_save(p_token text, p_data jsonb)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u        public.app_users;
  ex_keys  text[] := array['m1', 'm2', 'final'];
  subs     text[] := array['chinese', 'math', 'english'];
  ex_key   text;
  sub_key  text;
  ex       jsonb;
  sv       jsonb;
  v_score  numeric;
  v_cr     numeric;
  v_sr     numeric;
  done_cnt int := 0;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if p_data is null or jsonb_typeof(p_data) <> 'object' then
    return jsonb_build_object('ok', false, 'error', '数据格式不对');
  end if;

  foreach ex_key in array ex_keys loop
    ex := p_data -> ex_key;
    if ex is null or ex = '{}'::jsonb then
      continue;
    end if;
    if jsonb_typeof(ex) <> 'object' then
      return jsonb_build_object('ok', false, 'error', '第 ' || ex_key || ' 次考试的数据格式不对');
    end if;

    foreach sub_key in array subs loop
      sv := ex -> sub_key;
      if sv is null or jsonb_typeof(sv) <> 'object' then
        return jsonb_build_object('ok', false, 'error', ex_key || ' · ' || sub_key || ' 没填完整');
      end if;
      if coalesce(jsonb_typeof(sv -> 'score'), '') <> 'number'
         or coalesce(jsonb_typeof(sv -> 'class_rank'), '') <> 'number'
         or coalesce(jsonb_typeof(sv -> 'school_rank'), '') <> 'number' then
        return jsonb_build_object('ok', false, 'error', ex_key || ' · ' || sub_key || ' 的分数、班级排名、校排名都要填数字');
      end if;

      v_score := (sv ->> 'score')::numeric;
      v_cr    := (sv ->> 'class_rank')::numeric;
      v_sr    := (sv ->> 'school_rank')::numeric;

      if v_score < 0 or v_score > 150 then
        return jsonb_build_object('ok', false, 'error', ex_key || ' · ' || sub_key || ' 分数要在 0-150 之间');
      end if;
      if v_cr < 1 or v_cr <> floor(v_cr) then
        return jsonb_build_object('ok', false, 'error', ex_key || ' · ' || sub_key || ' 班级排名要 ≥1 的整数');
      end if;
      if v_sr < 1 or v_sr <> floor(v_sr) then
        return jsonb_build_object('ok', false, 'error', ex_key || ' · ' || sub_key || ' 校排名要 ≥1 的整数');
      end if;
    end loop;

    done_cnt := done_cnt + 1;
  end loop;

  if done_cnt < 2 then
    return jsonb_build_object('ok', false, 'error', '至少要填完整两次考试的成绩才能保存');
  end if;

  insert into public.app_grades (user_id, data, updated_at)
  values (u.id, p_data, now())
  on conflict (user_id) do update
    set data = excluded.data, updated_at = now();

  return jsonb_build_object('ok', true,
    'updated_at', to_char(now() at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI'));
end;
$$;

-- ------------------------------------------------------------
-- 权限
-- ------------------------------------------------------------
revoke all on function public.api_grades_get(text) from public;
revoke all on function public.api_grades_save(text, jsonb) from public;
grant execute on function public.api_grades_get(text) to anon, authenticated;
grant execute on function public.api_grades_save(text, jsonb) to anon, authenticated;

select '✅ v82 成绩分析已就绪' as result;


-- ==================== [0077] v83_管理端看成绩.sql ====================

-- ============================================================
-- v83 · 管理端查看同学上传的成绩
-- 用法：Supabase → SQL Editor → 整段粘贴 → Run。可重复执行。
-- 依赖 v82 的 app_grades 表（同学在「班级 → 成绩分析」保存的数据）
--
-- api_admin_grades_list(p_token)：
--   只有管理员能调；返回所有已上传成绩的账号 + 他们保存的完整 data
--   返回结构 { ok, items:[{ id, name, username, class_name, data, updated_at }] }
-- ============================================================

create or replace function public.api_admin_grades_list(p_token text)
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

  return jsonb_build_object('ok', true, 'items', coalesce((
    select jsonb_agg(jsonb_build_object(
             'id', u.id,
             'name', coalesce(nullif(u.display_name, ''), u.username, '同学'),
             'username', u.username,
             'class_name', coalesce(u.class_name, ''),
             'data', g.data,
             'updated_at', to_char(g.updated_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
           ) order by u.created_at desc)
      from public.app_grades g
      join public.app_users u on u.id = g.user_id
  ), '[]'::jsonb));
end;
$$;

revoke all on function public.api_admin_grades_list(text) from public;
grant execute on function public.api_admin_grades_list(text) to anon, authenticated;

select '✅ v83 管理端查看成绩 已就绪' as result;


-- ==================== [0078] v84_账本.sql ====================

-- ============================================================
-- v84 · 更多 · 账本（每位同学自己的收支记录）
-- 用法：Supabase → SQL Editor → 整段粘贴 → Run。可重复执行。
--
-- 数据只属于当前登录用户：
--   app_ledger      一个人可以有多条记录，RLS 开启并禁止浏览器直接读写
--   api_ledger_list   读自己的全部记录
--   api_ledger_add    新增一笔（in = 存入，out = 消耗）
--   api_ledger_delete 删除自己的一笔
--   api_ledger_clear  清空自己的记录
-- 所有操作都必须带登录 token，只能操作自己的数据。
-- ============================================================

create table if not exists public.app_ledger (
  id         uuid primary key default gen_random_uuid(),
  user_id    uuid not null references public.app_users(id) on delete cascade,
  kind       text not null check (kind in ('in', 'out')),
  amount     numeric(14,2) not null check (amount > 0 and amount <= 100000000),
  note       text not null default '' check (char_length(note) <= 40),
  created_at timestamptz not null default now()
);

create index if not exists app_ledger_user_time_idx
  on public.app_ledger (user_id, created_at desc);

alter table public.app_ledger enable row level security;
revoke all on table public.app_ledger from public, anon, authenticated;

-- ------------------------------------------------------------
-- 读自己的全部账本记录（按时间倒序）
-- ------------------------------------------------------------
create or replace function public.api_ledger_list(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  v_items jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', l.id,
           'kind', l.kind,
           'amount', l.amount,
           'note', l.note,
           'created_at', l.created_at
         ) order by l.created_at desc, l.id desc), '[]'::jsonb)
    into v_items
    from public.app_ledger l
   where l.user_id = u.id;

  return jsonb_build_object('ok', true, 'items', v_items);
end;
$$;

-- ------------------------------------------------------------
-- 新增一笔：由服务端校验类型、金额、备注
-- p_kind: 'in' 存入 / 'out' 消耗
-- ------------------------------------------------------------
create or replace function public.api_ledger_add(
  p_token text,
  p_kind text,
  p_amount numeric,
  p_note text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u       public.app_users;
  v_kind  text := lower(btrim(coalesce(p_kind, '')));
  v_note  text := btrim(coalesce(p_note, ''));
  v_amt   numeric;
  v_item  public.app_ledger;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if v_kind not in ('in', 'out') then
    return jsonb_build_object('ok', false, 'error', '类型只能是存入或消耗');
  end if;
  if p_amount is null then
    return jsonb_build_object('ok', false, 'error', '请输入金额');
  end if;
  v_amt := round(p_amount, 2);
  if v_amt <= 0 then
    return jsonb_build_object('ok', false, 'error', '金额要大于 0');
  end if;
  if v_amt > 100000000 then
    return jsonb_build_object('ok', false, 'error', '金额太大了');
  end if;
  if char_length(v_note) > 40 then
    return jsonb_build_object('ok', false, 'error', '备注最多 40 个字');
  end if;

  insert into public.app_ledger (user_id, kind, amount, note)
  values (u.id, v_kind, v_amt, v_note)
  returning * into v_item;

  return jsonb_build_object('ok', true, 'item', jsonb_build_object(
    'id', v_item.id,
    'kind', v_item.kind,
    'amount', v_item.amount,
    'note', v_item.note,
    'created_at', v_item.created_at
  ));
end;
$$;

-- ------------------------------------------------------------
-- 删除自己的一笔
-- ------------------------------------------------------------
create or replace function public.api_ledger_delete(p_token text, p_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  v_n integer;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  delete from public.app_ledger
   where id = p_id and user_id = u.id;
  get diagnostics v_n = row_count;
  if v_n = 0 then
    return jsonb_build_object('ok', false, 'error', '这笔记录不存在或已经删除');
  end if;

  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 清空自己的全部记录
-- ------------------------------------------------------------
create or replace function public.api_ledger_clear(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  v_n integer;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  delete from public.app_ledger where user_id = u.id;
  get diagnostics v_n = row_count;
  return jsonb_build_object('ok', true, 'deleted', v_n);
end;
$$;

-- ------------------------------------------------------------
-- 权限：只允许通过 RPC 使用，表本身不允许客户端直接读写
-- ------------------------------------------------------------
revoke all on function public.api_ledger_list(text) from public;
revoke all on function public.api_ledger_add(text, text, numeric, text) from public;
revoke all on function public.api_ledger_delete(text, uuid) from public;
revoke all on function public.api_ledger_clear(text) from public;
grant execute on function public.api_ledger_list(text) to anon, authenticated;
grant execute on function public.api_ledger_add(text, text, numeric, text) to anon, authenticated;
grant execute on function public.api_ledger_delete(text, uuid) to anon, authenticated;
grant execute on function public.api_ledger_clear(text) to anon, authenticated;

notify pgrst, 'reload schema';

select '✅ v84 账本已就绪' as result;


-- ==================== [0079] v85_教室座位.sql ====================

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


-- ==================== [0080] v86_用户改名.sql ====================

-- ============================================================
-- v86 · 管理端 · 修改用户显示名
-- 用法：Supabase → SQL Editor → 整段粘贴 → Run。可重复执行。
-- 只改 app_users.display_name；登录名、密码、角色、会员等全部不动。
-- ============================================================

create or replace function public.api_admin_set_display_name(
  p_token text,
  p_user_id uuid,
  p_display_name text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
  v_name text := regexp_replace(btrim(coalesce(p_display_name, '')), '\s+', ' ', 'g');
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '只有管理员可以修改用户名');
  end if;
  if char_length(v_name) < 1 or char_length(v_name) > 20 then
    return jsonb_build_object('ok', false, 'error', '用户名要填 1–20 个字');
  end if;
  if not exists (select 1 from public.app_users where id = p_user_id) then
    return jsonb_build_object('ok', false, 'error', '用户不存在或已经被删除');
  end if;

  update public.app_users set display_name = v_name where id = p_user_id;

  return jsonb_build_object('ok', true, 'id', p_user_id, 'display_name', v_name);
end;
$$;

revoke all on function public.api_admin_set_display_name(text, uuid, text) from public;
grant execute on function public.api_admin_set_display_name(text, uuid, text) to anon, authenticated;

notify pgrst, 'reload schema';

select '✅ v86 管理员修改用户名 已就绪' as result;


-- ==================== [0081] v87_同学调整申请.sql ====================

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

