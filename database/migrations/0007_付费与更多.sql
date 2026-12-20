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
