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
