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
