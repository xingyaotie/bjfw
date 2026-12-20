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
