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
