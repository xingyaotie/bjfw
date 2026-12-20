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
