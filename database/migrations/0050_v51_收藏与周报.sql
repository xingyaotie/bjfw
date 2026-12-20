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
