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
