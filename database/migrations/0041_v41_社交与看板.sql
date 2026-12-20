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
