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
