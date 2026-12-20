-- ============================================================
-- v55：我的名次 / 券被用过的提示 / 热点防重复 / 会员到期提醒
-- 用法：在 v54 之后整段粘贴 → Run。可重复执行。
--
-- 一、api_rank_board：多返回 my_rank / total / next_score（普通榜的「我的名次」）
-- 二、api_coupon_preview：券被兑换过时返回 {ok:true, used:true, used_by, used_at}，
--     不再只给一句“已经被用过了”，前端能显示谁、什么时候
-- 三、api_news_apply：10 分钟内同标题直接拒（防拆段刷 299）
-- 四、api_extra_ranks：多返回 me（宝石榜/签到榜的我的名次、总人数）
-- 五、api_member_expiry_notice：会员到期前 3 天发一封站内信，每天最多一封
-- ============================================================

-- ------------------------------------------------------------
-- 一、普通榜：我的名次
-- ------------------------------------------------------------
create or replace function public.api_rank_board(p_token text, p_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u      public.app_users;
  b      public.app_rank_boards;
  rows   jsonb;
  mine   int;
  myrank int := 0;
  total  int := 0;
  nexts  int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into b from public.app_rank_boards where id = p_id;
  if b.id is null then
    return jsonb_build_object('ok', false, 'error', '这个排行榜已经不存在了');
  end if;

  select coalesce((select s.score from public.app_rank_scores s
                    where s.board_id = p_id and s.user_id = u.id), 0)
    into mine;

  select coalesce(jsonb_agg(t.x order by t.sort_key desc, t.nm), '[]'::jsonb)
    into rows
    from (
      select jsonb_build_object(
               'user_id', s.user_id,
               'name', coalesce(a.display_name, a.username),
               'score', s.score,
               'is_me', (s.user_id = u.id),
               'is_vip', (a.role = 'vip')
             ) as x,
             s.score as sort_key,
             coalesce(a.display_name, a.username) as nm
        from public.app_rank_scores s
        join public.app_users a on a.id = s.user_id
       where s.board_id = p_id and s.score <> 0 and a.status = 'active'
    ) t;

  select count(*) into total
    from public.app_rank_scores s
    join public.app_users a on a.id = s.user_id
   where s.board_id = p_id and s.score <> 0 and a.status = 'active';

  if mine > 0 then
    select count(*) + 1, min(s.score)
      into myrank, nexts
      from public.app_rank_scores s
      join public.app_users a on a.id = s.user_id
     where s.board_id = p_id and s.score > mine and s.score <> 0 and a.status = 'active';
  end if;

  return jsonb_build_object(
    'ok', true,
    'board', jsonb_build_object('id', b.id, 'name', b.name, 'sub', b.sub,
                                'unit', b.unit, 'unit_desc', b.unit_desc),
    'rows', rows,
    'my_score', mine,
    'my_rank', myrank,
    'total', total,
    'next_score', nexts
  );
end;
$$;
revoke all on function public.api_rank_board(text, uuid) from public;
grant execute on function public.api_rank_board(text, uuid) to anon, authenticated;

-- ------------------------------------------------------------
-- 二、券预览：被用过时告诉你是谁、什么时候
-- ------------------------------------------------------------
create or replace function public.api_coupon_preview(p_token text, p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u   public.app_users;
  cd  text;
  c   public.app_vip_coupons;
  pl  public.app_member_plans;
  k   text;
  who text;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  cd := upper(trim(coalesce(p_code, '')));
  if cd !~ '^[A-Z0-9_-]{4,40}$' then
    return jsonb_build_object('ok', false, 'error', '这不是有效的奖券编号');
  end if;

  select * into c from public.app_vip_coupons where code = cd;
  if c.id is null then
    return jsonb_build_object('ok', false, 'error', '没有这张奖券，请核对编号');
  end if;

  if c.redeemed_at is not null then
    select coalesce(display_name, username) into who
      from public.app_users where id = c.redeemed_by;
    return jsonb_build_object(
      'ok', true,
      'used', true,
      'code', c.code,
      'name', c.name,
      'used_by', coalesce(who, ''),
      'used_at', to_char(c.redeemed_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
    );
  end if;

  k := coalesce(c.kind, 'vip');
  if k = 'vip' then
    select * into pl from public.app_member_plans where id = c.plan_id;
  end if;

  return jsonb_build_object(
    'ok', true,
    'used', false,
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
revoke all on function public.api_coupon_preview(text, text) from public;
grant execute on function public.api_coupon_preview(text, text) to anon, authenticated;

-- ------------------------------------------------------------
-- 三、热点：10 分钟内同标题拒绝（防拆段刷宝石）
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

  if public._banned_hit(tt) is not null
     or public._banned_hit(sb) is not null
     or public._banned_hit(body) is not null then
    raise exception '包含违禁词语';
  end if;

  /* 防刷：10 分钟内同标题 */
  if exists (
    select 1 from public.app_news_applies n
     where n.user_id = u.id
       and lower(n.title) = lower(left(tt, 40))
       and n.created_at > now() - interval '10 minutes'
  ) then
    return jsonb_build_object('ok', false, 'error', '10 分钟内发过同标题的热点，别重复投稿');
  end if;

  select count(*) into used from public.app_news_applies
   where user_id = u.id and created_at > now() - interval '7 days';
  if used >= 30 then
    return jsonb_build_object('ok', false, 'error', '7 天内最多投稿 30 次，下周再来吧');
  end if;

  insert into public.app_news_applies (user_id, title, sub, content, status, decided_at)
  values (u.id, left(tt, 40), left(sb, 40), coalesce(p_content, ''), 'approved', now())
  returning id into newid;

  who := coalesce(u.display_name, u.username);
  insert into public.app_announcements (title, sub, content, pinned, author)
  values (left(tt, 40), left(sb, 40),
          case when body = '' then left(tt, 40) else coalesce(p_content, '') end,
          false, who);

  update public.app_users
     set gems = coalesce(gems, 0) + 299
   where id = u.id
  returning gems into v_gems;

  return jsonb_build_object(
    'ok', true, 'id', newid, 'auto', true, 'status', 'approved',
    'gems', v_gems, 'reward', 299
  );
end;
$$;
revoke all on function public.api_news_apply(text, text, text, text) from public;
grant execute on function public.api_news_apply(text, text, text, text) to anon, authenticated;

-- ------------------------------------------------------------
-- 五、会员到期前 3 天：发一封站内信（每天最多一封）
-- ------------------------------------------------------------
create or replace function public.api_member_expiry_notice(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  d     int;
  mid   uuid;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if u.vip_until is null or u.vip_until <= now()
     or u.vip_until > now() + interval '3 days' then
    return jsonb_build_object('ok', true, 'created', false);
  end if;

  d := ceil(extract(epoch from (u.vip_until - now())) / 86400.0)::int;

  if exists (
    select 1 from public.app_mails m
    join public.app_mail_targets t on t.mail_id = m.id
    where t.user_id = u.id and m.subject = '会员快到期'
      and m.created_at > now() - interval '1 day'
  ) then
    return jsonb_build_object('ok', true, 'created', false, 'days', d);
  end if;

  insert into public.app_mails (subject, body, allow_reply, to_all, created_by)
  values ('会员快到期',
          '你的会员还剩 ' || d || ' 天（到 ' ||
          to_char(u.vip_until at time zone 'Asia/Shanghai', 'YYYY-MM-DD') ||
          '）。要续费可以在搜索页「会员」里下单。',
          false, false, '系统')
  returning id into mid;

  insert into public.app_mail_targets (mail_id, user_id) values (mid, u.id);

  return jsonb_build_object('ok', true, 'created', true, 'days', d);
end;
$$;
revoke all on function public.api_member_expiry_notice(text) from public;
grant execute on function public.api_member_expiry_notice(text) to anon, authenticated;

-- 四、api_extra_ranks（带 my 名次）在下面追加

-- ------------------------------------------------------------
-- 四、排行榜：宝石榜 / 签到榜带「我的名次」（排除管理端与附属端）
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
    'joined', joined,
    'me', jsonb_build_object(
      'gems', coalesce(u.gems, 0),
      'gems_rank', case when coalesce(u.gems, 0) = 0 then 0 else
        (select count(*) + 1 from public.app_users a
          where a.status = 'active' and coalesce(a.role, 'user') not in ('admin', 'staff')
            and coalesce(a.gems, 0) > coalesce(u.gems, 0)) end,
      'checkin', coalesce(u.ci_streak, 0),
      'checkin_rank', case when coalesce(u.ci_streak, 0) = 0 then 0 else
        (select count(*) + 1 from public.app_users a
          where a.status = 'active' and coalesce(a.role, 'user') not in ('admin', 'staff')
            and coalesce(a.ci_streak, 0) > coalesce(u.ci_streak, 0)) end,
      'total', (select count(*) from public.app_users a
        where a.status = 'active' and coalesce(a.role, 'user') not in ('admin', 'staff'))
    )
  );
end;
$$;
revoke all on function public.api_extra_ranks(text) from public;
grant execute on function public.api_extra_ranks(text) to anon, authenticated;
select '✅ v55 我的名次 / 券使用提示 / 热点防重复 / 会员到期提醒 已就绪' as result;
