-- ============================================================
-- v53：跟评不再送宝石 / 忘签到保护 400 / 生日榜按年月日排 + 显示年份
-- 用法：在 v52 之后整段粘贴 → Run。可重复执行。
--
-- 本文件三件事：
--   一、api_forum_reply：跟评不再 +10 宝石（发帖仍然 +10）
--      数量上限、禁言、屏蔽词、返回结构照旧，只是 reward 变 0、宝石不动
--   二、api_shop_buy：忘签到保护 500 → 400
--   三、api_extra_ranks：生日榜排序修好
--      · 原来按月/日排序时类型不稳，会出现「12 月排在 9 月前面」
--      · 现在显式按 年 → 月 → 日 的数字顺序
--      · 其余（宝石榜 / 签到榜 / 加入顺序 / 排除管理端与附属端）完全不变
-- ============================================================

-- ------------------------------------------------------------
-- 一、跟评不送宝石
-- ------------------------------------------------------------
create or replace function public.api_forum_reply(p_token text, p_post_id uuid, p_body text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u        public.app_users;
  err      text;
  used     int;
  muted    text;
  newid    uuid;
  is_vip   boolean;
  is_owner boolean;
  lim      int;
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

  if public._banned_hit(p_body) is not null then
    raise exception '包含违禁词语';
  end if;

  is_vip := (u.role = 'vip')
            or (u.vip_until is not null and u.vip_until > now());

  select count(*) into used
    from public.app_forum_replies
   where post_id = p_post_id and user_id = u.id;

  select (p.user_id = u.id) into is_owner
    from public.app_forum_posts p
   where p.id = p_post_id;

  if coalesce(is_owner, false) then
    lim := case when is_vip then 5 else 3 end;
    if used >= lim then
      return jsonb_build_object('ok', false, 'error', '贴主自己最多跟评 3 条（VIP 5 条）');
    end if;
  else
    lim := case when is_vip then 60 else 30 end;
    if used >= lim then
      return jsonb_build_object('ok', false, 'error', '跟评太多了（普通最多 30 条，VIP 60 条）');
    end if;
  end if;

  insert into public.app_forum_replies (post_id, user_id, body)
  values (p_post_id, u.id, trim(p_body))
  returning id into newid;

  /* 跟评不再加宝石（只有发帖 +10） */
  return jsonb_build_object('ok', true, 'id', newid, 'reward', 0);
end;
$$;

revoke all on function public.api_forum_reply(text, uuid, text) from public;
grant execute on function public.api_forum_reply(text, uuid, text) to anon, authenticated;

-- ------------------------------------------------------------
-- 二、忘签到保护 400 宝石
-- ------------------------------------------------------------
create or replace function public.api_shop_buy(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  cost     int := 400;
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
-- 三、生日榜：按 年 → 月 → 日 的数字顺序（并排除管理端 / 附属端）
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
                            (a.birth_month::int, a.birth_day::int)
                       then 1 else 0 end) as age,
             a.birth_year  as y0,
             a.birth_month::int as m0,
             a.birth_day::int   as d0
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
select '✅ v53 跟评不加宝石 / 忘签到保护 400 / 生日榜按年月日排 已就绪' as result;
