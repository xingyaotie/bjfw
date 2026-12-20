-- ============================================================
-- v45：排行榜扩展（生日榜 / 加入时间榜）
-- ------------------------------------------------------------
-- 只改一个函数：public.api_extra_ranks(p_token text)
--   · gems    —— 宝石榜前 20，字段与排序完全不变
--   · checkin —— 签到榜前 20，字段与排序完全不变
--   · birthday —— 【新】填了生日的 active 用户，按年龄从大到小
--        { uid, name, birth: 'YYYY-MM-DD', age: int }
--        · 生日三列（birth_year / birth_month / birth_day）都非空才进榜
--        · 排序：birth_year 小的在前，同年比月，同月比日（不返回名次）
--        · age = 今天（Asia/Shanghai）减去生日得到的整岁：
--            没到今年的生日就少算 1 岁（生日当天算已满）
--   · joined —— 【新】所有 active 用户按 created_at 升序（加入早的在前）
--        { uid, name, joined_at: 'YYYY-MM-DD', rank: int }
--        · 取前 50，rank 从 1 开始连续编号
--        · joined_at 用 Asia/Shanghai 时区取日期
-- 返回结构：
--   { ok: true, gems: [...], checkin: [...], birthday: [...], joined: [...] }
-- 权限 / grant 不变（仍然 revoke all from public，再 grant 给 anon / authenticated）。
-- 全部可重复执行（create or replace）。
-- ============================================================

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

  -- 今天（按站内统一时区），年龄和加入时间都以它为准
  v_today := (now() at time zone 'Asia/Shanghai')::date;

  -- ------------------------------------------------------------
  -- 1) 宝石榜（原样保留：字段、排序、前 20 都不动）
  -- ------------------------------------------------------------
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

  -- ------------------------------------------------------------
  -- 2) 签到榜（原样保留）
  -- ------------------------------------------------------------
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

  -- ------------------------------------------------------------
  -- 3) 生日榜：填了生日的 active 用户，年龄大的在前
  --    age 的算法（整岁，不用 make_date，脏数据也不会炸）：
  --      今年 - 出生年，若「今天(月,日)」还没到「生日(月,日)」再减 1
  -- ------------------------------------------------------------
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
         and a.birth_year  is not null
         and a.birth_month is not null
         and a.birth_day   is not null
    ) t;

  -- ------------------------------------------------------------
  -- 4) 加入时间榜：active 用户按 created_at 升序，前 50，rank 连续
  -- ------------------------------------------------------------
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

-- ------------------------------------------------------------
-- 权限（跟 v41 一样，不变）
-- ------------------------------------------------------------
do $$
declare
  f text;
begin
  foreach f in array array[
    'api_extra_ranks(text)'
  ] loop
    execute format('revoke all on function public.%s from public', f);
    execute format('grant execute on function public.%s to anon, authenticated', f);
  end loop;
end $$;

select '✅ v45 排行榜扩展 已就绪（api_extra_ranks 新增生日榜 / 加入时间榜，宝石榜与签到榜不变）' as result;
