-- ============================================================
-- v82 · 班级 · 成绩分析（学生自己填自己的成绩）
-- 用法：Supabase → SQL Editor → 整段粘贴 → Run。可重复执行。
--
-- 1) app_grades：一个人一行，data 存 3 次考试的成绩
--    格式：{"m1":{"chinese":{"score":128,"class_rank":5,"school_rank":42}, ...}, ...}
--    考试 key：m1 = 第一次月考、m2 = 第二次月考、final = 期末考
--    科目 key：chinese 语文、math 数学、english 英语
-- 2) api_grades_get(p_token)           读自己的成绩
-- 3) api_grades_save(p_token, p_data)  保存（至少 2 次考试填完整，满分 150）
-- ============================================================

create table if not exists public.app_grades (
  user_id    uuid        primary key references public.app_users(id) on delete cascade,
  data       jsonb       not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);

alter table public.app_grades enable row level security;
revoke all on public.app_grades from anon, authenticated;

-- ------------------------------------------------------------
-- 读自己的成绩
-- ------------------------------------------------------------
create or replace function public.api_grades_get(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  g public.app_grades;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into g from public.app_grades where user_id = u.id;

  return jsonb_build_object(
    'ok', true,
    'data', coalesce(g.data, '{}'::jsonb),
    'updated_at', case when g.updated_at is null then null
                       else to_char(g.updated_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI') end
  );
end;
$$;

-- ------------------------------------------------------------
-- 保存自己的成绩（服务端校验：至少 2 次完整考试，每科三项齐全）
-- ------------------------------------------------------------
create or replace function public.api_grades_save(p_token text, p_data jsonb)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u        public.app_users;
  ex_keys  text[] := array['m1', 'm2', 'final'];
  subs     text[] := array['chinese', 'math', 'english'];
  ex_key   text;
  sub_key  text;
  ex       jsonb;
  sv       jsonb;
  v_score  numeric;
  v_cr     numeric;
  v_sr     numeric;
  done_cnt int := 0;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if p_data is null or jsonb_typeof(p_data) <> 'object' then
    return jsonb_build_object('ok', false, 'error', '数据格式不对');
  end if;

  foreach ex_key in array ex_keys loop
    ex := p_data -> ex_key;
    if ex is null or ex = '{}'::jsonb then
      continue;
    end if;
    if jsonb_typeof(ex) <> 'object' then
      return jsonb_build_object('ok', false, 'error', '第 ' || ex_key || ' 次考试的数据格式不对');
    end if;

    foreach sub_key in array subs loop
      sv := ex -> sub_key;
      if sv is null or jsonb_typeof(sv) <> 'object' then
        return jsonb_build_object('ok', false, 'error', ex_key || ' · ' || sub_key || ' 没填完整');
      end if;
      if coalesce(jsonb_typeof(sv -> 'score'), '') <> 'number'
         or coalesce(jsonb_typeof(sv -> 'class_rank'), '') <> 'number'
         or coalesce(jsonb_typeof(sv -> 'school_rank'), '') <> 'number' then
        return jsonb_build_object('ok', false, 'error', ex_key || ' · ' || sub_key || ' 的分数、班级排名、校排名都要填数字');
      end if;

      v_score := (sv ->> 'score')::numeric;
      v_cr    := (sv ->> 'class_rank')::numeric;
      v_sr    := (sv ->> 'school_rank')::numeric;

      if v_score < 0 or v_score > 150 then
        return jsonb_build_object('ok', false, 'error', ex_key || ' · ' || sub_key || ' 分数要在 0-150 之间');
      end if;
      if v_cr < 1 or v_cr <> floor(v_cr) then
        return jsonb_build_object('ok', false, 'error', ex_key || ' · ' || sub_key || ' 班级排名要 ≥1 的整数');
      end if;
      if v_sr < 1 or v_sr <> floor(v_sr) then
        return jsonb_build_object('ok', false, 'error', ex_key || ' · ' || sub_key || ' 校排名要 ≥1 的整数');
      end if;
    end loop;

    done_cnt := done_cnt + 1;
  end loop;

  if done_cnt < 2 then
    return jsonb_build_object('ok', false, 'error', '至少要填完整两次考试的成绩才能保存');
  end if;

  insert into public.app_grades (user_id, data, updated_at)
  values (u.id, p_data, now())
  on conflict (user_id) do update
    set data = excluded.data, updated_at = now();

  return jsonb_build_object('ok', true,
    'updated_at', to_char(now() at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI'));
end;
$$;

-- ------------------------------------------------------------
-- 权限
-- ------------------------------------------------------------
revoke all on function public.api_grades_get(text) from public;
revoke all on function public.api_grades_save(text, jsonb) from public;
grant execute on function public.api_grades_get(text) to anon, authenticated;
grant execute on function public.api_grades_save(text, jsonb) to anon, authenticated;

select '✅ v82 成绩分析已就绪' as result;
