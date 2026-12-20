-- ============================================================
-- v49：忘签到保护涨价到 500 / 重置资料补「性别 + 头像冷却」/ 用户上线通知
-- 用法：在 v48 之后整段粘贴 → Run。可重复执行。
--
-- 本文件三件事：
--   一、api_shop_buy：忘签到保护 200 → 500 宝石
--      其余逻辑（登录校验 / 宝石不够的文案 / 装备数 / 返回值）与 v40 完全一致，
--      只把成本与返回的 cost 改成 500。
--   二、api_admin_reset_profile：在 v48 基础上补两处
--      · gender = ''（性别也一起清掉）
--      · avatar_set_at = null（头像冷却归零，重置后能立刻再改；改完仍按 30 天）
--      生日 / bio / avatar_url / bg_url 照 v48 清空；
--      display_name / username / password_hash / role / gems / phone 等一律不动。
--   三、api_login_notice：登录上线通知
--      同一用户 6 小时内只写一条 kind='login' 的 app_admin_notes：
--        title   = '用户上线'
--        content = '<display_name>(<username>) 在 YYYY-MM-DD HH24:MI 上线了（含免登录自动进入）'
--      用 v44 已建好的 app_admin_notes 表（这里再兜底建一次，v44 没跑过也不会挂）。
--
-- 权限照旧：revoke public，grant 给 anon / authenticated。
-- ============================================================

-- ------------------------------------------------------------
-- 零、兜底：管理端通知表（v44 已建，定义保持一致）
-- ------------------------------------------------------------
create table if not exists public.app_admin_notes (
  id         bigserial   primary key,
  kind       text        default 'password',
  user_id    uuid,
  title      text,
  content    text,
  created_at timestamptz default now()
);
create index if not exists app_admin_notes_created_idx on public.app_admin_notes (created_at desc);

-- ------------------------------------------------------------
-- 一、商城：忘签到保护 500 宝石（v40 原样，只改 cost）
-- ------------------------------------------------------------
create or replace function public.api_shop_buy(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  cost     int := 500;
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
-- 二、管理端重置资料：v48 + gender='' / avatar_set_at=null
-- ------------------------------------------------------------
create or replace function public.api_admin_reset_profile(
  p_token   text,
  p_user_id uuid
)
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

  if p_user_id is null then
    return jsonb_build_object('ok', false, 'error', '请选择要重置资料的用户');
  end if;

  update public.app_users
     set birth_year    = null,
         birth_month   = null,
         birth_day     = null,
         gender        = '',
         bio           = '',
         avatar_url    = '',
         avatar_set_at = null,   -- 头像冷却归零：重置后能立刻再改，改完仍按 30 天
         bg_url        = ''
   where id = p_user_id;

  if not found then
    return jsonb_build_object('ok', false, 'error', '这个账号已经不存在了');
  end if;

  return jsonb_build_object('ok', true, 'user_id', p_user_id);
end;
$$;

revoke all on function public.api_admin_reset_profile(text, uuid) from public;
grant execute on function public.api_admin_reset_profile(text, uuid) to anon, authenticated;

-- ------------------------------------------------------------
-- 三、登录上线通知：同一用户 6 小时内只记一条
--     免登录自动进入也会调这个接口，所以 content 里写明「含免登录自动进入」
-- ------------------------------------------------------------
create or replace function public.api_login_notice(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u       public.app_users;
  v_title text := '用户上线';
  v_body  text;
  v_ins   int := 0;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v_body := coalesce(nullif(trim(coalesce(u.display_name, '')), ''), u.username)
            || '(' || u.username || ') 在 '
            || to_char(now() at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
            || ' 上线了（含免登录自动进入）';

  /* 条件插入：6 小时内已经有 kind='login' 的记录就不写，靠 row_count 判断 created */
  insert into public.app_admin_notes (kind, user_id, title, content)
  select 'login', u.id, v_title, v_body
   where not exists (
     select 1
       from public.app_admin_notes n
      where n.kind = 'login'
        and n.user_id = u.id
        and n.created_at > now() - interval '6 hours'
   );

  get diagnostics v_ins = row_count;

  return jsonb_build_object('ok', true, 'created', v_ins > 0);
end;
$$;

revoke all on function public.api_login_notice(text) from public;
grant execute on function public.api_login_notice(text) to anon, authenticated;

select '✅ v49 保护 500 宝石 / 重置资料补性别与头像冷却 / 用户上线通知 已就绪' as result;
