-- ============================================================
-- v46：个人主页补头像 / 背景图 / 上次上线
-- 用法：在 v45 之后整段粘贴 → Run。可重复执行。
--
-- 背景：
--   v40 给 app_users 加了 avatar_url / last_seen，v42 又加了 bg_url，
--   但只把这三个字段塞进了 _profile_json（登录资料）和论坛列表；
--   api_user_profile（用户主页）从 v22 起就没再动过，
--   所以别人点进主页拿不到头像，前端只能显示默认头像。
--
-- 本文件：
--   1) 兜底建列（v40 / v42 没跑过也不会挂）
--   2) create or replace api_user_profile：
--      · 返回结构 / 所有旧字段 / 错误文案 / 权限 全部照 v22 原样保留
--      · user 对象里新增 avatar_url / bg_url / last_seen
--      · avatar_url / bg_url 用 coalesce(...,'')，没设置过就是空串
--      · last_seen 格式 YYYY-MM-DD HH24:MI（Asia/Shanghai），从没上线过为 null
-- ============================================================

alter table public.app_users add column if not exists avatar_url text default '';
alter table public.app_users add column if not exists bg_url     text default '';
alter table public.app_users add column if not exists last_seen  timestamptz;

-- ------------------------------------------------------------
-- 用户资料：v22 完整复制，只在 user 里多三个字段
-- ------------------------------------------------------------
create or replace function public.api_user_profile(p_token text, p_user_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  me   public.app_users;
  u    public.app_users;
  ban  public.app_bans;
  mu   timestamptz;
  mr   text;
  found boolean := false;
  muted boolean := false;
  muted_forever boolean := false;
begin
  me := public._session_user(p_token);
  if me.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select * into u from public.app_users where id = p_user_id;
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '这个人已经不存在了');
  end if;

  delete from public.app_bans where until is not null and until <= now();

  select * into ban from public.app_bans where user_id = u.id;

  select true, m.until, m.reason into found, mu, mr
    from public.app_mutes m where m.user_id = u.id;

  if coalesce(found, false) then
    if mu is null then            -- 永久禁言
      muted := true; muted_forever := true;
    elsif mu > now() then
      muted := true; muted_forever := false;
    end if;
  end if;

  return jsonb_build_object(
    'ok', true,
    'user', jsonb_build_object(
      'id', u.id,
      'name', coalesce(u.display_name, u.username),
      'username', u.username,
      'role', u.role,
      'is_vip', u.role = 'vip',
      'member_plan_name', (select p.name from public.app_member_plans p where p.id = u.member_plan_id),
      'gender', u.gender,
      'birth_year', u.birth_year,
      'birth_month', u.birth_month,
      'birth_day', u.birth_day,
      'bio', u.bio,
      'is_me', u.id = me.id,
      'banned', ban.user_id is not null,
      'banned_forever', ban.user_id is not null and ban.until is null,
      'muted', muted,
      'muted_forever', muted_forever,
      -- ↓ v46 新增：主页头像 / 背景图 / 上次上线
      'avatar_url', coalesce(u.avatar_url, ''),
      'bg_url',     coalesce(u.bg_url, ''),
      'last_seen',  case when u.last_seen is null then null
                         else to_char(u.last_seen at time zone 'Asia/Shanghai',
                                      'YYYY-MM-DD HH24:MI') end
    ),
    'medals', public._medals_of(u.id)
  );
end;
$$;

-- ------------------------------------------------------------
-- 权限：照 v22 原样
-- ------------------------------------------------------------
revoke all on function public.api_user_profile(text, uuid) from public;
grant execute on function public.api_user_profile(text, uuid) to anon, authenticated;

select '✅ v46 个人主页头像 / 背景图 / 上次上线 已就绪' as result;
