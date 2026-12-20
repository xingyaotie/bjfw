-- ============================================================
-- v48：管理端重置某个用户的资料
-- 用法：在 v47 之后整段粘贴 → Run。可重复执行。
--
-- 背景：
--   有同学的生日 / 个性签名 / 头像 / 背景图填错了，本人自己改又要等
--   （签名 30 天、生日 180 天各只能改一次），需要管理员能一键清掉。
--
-- 本文件只加一个函数 api_admin_reset_profile(p_token, p_user_id)：
--   1) admin 校验照 v44：_admin_id(p_token)，不是管理员 / 已停用 / 过期
--      一律返回「登录已过期，请重新登录」
--   2) 只清这七个字段：
--        birth_year / birth_month / birth_day / bio /
--        avatar_url / avatar_set_at / bg_url
--      display_name（用户名）、username（登录名）、password_hash（密码哈希）
--      以及其他所有字段（role / status / gems / phone / class_name …）都不动
--   3) 返回 {ok:true, user_id}；账号不存在返回 {ok:false, error}
--   4) 权限照旧：revoke public，grant 给 anon / authenticated
-- ============================================================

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
         bio           = '',
         avatar_url    = '',
         avatar_set_at = null,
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

select '✅ v48 管理端重置资料（只清生日 / 签名 / 头像 / 背景）已就绪' as result;
