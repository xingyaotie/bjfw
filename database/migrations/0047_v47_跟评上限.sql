-- ============================================================
-- v47：论坛跟评上限改版（个人 30 / 60 + 贴主 3 / 5，取消全帖总数上限）
-- 用法：在 v46 之后整段粘贴 → Run。可重复执行。
--
-- 背景：
--   v15 起的 api_forum_reply 是「每人每帖最多 3 条」（v38 加 +10 宝石，
--   v39 补屏蔽词），这个 3 条对普通用户太紧，也不是产品现在要的口径。
--
-- 本文件只改跟评数量限制，其余一律照旧：
--   1) 普通用户对同一帖子最多 30 条；VIP 最多 60 条
--      VIP 判定：role = 'vip' 或 vip_until > now()
--   2) 贴主在自己帖子下：普通最多 3 条，VIP 最多 5 条（单独计数）
--   3) 两者分开计算，不再有「全帖总共多少条」的上限
--   4) 去掉原来的「每人每帖最多 3 条」
--
-- 保留：登录校验 / 禁言 / 帖子存在 / 字数与空行 / 屏蔽词 / 成功 +10 宝石 /
--       返回 {ok,id,gems,reward} / 函数权限。
-- ============================================================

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
  v_gems   int;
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

  -- 屏蔽词
  if public._banned_hit(p_body) is not null then
    raise exception '包含违禁词语';
  end if;

  -- VIP：role='vip' 或会员还没到期，两种都算
  is_vip := (u.role = 'vip')
            or (u.vip_until is not null and u.vip_until > now());

  -- 当前用户在这条帖子下已经跟评了几条
  select count(*) into used
    from public.app_forum_replies
   where post_id = p_post_id and user_id = u.id;

  -- 贴主在自己帖子下：普通 3 条 / VIP 5 条（和普通用户的额度分开算）
  select (p.user_id = u.id) into is_owner
    from public.app_forum_posts p
   where p.id = p_post_id;

  if coalesce(is_owner, false) then
    lim := case when is_vip then 5 else 3 end;
    if used >= lim then
      return jsonb_build_object('ok', false, 'error', '贴主自己最多跟评 3 条（VIP 5 条）');
    end if;
  else
    -- 其他人：普通 30 条 / VIP 60 条，各算各的，没有全帖总数上限
    lim := case when is_vip then 60 else 30 end;
    if used >= lim then
      return jsonb_build_object('ok', false, 'error', '跟评太多了（普通最多 30 条，VIP 60 条）');
    end if;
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

revoke all on function public.api_forum_reply(text, uuid, text) from public;
grant execute on function public.api_forum_reply(text, uuid, text) to anon, authenticated;

select '✅ v47 论坛跟评上限（个人 30/60 + 贴主 3/5）已就绪' as result;
