-- ============================================================
-- v54：班级热点投稿 —— 每周最多 30 次，每条 +299 宝石
-- 用法：在 v53 之后整段粘贴 → Run。可重复执行。
--
-- 只改一个函数：public.api_news_apply(p_token, p_title, p_sub, p_content)
--   · 7 天内上限 10 → 30
--   · 投稿成功 +10 → +299 宝石
--   · 其余（登录 / 标题小字正文长度 / 屏蔽词 / 直接发布 / 返回结构）不变
--
-- 防刷提示写在发布弹窗里（前端），这里不额外拦内容，避免误伤正常长文。
-- ============================================================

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

  /* 每周上限：最近 7 天最多 30 条 */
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

  /* 投稿成功 +299 宝石 */
  update public.app_users
     set gems = coalesce(gems, 0) + 299
   where id = u.id
  returning gems into v_gems;

  return jsonb_build_object(
    'ok', true,
    'id', newid,
    'auto', true,
    'status', 'approved',
    'gems', v_gems,
    'reward', 299
  );
end;
$$;

revoke all on function public.api_news_apply(text, text, text, text) from public;
grant execute on function public.api_news_apply(text, text, text, text) to anon, authenticated;

select '✅ v54 热点投稿：每周 30 次、每条 +299 宝石 已就绪' as result;
