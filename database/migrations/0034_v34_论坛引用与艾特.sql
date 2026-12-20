-- ============================================================
-- v34：论坛引用 + @ 提醒 + 点赞名单
-- ------------------------------------------------------------
-- 1) 帖子表加三列：引用了哪条、引用正文、引用作者
-- 2) 发帖可以带「引用」和「@ 的人」；被 @ 的人会收到一封站内信
--    （App 的推送就是查未读站内信，所以这里直接复用）
-- 3) 帖子列表带回引用信息和前 3 个点赞的人
-- 4) 新增 api_forum_likers：看完整的点赞名单
-- 可重复执行。
-- ============================================================

alter table public.app_forum_posts add column if not exists quote_id     uuid;
alter table public.app_forum_posts add column if not exists quote_text   text not null default '';
alter table public.app_forum_posts add column if not exists quote_author text not null default '';

-- ------------------------------------------------------------
-- 1. 发帖：支持引用 + @
-- ------------------------------------------------------------
drop function if exists public.api_forum_post(text, text, uuid);

create or replace function public.api_forum_post(
  p_token     text,
  p_body      text,
  p_cat_id    uuid    default null,
  p_quote_id  uuid    default null,
  p_mentions  uuid[]  default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u      public.app_users;
  err    text;
  lim    int;
  used   int;
  muted  text;
  newid  uuid;
  qt     text;
  qa     text;
  mid    uuid;
  one    uuid;
  who    text;
  mcnt   int := 0;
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

  insert into public.app_forum_posts (user_id, body, cat_id, quote_id, quote_text, quote_author)
  values (u.id, trim(p_body), p_cat_id, p_quote_id,
          coalesce(qt, ''), coalesce(qa, ''))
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

  return jsonb_build_object('ok', true, 'id', newid, 'mentioned', mcnt);
end;
$$;

revoke all on function public.api_forum_post(text, text, uuid, uuid, uuid[]) from public;
grant execute on function public.api_forum_post(text, text, uuid, uuid, uuid[]) to anon, authenticated;

-- ------------------------------------------------------------
-- 2. 帖子列表：带回引用 + 前 3 个点赞的人
-- ------------------------------------------------------------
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
                    ) order by rd.created_at)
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
-- 3. 点赞名单
-- ------------------------------------------------------------
create or replace function public.api_forum_likers(p_token text, p_post_id uuid)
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
           'id', lu.id,
           'name', coalesce(lu.display_name, lu.username),
           'role', lu.role,
           'created_at', to_char(lk.created_at at time zone 'Asia/Shanghai', 'MM-DD HH24:MI')
         ) order by lk.created_at), '[]'::jsonb)
    into rows
    from public.app_forum_likes lk
    join public.app_users lu on lu.id = lk.user_id
   where lk.post_id = p_post_id;

  return jsonb_build_object('ok', true, 'items', rows, 'count', jsonb_array_length(rows));
end;
$$;

revoke all on function public.api_forum_likers(text, uuid) from public;
grant execute on function public.api_forum_likers(text, uuid) to anon, authenticated;
