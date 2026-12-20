-- ============================================================
-- v18：邮箱列表显示收件人 + 论坛「已读」功能
-- 用法：在 v17 之后整段粘贴 → Run。可重复执行。
-- ============================================================

-- ------------------------------------------------------------
-- 1. 管理端邮箱列表：指定邮件带上收件人名字
-- ------------------------------------------------------------
create or replace function public.api_admin_mail_list(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid  uuid;
  rows jsonb;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(x order by x.created_at desc), '[]'::jsonb) into rows
  from (
    select m.id, m.subject, m.body, m.allow_reply, m.to_all, m.created_by, m.created_at,
           (select count(*) from public.app_mail_replies r where r.mail_id = m.id) as reply_count,
           case when m.to_all then '[]'::jsonb else coalesce((
             select jsonb_agg(coalesce(u.display_name, u.username) order by coalesce(u.display_name, u.username))
               from public.app_mail_targets t
               join public.app_users u on u.id = t.user_id
              where t.mail_id = m.id
           ), '[]'::jsonb) end as targets
      from public.app_mails m
     order by m.created_at desc
     limit 100
  ) x;

  return jsonb_build_object('ok', true, 'items', rows);
end;
$$;

-- ------------------------------------------------------------
-- 2. 论坛已读
-- ------------------------------------------------------------
create table if not exists public.app_forum_reads (
  post_id    uuid        not null references public.app_forum_posts(id) on delete cascade,
  user_id    uuid        not null references public.app_users(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (post_id, user_id)
);

alter table public.app_forum_reads enable row level security;
revoke all on public.app_forum_reads from anon, authenticated;

-- 标记已读（管理员不算，也不会被记录）
create or replace function public.api_forum_read(p_token text, p_post_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u   public.app_users;
  out_names jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if u.role <> 'admin' and exists (select 1 from public.app_forum_posts where id = p_post_id) then
    insert into public.app_forum_reads (post_id, user_id)
    values (p_post_id, u.id)
    on conflict do nothing;
  end if;

  select coalesce(jsonb_agg(coalesce(ru.display_name, ru.username) order by r.created_at), '[]'::jsonb)
    into out_names
    from public.app_forum_reads r
    join public.app_users ru on ru.id = r.user_id
   where r.post_id = p_post_id
     and ru.role <> 'admin';

  return jsonb_build_object('ok', true, 'readers', out_names);
end;
$$;

-- 帖子列表带上「谁已读」（管理员排除）
create or replace function public.api_forum_list(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  rows jsonb;
  lim  int;
  used int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', p.id,
           'body', p.body,
           'author', coalesce(au.display_name, au.username),
           'author_role', au.role,
           'is_mine', p.user_id = u.id,
           'created_at', to_char(p.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI'),
           'reply_count', (select count(*) from public.app_forum_replies r where r.post_id = p.id),
           'readers', coalesce((
             select jsonb_agg(coalesce(ru.display_name, ru.username) order by rd.created_at)
               from public.app_forum_reads rd
               join public.app_users ru on ru.id = rd.user_id
              where rd.post_id = p.id and ru.role <> 'admin'
           ), '[]'::jsonb)
         ) order by p.created_at desc), '[]'::jsonb)
    into rows
    from public.app_forum_posts p
    join public.app_users au on au.id = p.user_id;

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
    'muted', public._mute_msg(u.id)
  );
end;
$$;

-- ------------------------------------------------------------
-- 3. 权限
-- ------------------------------------------------------------
revoke all on function public.api_admin_mail_list(text) from public;
revoke all on function public.api_forum_read(text, uuid) from public;
revoke all on function public.api_forum_list(text) from public;

grant execute on function public.api_admin_mail_list(text) to anon, authenticated;
grant execute on function public.api_forum_read(text, uuid) to anon, authenticated;
grant execute on function public.api_forum_list(text) to anon, authenticated;

select '✅ v18 邮件收件人 + 论坛已读 已就绪' as result;
