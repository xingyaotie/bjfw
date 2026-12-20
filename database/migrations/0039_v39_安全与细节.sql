-- ============================================================
-- v39：安全与细节（管理端宝石 / 发帖奖励 / IP 锁定 / 已读顺序 /
--      热点免审核 / 屏蔽词）
-- ------------------------------------------------------------
-- 1) 管理端给用户改 / 送宝石
--      api_admin_gems_add(p_token, p_user_id, p_delta)
--      api_admin_gems_set(p_token, p_user_id, p_gems)
-- 2) 论坛发主帖也 +10 宝石（跟评 v38 已有）
-- 3) 登录密码错误改成「封 IP，不封账号」
--      · app_login_ip：每个 IP 的失败次数 / 锁定到期
--      · 拿不到 IP（没有 x-forwarded-for）时不计数、不锁定
-- 4) 论坛已读名单按「已读时间」先后（先读在前）
--      · app_forum_reads 增加单调序号 ord，作为同一时刻的稳定次序
--      · 批量已读 now() + ordinality 毫秒，保证先后稳定
-- 5) 学生投稿热点免审核，直接进班级热点（返回 auto=true）
-- 6) 屏蔽词
--      · 管理端 api_admin_save_setting 认 banned_words
--      · api_banned_words() 给前端读
--      · _banned_hit(text) 内部命中判断
--      · 发帖 / 跟评 / 投稿命中直接报「包含违禁词语」
-- 全部可重复执行（create table if not exists / create or replace）。
-- ============================================================

-- ------------------------------------------------------------
-- 一、登录失败按 IP 锁定
-- ------------------------------------------------------------
create table if not exists public.app_login_ip (
  ip           text        primary key,
  fails        int         not null default 0,   -- 连续输错次数
  locked_until timestamptz,                      -- 锁定到期时间（null = 没锁）
  updated_at   timestamptz not null default now()
);

alter table public.app_login_ip enable row level security;
revoke all on public.app_login_ip from anon, authenticated;

-- 取当前请求的客户端 IP：只认 x-forwarded-for 的第一段
-- 拿不到（请求头为空 / 没有该头 / 格式不对 / 空串）返回 null，
-- 调用方据此「不计数、不锁定」，避免把所有人当成同一个 IP 误封。
create or replace function public._login_ip()
returns text
language plpgsql
stable
security definer
set search_path = public, extensions
as $$
declare
  hdr text;
  ip  text;
begin
  hdr := nullif(current_setting('request.headers', true), '');
  if hdr is null then
    return null;
  end if;

  begin
    ip := (hdr::jsonb ->> 'x-forwarded-for');
  exception when others then
    return null;
  end;

  if ip is null then
    return null;
  end if;

  -- 经过多层代理时是「客户端 IP, 代理 IP」，取第一段
  ip := trim(split_part(ip, ',', 1));
  if ip = '' then
    return null;
  end if;

  return ip;
end;
$$;

revoke all on function public._login_ip() from public, anon, authenticated;

-- 登录内核：保留 v29 全部参数 / 密码校验 / 停用 / 封禁 / 平台状态逻辑，
-- 只把「账号 locked_until」换成「IP 失败计数 + IP 锁定」。
create or replace function public._login_core(p_username text, p_password text, p_days int)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u        public.app_users;
  b        public.app_bans;
  tok      text;
  v_fails  int;
  v_locked timestamptz;
  v_ip     text;
  st       text;
  v_guard  text;
begin
  v_guard := public._guard_ok('login');
  if v_guard is not null then
    return jsonb_build_object('ok', false, 'error', v_guard);
  end if;
  if coalesce(trim(p_username), '') = '' or coalesce(p_password, '') = '' then
    return jsonb_build_object('ok', false, 'error', '请输入登录名和密码');
  end if;

  select * into u from public.app_users where username = lower(trim(p_username));

  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录名或密码不正确');
  end if;

  v_ip := public._login_ip();

  -- 该 IP 已被锁：直接拒绝（即使密码是对的）
  if v_ip is not null then
    select t.fails, t.locked_until into v_fails, v_locked
      from public.app_login_ip t
     where t.ip = v_ip;

    if not found then
      v_fails  := 0;
      v_locked := null;
    elsif v_locked is not null and v_locked > now() then
      return jsonb_build_object('ok', false, 'error', '尝试次数过多，请 10 分钟后再试');
    elsif v_locked is not null and v_locked <= now() then
      -- 锁已过期：清零，重新给 5 次机会
      update public.app_login_ip
         set fails = 0, locked_until = null, updated_at = now()
       where ip = v_ip;
      v_fails  := 0;
      v_locked := null;
    end if;
  end if;

  if extensions.crypt(p_password, u.password_hash) <> u.password_hash then
    -- 拿不到 IP：不计数也不锁（保持普通错误提示）
    if v_ip is null then
      return jsonb_build_object('ok', false, 'error', '登录名或密码不正确');
    end if;

    v_fails := coalesce(v_fails, 0) + 1;

    insert into public.app_login_ip (ip, fails, locked_until, updated_at)
    values (v_ip,
            v_fails,
            case when v_fails >= 5 then now() + interval '10 minutes' else null end,
            now())
    on conflict (ip) do update
      set fails        = excluded.fails,
          locked_until = excluded.locked_until,
          updated_at   = now();

    return jsonb_build_object(
      'ok', false,
      'error', case when v_fails >= 5
                    then '尝试次数过多，请 10 分钟后再试'
                    else '登录名或密码不正确（还可以试 ' || greatest(0, 5 - v_fails) || ' 次）' end
    );
  end if;

  if u.status <> 'active' then
    return jsonb_build_object('ok', false, 'error', '这个账号已被停用，请联系管理员');
  end if;

  -- 封禁：清掉过期的，再看有没有有效的
  delete from public.app_bans where until is not null and until <= now();

  select * into b from public.app_bans where user_id = u.id;
  if b.user_id is not null then
    return jsonb_build_object(
      'ok', false,
      'banned', true,
      'error', '账号已被封禁',
      'until', b.until,
      'reason', coalesce(b.reason, '')
    );
  end if;

  -- 平台状态：更新 / 停服 期间，非管理员一律不让进
  if u.role <> 'admin' then
    st := coalesce(public._setting('platform_status'), 'run');
    if st = 'update' then
      return jsonb_build_object('ok', false, 'error', '系统正在更新中，暂时无法登录');
    end if;
    if st = 'down' then
      return jsonb_build_object('ok', false, 'error', '系统已停服，暂时无法登录');
    end if;
  end if;

  delete from public.app_sessions where expires_at < now();

  tok := encode(extensions.gen_random_bytes(32), 'hex');
  insert into public.app_sessions (token, user_id, expires_at)
  values (tok, u.id, now() + (greatest(coalesce(p_days, 7), 1) || ' days')::interval);

  update public.app_users
     set last_login_at    = now(),
         login_count      = login_count + 1,
         login_fail_count = 0,
         locked_until     = null
   where id = u.id;

  -- 登录成功：清掉这个 IP 的失败计数
  if v_ip is not null then
    update public.app_login_ip
       set fails = 0, locked_until = null, updated_at = now()
     where ip = v_ip;
  end if;

  return jsonb_build_object('ok', true, 'token', tok, 'profile', public._profile_json(u));
end;
$$;

-- 网页版登录：仍是 7 天
create or replace function public.api_login(p_username text, p_password text)
returns jsonb
language sql
security definer
set search_path = public, extensions
as $$
  select public._login_core(p_username, p_password, 7);
$$;

-- App 登录：30 天
create or replace function public.api_login_keep(p_username text, p_password text)
returns jsonb
language sql
security definer
set search_path = public, extensions
as $$
  select public._login_core(p_username, p_password, 30);
$$;

revoke all on function public._login_core(text, text, int) from public, anon, authenticated;
revoke all on function public.api_login(text, text)         from public;
revoke all on function public.api_login_keep(text, text)    from public;
grant execute on function public.api_login(text, text)      to anon, authenticated;
grant execute on function public.api_login_keep(text, text) to anon, authenticated;

-- ------------------------------------------------------------
-- 二、屏蔽词
-- ------------------------------------------------------------

-- 把设置里的 banned_words 拆成数组：按换行 / 逗号（中英文）拆，trim、去空、去重，最多 500 个
create or replace function public._banned_words_arr()
returns text[]
language sql
stable
security definer
set search_path = public, extensions
as $$
  select coalesce(array_agg(w order by w), '{}'::text[])
    from (
      select distinct btrim(w) as w
        from regexp_split_to_table(
               coalesce(public._setting('banned_words'), ''),
               E'[\r\n,，]+'
             ) as t(w)
       where btrim(w) <> ''
       limit 500
    ) s;
$$;

revoke all on function public._banned_words_arr() from public, anon, authenticated;

-- 命中返回那个词，没命中返回 null
create or replace function public._banned_hit(p_text text)
returns text
language plpgsql
stable
security definer
set search_path = public, extensions
as $$
declare
  w text;
  t text;
begin
  t := lower(coalesce(p_text, ''));
  if t = '' then
    return null;
  end if;

  for w in select unnest(public._banned_words_arr()) loop
    if w <> '' and strpos(t, lower(w)) > 0 then
      return w;
    end if;
  end loop;

  return null;
end;
$$;

revoke all on function public._banned_hit(text) from public, anon, authenticated;

-- 给前端读取（没登录也能拿，用来提前提示）
create or replace function public.api_banned_words()
returns jsonb
language plpgsql
stable
security definer
set search_path = public, extensions
as $$
begin
  return jsonb_build_object(
    'ok', true,
    'words', to_jsonb(public._banned_words_arr())
  );
end;
$$;

revoke all on function public.api_banned_words() from public;
grant execute on function public.api_banned_words() to anon, authenticated;

-- 管理端保存设置：在 v33 白名单上多认 banned_words
create or replace function public.api_admin_save_setting(p_token text, p_key text, p_value text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
  k   text;
  v   text;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  k := trim(coalesce(p_key, ''));
  v := coalesce(p_value, '');

  if k not in ('login_notice', 'login_popup', 'home_notice', 'platform_status',
               'version', 'sponsors', 'changelog', 'appreciation',
               'ad_price', 'ad_content', 'ad_force', 'ad_seconds',
               'ad2_content', 'ad2_seconds', 'ad2_on', 'ad2_mode',
               'status_search', 'status_class', 'status_forum', 'status_rank',
               'status_more', 'status_member', 'banned_words') then
    return jsonb_build_object('ok', false, 'error', '不认识的设置项：' || k);
  end if;

  if k = 'status_member' then
    if v not in ('run', 'down', 'hidden') then
      return jsonb_build_object('ok', false, 'error', '会员页状态只能是 run / down / hidden');
    end if;
  elsif k like 'status_%' or k = 'platform_status' then
    if v not in ('run', 'update', 'down') then
      return jsonb_build_object('ok', false, 'error', '状态只能是 run / update / down');
    end if;
  elsif k = 'banned_words' then
    -- 屏蔽词允许换行 / 逗号分隔，留足空间但别无限长
    if length(v) > 20000 then
      return jsonb_build_object('ok', false, 'error', '屏蔽词太长了，最多 20000 字');
    end if;
  end if;

  insert into public.app_settings (key, value)
  values (k, v)
  on conflict (key) do update set value = excluded.value;

  return jsonb_build_object('ok', true);
end;
$$;

revoke all on function public.api_admin_save_setting(text, text, text) from public;
grant execute on function public.api_admin_save_setting(text, text, text) to anon, authenticated;

-- ------------------------------------------------------------
-- 三、管理端宝石：加 / 设
-- ------------------------------------------------------------
create or replace function public.api_admin_gems_add(
  p_token   text,
  p_user_id uuid,
  p_delta   int
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid     uuid;
  v_guard text;
  d       int;
  v_gems  int;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v_guard := public._guard_ok('admin');
  if v_guard is not null then
    return jsonb_build_object('ok', false, 'error', v_guard);
  end if;

  if p_user_id is null then
    return jsonb_build_object('ok', false, 'error', '请选择要改宝石的用户');
  end if;

  -- 单次最多 ±100000，结果不能小于 0
  d := greatest(-100000, least(coalesce(p_delta, 0), 100000));

  update public.app_users
     set gems = greatest(0, coalesce(gems, 0) + d)
   where id = p_user_id
  returning gems into v_gems;

  if not found then
    return jsonb_build_object('ok', false, 'error', '这个账号不存在了');
  end if;

  return jsonb_build_object('ok', true, 'user_id', p_user_id, 'gems', v_gems);
end;
$$;

create or replace function public.api_admin_gems_set(
  p_token   text,
  p_user_id uuid,
  p_gems    int
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid     uuid;
  v_guard text;
  v_gems  int;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v_guard := public._guard_ok('admin');
  if v_guard is not null then
    return jsonb_build_object('ok', false, 'error', v_guard);
  end if;

  if p_user_id is null then
    return jsonb_build_object('ok', false, 'error', '请选择要改宝石的用户');
  end if;

  v_gems := greatest(0, coalesce(p_gems, 0));

  update public.app_users
     set gems = v_gems
   where id = p_user_id;

  if not found then
    return jsonb_build_object('ok', false, 'error', '这个账号已经不存在了');
  end if;

  return jsonb_build_object('ok', true, 'user_id', p_user_id, 'gems', v_gems);
end;
$$;

revoke all on function public.api_admin_gems_add(text, uuid, int) from public;
revoke all on function public.api_admin_gems_set(text, uuid, int) from public;
grant execute on function public.api_admin_gems_add(text, uuid, int) to anon, authenticated;
grant execute on function public.api_admin_gems_set(text, uuid, int) to anon, authenticated;

-- ------------------------------------------------------------
-- 四、论坛发主帖 +10 宝石（保留 v34 的引用 / @ / 分类 / 限额逻辑）
-- ------------------------------------------------------------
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
  v_gems int;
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

  -- 屏蔽词
  if public._banned_hit(p_body) is not null then
    raise exception '包含违禁词语';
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

  -- v39：发主帖成功也 +10 宝石（一次调用只加一次）
  update public.app_users
     set gems = coalesce(gems, 0) + 10
   where id = u.id
  returning gems into v_gems;

  return jsonb_build_object(
    'ok', true,
    'id', newid,
    'mentioned', mcnt,
    'gems', v_gems,
    'reward', 10
  );
end;
$$;

revoke all on function public.api_forum_post(text, text, uuid, uuid, uuid[]) from public;
grant execute on function public.api_forum_post(text, text, uuid, uuid, uuid[]) to anon, authenticated;

-- ------------------------------------------------------------
-- 五、论坛跟评：保留 v38 的 +10 宝石，补屏蔽词
-- ------------------------------------------------------------
create or replace function public.api_forum_reply(p_token text, p_post_id uuid, p_body text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u     public.app_users;
  err   text;
  used  int;
  muted text;
  newid uuid;
  v_gems int;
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

  select count(*) into used
    from public.app_forum_replies
   where post_id = p_post_id and user_id = u.id;

  if used >= 3 then
    return jsonb_build_object('ok', false, 'error', '这条帖子你最多跟评 3 条');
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

-- ------------------------------------------------------------
-- 六、热点投稿免审核（保留每周 3 次限制）
-- ------------------------------------------------------------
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
  u     public.app_users;
  tt    text;
  sb    text;
  body  text;
  used  int;
  newid uuid;
  who   text;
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

  -- 屏蔽词：标题 / 小字 / 正文都要查
  if public._banned_hit(tt) is not null
     or public._banned_hit(sb) is not null
     or public._banned_hit(body) is not null then
    raise exception '包含违禁词语';
  end if;

  select count(*) into used from public.app_news_applies
   where user_id = u.id and created_at > now() - interval '7 days';
  if used >= 3 then
    return jsonb_build_object('ok', false, 'error', '7 天内最多投稿 3 次，下周再来吧');
  end if;

  -- v39：学生投稿直接通过，不再等管理员审核
  insert into public.app_news_applies (user_id, title, sub, content, status, decided_at)
  values (u.id, left(tt, 40), left(sb, 40), coalesce(p_content, ''), 'approved', now())
  returning id into newid;

  -- 立刻进班级热点（和 api_admin_news_decide 同意时一致）
  who := coalesce(u.display_name, u.username);
  insert into public.app_announcements (title, sub, content, pinned, author)
  values (left(tt, 40), left(sb, 40),
          case when body = '' then left(tt, 40) else coalesce(p_content, '') end,
          false, who);

  return jsonb_build_object(
    'ok', true,
    'id', newid,
    'auto', true,
    'status', 'approved'
  );
end;
$$;

revoke all on function public.api_news_apply(text, text, text, text) from public;
grant execute on function public.api_news_apply(text, text, text, text) to anon, authenticated;

-- ------------------------------------------------------------
-- 七、论坛已读名单按已读顺序
--    ord 是单调递增序号，同一时刻（now() 相同）也能分出先后
-- ------------------------------------------------------------
alter table public.app_forum_reads add column if not exists ord bigserial;

-- 单条已读
create or replace function public.api_forum_read(p_token text, p_post_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u         public.app_users;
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

  select coalesce(jsonb_agg(coalesce(ru.display_name, ru.username)
                            order by r.created_at, r.ord), '[]'::jsonb)
    into out_names
    from public.app_forum_reads r
    join public.app_users ru on ru.id = r.user_id
   where r.post_id = p_post_id
     and ru.role <> 'admin';

  return jsonb_build_object('ok', true, 'readers', out_names);
end;
$$;

revoke all on function public.api_forum_read(text, uuid) from public;
grant execute on function public.api_forum_read(text, uuid) to anon, authenticated;

-- 批量已读：一次写多条时用 now() + ordinality 毫秒，先后稳定
create or replace function public.api_forum_read_many(p_token text, p_ids uuid[])
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  ids  uuid[];
  out  jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  ids := coalesce(p_ids, '{}')::uuid[];

  -- 管理员不算已读，也不记录
  if u.role <> 'admin' and array_length(ids, 1) is not null then
    insert into public.app_forum_reads (post_id, user_id, created_at)
    select p.id,
           u.id,
           now() + (t.ord * interval '1 millisecond')
      from unnest(ids) with ordinality as t(pid, ord)
      join public.app_forum_posts p on p.id = t.pid
     order by t.ord
    on conflict (post_id, user_id) do nothing;
  end if;

  select coalesce(jsonb_object_agg(t.pid::text, t.names), '{}'::jsonb)
    into out
    from (
      select p.id as pid,
             coalesce((
               select jsonb_agg(jsonb_build_object(
                        'id', ru.id,
                        'name', coalesce(ru.display_name, ru.username)
                      ) order by rd.created_at, rd.ord)
                 from public.app_forum_reads rd
                 join public.app_users ru on ru.id = rd.user_id
                where rd.post_id = p.id and ru.role <> 'admin'
             ), '[]'::jsonb) as names
        from public.app_forum_posts p
       where p.id = any(ids)
    ) t;

  return jsonb_build_object('ok', true, 'readers', out);
end;
$$;

revoke all on function public.api_forum_read_many(text, uuid[]) from public;
grant execute on function public.api_forum_read_many(text, uuid[]) to anon, authenticated;

-- 帖子列表：保留 v34 的引用 / 点赞 / 分类 / 状态，readers 按已读时间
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
                    ) order by rd.created_at, rd.ord)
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
-- 八、修「连续签到奖励保存」报错（DELETE requires a WHERE clause）
--   用户已经跑过旧 v38 的库，直接跑 v39 也能修好，不用重跑 v38
-- ------------------------------------------------------------
create or replace function public.api_checkin_rewards_set(p_token text, p_rewards jsonb)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
  it  jsonb;
  d   int;
  txt text;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if p_rewards is null or jsonb_typeof(p_rewards) <> 'array' then
    return jsonb_build_object('ok', false, 'error', '奖励数据要是一个数组');
  end if;

  /* 关键修复：Supabase 要求 DELETE 必须带 WHERE，否则报 DELETE requires a WHERE clause */
  delete from public.app_checkin_rewards where true;

  for it in select * from jsonb_array_elements(p_rewards) loop
    begin
      d := (it ->> 'days')::int;
    exception when others then
      d := null;
    end;

    if d is not null and d > 0 then
      txt := left(trim(coalesce(it ->> 'text', '')), 200);
      insert into public.app_checkin_rewards (days, reward, updated_at)
      values (d, txt, now())
      on conflict (days) do update
        set reward = excluded.reward,
            updated_at = now();
    end if;
  end loop;

  return jsonb_build_object('ok', true, 'rewards', public._checkin_rewards_json());
end;
$$;

revoke all on function public.api_checkin_rewards_set(text, jsonb) from public;
grant execute on function public.api_checkin_rewards_set(text, jsonb) to anon, authenticated;

select '✅ v39 安全与细节 已就绪（管理端宝石 / 发帖奖励 / IP 锁定 / 已读顺序 / 热点免审 / 屏蔽词）' as result;
