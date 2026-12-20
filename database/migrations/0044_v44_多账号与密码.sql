-- ============================================================
-- v44：多账号与密码
-- ------------------------------------------------------------
-- 1) 一个手机号最多绑 10 个账号
--      · 原来「号码已被其他账号绑定」的唯一限制改成：
--        该号码已绑定的不同账号数 < 10 才允许
--      · 本人改号 / 重绑（号码没变）不占新名额
--      · 覆盖：api_set_phone / api_sms_send / api_sms_verify /
--              api_admin_set_phone（发码阶段也一起放宽，否则第 2 个
--              账号永远走不到校验绑定那一步）
-- 2) 手机号登录：多账号先选账号
--      · api_sms_login_send      号码下有 ≥1 个 active 账号就能发码
--      · api_sms_login_verify    1 个账号 → 直接发 7 天会话
--                                ≥2 个账号 → 返回 need_choose + ticket
--      · app_sms_tickets         一次性选择票据（5 分钟、最多试 5 次）
--      · api_sms_login_choose    用 ticket + user_id 换 7 天会话
-- 3) 密码 1 个月只能改一次 + 新密码通知管理端
--      · app_users.password_changed_at
--      · api_change_password     冷却 1 个月；成功后把新密码写进
--                                app_admin_notes（管理端可见）
--      · api_admin_notes / api_admin_notes_clear  管理端查看 / 删除
--      · _profile_json           增加 password_changed_at（YYYY-MM-DD）
-- ------------------------------------------------------------
-- app_sms_log.user_id 本来就是可空（v43：user_id uuid），这里不用改；
-- 登录发码时仍取该号码第一个 active 账号的 id 写日志，限频按账号 + 号码双查。
-- ------------------------------------------------------------
-- 全部可重复执行（create table if not exists / add column if not exists /
-- create or replace）；函数统一 security definer + 固定 search_path；
-- 权限照旧：api_* 给 anon / authenticated，内部函数和表不给。
-- ============================================================

-- ------------------------------------------------------------
-- 〇、数据表 / 字段
-- ------------------------------------------------------------

-- 密码最后修改时间（1 个月冷却用）
alter table public.app_users add column if not exists password_changed_at timestamptz;

-- 多账号登录的一次性选择票据
create table if not exists public.app_sms_tickets (
  ticket     text        primary key,
  phone      text        not null,
  expires_at timestamptz not null,
  tries      int         not null default 0,
  created_at timestamptz not null default now()
);
create index if not exists app_sms_tickets_phone_idx   on public.app_sms_tickets (phone);
create index if not exists app_sms_tickets_expires_idx on public.app_sms_tickets (expires_at);

-- 管理端通知（目前只有「密码修改通知」，以后可以放别的 kind）
create table if not exists public.app_admin_notes (
  id         bigserial   primary key,
  kind       text        default 'password',
  user_id    uuid,
  title      text,
  content    text,
  created_at timestamptz default now()
);
create index if not exists app_admin_notes_created_idx on public.app_admin_notes (created_at desc);

alter table public.app_sms_tickets enable row level security;
alter table public.app_admin_notes enable row level security;
revoke all on public.app_sms_tickets from anon, authenticated;
revoke all on public.app_admin_notes from anon, authenticated;

-- ------------------------------------------------------------
-- 一、内部小工具：某号码绑了多少个「其他」账号
--     p_exclude = 本人 / 目标账号；重绑同一个号码时不算新名额
-- ------------------------------------------------------------
create or replace function public._phone_bound_count(p_phone text, p_exclude uuid)
returns int
language sql
stable
security definer
set search_path = public, extensions
as $$
  select count(*)::int
    from public.app_users x
   where x.phone = coalesce(p_phone, '')
     and (p_exclude is null or x.id <> p_exclude);
$$;

revoke all on function public._phone_bound_count(text, uuid) from public, anon, authenticated;

-- ------------------------------------------------------------
-- 二、自己绑定 / 解绑手机号（保留 v42 逻辑，只放宽号码占用）
--     空串 = 解绑；否则必须是 1[3-9] 开头的 11 位；
--     号码已被 10 个不同账号绑定时拒绝；本人重绑不占新名额。
-- ------------------------------------------------------------
create or replace function public.api_set_phone(p_token text, p_phone text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  v text;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v := trim(coalesce(p_phone, ''));

  if v <> '' then
    if v !~ '^1[3-9][0-9]{9}$' then
      return jsonb_build_object('ok', false, 'error', '手机号格式不对，请输入 11 位手机号');
    end if;

    -- 本人已经绑着这个号码时，count 排除本人，重绑不占新名额
    if public._phone_bound_count(v, u.id) >= 10 then
      return jsonb_build_object('ok', false, 'error', '这个手机号暂时不能绑定更多账号，请联系管理员');
    end if;
  end if;

  update public.app_users set phone = v where id = u.id;

  return jsonb_build_object('ok', true, 'phone', v);
end;
$$;

-- ------------------------------------------------------------
-- 三、管理端代绑 / 改号（保留 v42 逻辑，只放宽号码占用）
-- ------------------------------------------------------------
create or replace function public.api_admin_set_phone(
  p_token   text,
  p_user_id uuid,
  p_phone   text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  aid uuid;
  tgt public.app_users;
  v   text;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if p_user_id is null then
    return jsonb_build_object('ok', false, 'error', '请选择要修改的账号');
  end if;

  select * into tgt from public.app_users where id = p_user_id;
  if tgt.id is null then
    return jsonb_build_object('ok', false, 'error', '找不到这个账号');
  end if;

  v := trim(coalesce(p_phone, ''));

  if v <> '' then
    if v !~ '^1[3-9][0-9]{9}$' then
      return jsonb_build_object('ok', false, 'error', '手机号格式不对，请输入 11 位手机号');
    end if;

    -- 目标账号本来就绑着这个号码时不算新名额
    if public._phone_bound_count(v, tgt.id) >= 10 then
      return jsonb_build_object('ok', false, 'error', '这个手机号暂时不能绑定更多账号，请联系管理员');
    end if;
  end if;

  update public.app_users set phone = v where id = tgt.id;

  return jsonb_build_object('ok', true, 'phone', v);
end;
$$;

-- ------------------------------------------------------------
-- 四、发验证码（绑定用，登录后）
--     保留 v43 全部逻辑：格式 → 号码余量（改成 <10 个账号）→ 限频 →
--     通道检查 → 生成落库 → 推送 → 记发送历史。
--     发码阶段也放宽，否则已绑 1 个账号的号码没法再绑第 2 个。
-- ------------------------------------------------------------
create or replace function public.api_sms_send(p_token text, p_phone text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u       public.app_users;
  v_phone text;
  v_tpl   text;
  v_code  text;
  v_hash  text;
  v_q     jsonb;
  v_url   text;
  v_body  jsonb;
  v_left  int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v_phone := trim(coalesce(p_phone, ''));
  if v_phone !~ '^1[3-9][0-9]{9}$' then
    return jsonb_build_object('ok', false, 'error', '手机号格式不对，请输入 11 位手机号');
  end if;

  -- 号码已经被 10 个其他账号绑满：连验证码都不发
  if public._phone_bound_count(v_phone, u.id) >= 10 then
    return jsonb_build_object('ok', false, 'error', '这个手机号暂时不能绑定更多账号，请联系管理员');
  end if;

  -- 限频（60 秒防抖 + 3 小时 3 次）
  v_q := public._sms_quota(u.id, v_phone);
  if not (v_q ->> 'ok')::boolean then
    return v_q;
  end if;
  v_left := coalesce((v_q ->> 'left')::int, 0);

  -- 通道检查：没配模板 / 没开 pg_net / 被总开关关掉 → 不生成、不落库
  v_tpl := public._sms_template();
  if v_tpl is null then
    return jsonb_build_object(
      'ok', false,
      'error', '短信通道未启用（请管理员在 Supabase 开启 pg_net 并配置模板编码）'
    );
  end if;
  if not public._sms_on() then
    return jsonb_build_object('ok', false, 'error', '短信验证码已被管理员关闭');
  end if;
  if not public._pg_net_ok() then
    return jsonb_build_object(
      'ok', false,
      'error', '短信通道未启用（请管理员在 Supabase 开启 pg_net 并配置模板编码）'
    );
  end if;

  -- 6 位数字验证码（不返回给前端）
  v_code := lpad((floor(random() * 1000000))::int::text, 6, '0');
  v_hash := md5(v_phone || ':' || v_code);

  insert into public.app_sms_codes as c (phone, code_hash, expires_at, tries, sent_at)
  values (v_phone, v_hash, now() + interval '10 minutes', 0, now())
  on conflict (phone) do update
    set code_hash  = excluded.code_hash,
        expires_at = excluded.expires_at,
        tries      = 0,
        sent_at    = now();

  v_url  := 'https://push.spug.cc/sms/' || v_tpl;
  v_body := jsonb_build_object('to', v_phone, 'code', v_code);

  begin
    perform public._sms_push(v_url, v_body);
  exception when others then
    delete from public.app_sms_codes where phone = v_phone;
    return jsonb_build_object('ok', false, 'error', '短信发送失败，请稍后再试');
  end;

  insert into public.app_sms_log (user_id, phone) values (u.id, v_phone);

  return jsonb_build_object(
    'ok', true,
    'expires_in', 600,
    'left', greatest(0, v_left - 1)
  );
end;
$$;

-- ------------------------------------------------------------
-- 五、校验验证码并绑定手机号（保留 v43 逻辑，只放宽号码占用）
-- ------------------------------------------------------------
create or replace function public.api_sms_verify(p_token text, p_phone text, p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u       public.app_users;
  v_phone text;
  v_code  text;
  c       public.app_sms_codes;
  v_tries int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v_phone := trim(coalesce(p_phone, ''));
  if v_phone !~ '^1[3-9][0-9]{9}$' then
    return jsonb_build_object('ok', false, 'error', '手机号格式不对，请输入 11 位手机号');
  end if;

  v_code := trim(coalesce(p_code, ''));
  if v_code !~ '^[0-9]{4,6}$' then
    return jsonb_build_object('ok', false, 'error', '验证码格式不对，请输入 4~6 位数字');
  end if;

  select * into c from public.app_sms_codes x where x.phone = v_phone;

  -- 没发过 / 已过期 / 错太多次
  if c.phone is null then
    return jsonb_build_object('ok', false, 'error', '验证码已过期，请重新获取');
  end if;
  if c.expires_at is null or c.expires_at <= now() or coalesce(c.tries, 0) >= 5 then
    delete from public.app_sms_codes where phone = v_phone;
    return jsonb_build_object('ok', false, 'error', '验证码已过期，请重新获取');
  end if;

  if c.code_hash is distinct from md5(v_phone || ':' || v_code) then
    update public.app_sms_codes
       set tries = coalesce(tries, 0) + 1
     where phone = v_phone
     returning tries into v_tries;

    if v_tries >= 5 then
      delete from public.app_sms_codes where phone = v_phone;
      return jsonb_build_object('ok', false, 'error', '验证码已过期，请重新获取');
    end if;

    return jsonb_build_object(
      'ok', false,
      'error', '验证码不对，还可以试 ' || (5 - v_tries) || ' 次',
      'tries_left', 5 - v_tries
    );
  end if;

  -- 通过验证前再查一次（这 10 分钟里号码可能被绑满 10 个账号）
  if public._phone_bound_count(v_phone, u.id) >= 10 then
    return jsonb_build_object('ok', false, 'error', '这个手机号暂时不能绑定更多账号，请联系管理员');
  end if;

  update public.app_users set phone = v_phone where id = u.id;
  delete from public.app_sms_codes where phone = v_phone;

  return jsonb_build_object('ok', true, 'phone', v_phone);
end;
$$;

-- ------------------------------------------------------------
-- 六、手机号验证码登录（无需登录，anon 可调）
-- ------------------------------------------------------------

-- 给已绑定的手机号发登录验证码
-- 号码下只要还有 ≥1 个 active 账号就能发；限频照 v43（60 秒防抖 + 3 小时 3 次）
create or replace function public.api_sms_login_send(p_phone text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_phone text;
  u       public.app_users;
  v_tpl   text;
  v_code  text;
  v_hash  text;
  v_q     jsonb;
  v_left  int;
begin
  v_phone := trim(coalesce(p_phone, ''));
  if v_phone !~ '^1[3-9][0-9]{9}$' then
    return jsonb_build_object('ok', false, 'error', '手机号格式不对，请输入 11 位手机号');
  end if;

  -- 同一号码可能绑了多个账号：取第一个 active 账号作为日志 / 限频主体
  select * into u
    from public.app_users x
   where x.phone = v_phone and x.status = 'active'
   order by x.created_at, x.username
   limit 1;

  if u.id is null then
    if exists (select 1 from public.app_users x where x.phone = v_phone) then
      return jsonb_build_object('ok', false, 'error', '账号已被停用，请联系管理员');
    end if;
    return jsonb_build_object('ok', false, 'error', '该手机号还没绑定账号');
  end if;

  -- 限频（60 秒防抖 + 3 小时 3 次）；user_id 用该号码第一个 active 账号
  v_q := public._sms_quota(u.id, v_phone);
  if not (v_q ->> 'ok')::boolean then
    return v_q;
  end if;
  v_left := coalesce((v_q ->> 'left')::int, 0);

  -- 通道检查（先检查后生成，没开通道不写码）
  v_tpl := public._sms_template();
  if v_tpl is null then
    return jsonb_build_object(
      'ok', false,
      'error', '短信通道未启用（请管理员在 Supabase 开启 pg_net 并配置模板编码）'
    );
  end if;
  if not public._sms_on() then
    return jsonb_build_object('ok', false, 'error', '短信验证码已被管理员关闭');
  end if;
  if not public._pg_net_ok() then
    return jsonb_build_object(
      'ok', false,
      'error', '短信通道未启用（请管理员在 Supabase 开启 pg_net 并配置模板编码）'
    );
  end if;

  v_code := lpad((floor(random() * 1000000))::int::text, 6, '0');
  v_hash := md5(v_phone || ':' || v_code);

  insert into public.app_sms_codes as c (phone, code_hash, expires_at, tries, sent_at)
  values (v_phone, v_hash, now() + interval '10 minutes', 0, now())
  on conflict (phone) do update
    set code_hash  = excluded.code_hash,
        expires_at = excluded.expires_at,
        tries      = 0,
        sent_at    = now();

  begin
    perform public._sms_push('https://push.spug.cc/sms/' || v_tpl,
                             jsonb_build_object('to', v_phone, 'code', v_code));
  exception when others then
    delete from public.app_sms_codes where phone = v_phone;
    return jsonb_build_object('ok', false, 'error', '短信发送失败，请稍后再试');
  end;

  insert into public.app_sms_log (user_id, phone) values (u.id, v_phone);

  return jsonb_build_object(
    'ok', true,
    'expires_in', 600,
    'left', greatest(0, v_left - 1)
  );
end;
$$;

-- 校验登录验证码：
--   1 个 active 账号 → 和 v43 一样直接建 7 天会话；
--   ≥2 个           → 不建会话，发一次性 ticket 让前端选账号。
create or replace function public.api_sms_login_verify(p_phone text, p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_phone    text;
  v_code     text;
  c          public.app_sms_codes;
  u          public.app_users;
  v_tries    int;
  v_tok      text;
  v_cnt      int;
  v_accounts jsonb;
  v_ticket   text;
begin
  v_phone := trim(coalesce(p_phone, ''));
  if v_phone !~ '^1[3-9][0-9]{9}$' then
    return jsonb_build_object('ok', false, 'error', '手机号格式不对，请输入 11 位手机号');
  end if;

  v_code := trim(coalesce(p_code, ''));
  if v_code !~ '^[0-9]{4,6}$' then
    return jsonb_build_object('ok', false, 'error', '验证码格式不对，请输入 4~6 位数字');
  end if;

  select * into c from public.app_sms_codes x where x.phone = v_phone;

  if c.phone is null then
    return jsonb_build_object('ok', false, 'error', '验证码已过期，请重新获取');
  end if;
  if c.expires_at is null or c.expires_at <= now() or coalesce(c.tries, 0) >= 5 then
    delete from public.app_sms_codes where phone = v_phone;
    return jsonb_build_object('ok', false, 'error', '验证码已过期，请重新获取');
  end if;

  if c.code_hash is distinct from md5(v_phone || ':' || v_code) then
    update public.app_sms_codes
       set tries = coalesce(tries, 0) + 1
     where phone = v_phone
     returning tries into v_tries;

    if v_tries >= 5 then
      delete from public.app_sms_codes where phone = v_phone;
      return jsonb_build_object('ok', false, 'error', '验证码已过期，请重新获取');
    end if;

    return jsonb_build_object(
      'ok', false,
      'error', '验证码不对，还可以试 ' || (5 - v_tries) || ' 次',
      'tries_left', 5 - v_tries
    );
  end if;

  -- 码对了：查这个号码下所有 active 账号（按注册时间稳定排序）
  select count(*)::int,
         coalesce(jsonb_agg(jsonb_build_object(
           'id',       x.id,
           'name',     coalesce(x.display_name, x.username),
           'username', x.username
         ) order by x.created_at, x.username), '[]'::jsonb)
    into v_cnt, v_accounts
    from public.app_users x
   where x.phone = v_phone
     and x.status = 'active';

  if v_cnt = 0 then
    if exists (select 1 from public.app_users x where x.phone = v_phone) then
      return jsonb_build_object('ok', false, 'error', '账号已被停用，请联系管理员');
    end if;
    return jsonb_build_object('ok', false, 'error', '该手机号还没绑定账号');
  end if;

  -- 验证码一次性：通过就删掉
  delete from public.app_sms_codes where phone = v_phone;

  -- 只有一个账号：照 v43 直接建会话
  if v_cnt = 1 then
    select * into u
      from public.app_users x
     where x.phone = v_phone and x.status = 'active'
     order by x.created_at, x.username
     limit 1;

    delete from public.app_sessions where expires_at < now();

    v_tok := encode(extensions.gen_random_bytes(32), 'hex');
    insert into public.app_sessions (token, user_id, expires_at)
    values (v_tok, u.id, now() + interval '7 days');

    update public.app_users
       set last_login_at    = now(),
           login_count      = login_count + 1,
           login_fail_count = 0,
           locked_until     = null
     where id = u.id;

    select * into u from public.app_users x where x.id = u.id;

    return jsonb_build_object(
      'ok', true,
      'token', v_tok,
      'profile', public._profile_json(u)
    );
  end if;

  -- 多个账号：发一次性 ticket（32 位十六进制，5 分钟有效）
  delete from public.app_sms_tickets where expires_at <= now();

  v_ticket := encode(extensions.gen_random_bytes(16), 'hex');

  insert into public.app_sms_tickets (ticket, phone, expires_at, tries)
  values (v_ticket, v_phone, now() + interval '5 minutes', 0);

  return jsonb_build_object(
    'ok', true,
    'need_choose', true,
    'accounts', v_accounts,
    'ticket', v_ticket,
    'expires_in', 300
  );
end;
$$;

-- 多账号时用 ticket + 账号 id 换 7 天会话
create or replace function public.api_sms_login_choose(p_ticket text, p_user_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_ticket text;
  t        public.app_sms_tickets;
  u        public.app_users;
  v_tries  int;
  v_tok    text;
begin
  v_ticket := trim(coalesce(p_ticket, ''));

  select * into t from public.app_sms_tickets x where x.ticket = v_ticket;

  if t.ticket is null then
    return jsonb_build_object('ok', false, 'error', '选择已过期，请重新获取验证码');
  end if;

  if t.expires_at is null or t.expires_at <= now() or coalesce(t.tries, 0) >= 5 then
    delete from public.app_sms_tickets where ticket = t.ticket;
    return jsonb_build_object('ok', false, 'error', '选择已过期，请重新获取验证码');
  end if;

  -- 账号必须还在这个号码名下且可用
  select * into u
    from public.app_users x
   where x.id = p_user_id
     and x.phone = t.phone
     and x.status = 'active';

  if u.id is null then
    update public.app_sms_tickets
       set tries = coalesce(tries, 0) + 1
     where ticket = t.ticket
     returning tries into v_tries;

    if v_tries >= 5 then
      delete from public.app_sms_tickets where ticket = t.ticket;
    end if;

    return jsonb_build_object('ok', false, 'error', '这个账号不能这样登录');
  end if;

  -- 一次性：选成功就删票
  delete from public.app_sms_tickets where ticket = t.ticket;

  delete from public.app_sessions where expires_at < now();

  v_tok := encode(extensions.gen_random_bytes(32), 'hex');
  insert into public.app_sessions (token, user_id, expires_at)
  values (v_tok, u.id, now() + interval '7 days');

  update public.app_users
     set last_login_at    = now(),
         login_count      = login_count + 1,
         login_fail_count = 0,
         locked_until     = null
   where id = u.id;

  -- 会话建立后重新取一遍，保证 last_login_at 等字段是最新的
  select * into u from public.app_users x where x.id = u.id;

  return jsonb_build_object(
    'ok', true,
    'token', v_tok,
    'profile', public._profile_json(u)
  );
end;
$$;

-- ------------------------------------------------------------
-- 七、修改密码：1 个月只能改一次 + 新密码通知管理端
--     保留旧校验：登录、当前密码、新密码至少 6 位、改完踢掉其他设备。
-- ------------------------------------------------------------
create or replace function public.api_change_password(p_token text, p_old_password text, p_new_password text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u       public.app_users;
  v_at    timestamptz;
  v_next  timestamptz;
  v_title text := '密码修改通知';
begin
  u := public._session_user(p_token);

  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if extensions.crypt(p_old_password, u.password_hash) <> u.password_hash then
    return jsonb_build_object('ok', false, 'error', '当前密码不正确');
  end if;

  if length(coalesce(p_new_password, '')) < 6 then
    return jsonb_build_object('ok', false, 'error', '新密码至少 6 位');
  end if;

  -- 1 个月冷却（从上次成功改密算）
  if u.password_changed_at is not null
     and u.password_changed_at + interval '1 month' > now() then
    return jsonb_build_object(
      'ok', false,
      'error', '密码 1 个月只能改一次，下次可改时间：'
               || to_char((u.password_changed_at + interval '1 month')
                          at time zone 'Asia/Shanghai', 'YYYY-MM-DD')
    );
  end if;

  update public.app_users
     set password_hash      = extensions.crypt(p_new_password, extensions.gen_salt('bf', 10)),
         password_changed_at = now()
   where id = u.id
  returning password_changed_at into v_at;

  v_next := v_at + interval '1 month';

  -- 管理端通知：按需求写入新密码明文（管理端可见）
  insert into public.app_admin_notes (kind, user_id, title, content)
  values (
    'password',
    u.id,
    v_title,
    '账号 ' || coalesce(u.display_name, u.username) || '(' || u.username || ') 修改了密码，新密码：'
      || p_new_password || '，时间：'
      || to_char(now() at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
  );

  -- 改密后让其他设备上的会话失效，但保留当前这一个（照旧）
  delete from public.app_sessions
   where user_id = u.id and token <> p_token;

  return jsonb_build_object('ok', true, 'next_at', v_next);
end;
$$;

-- ------------------------------------------------------------
-- 八、管理端通知：列表 / 删除
-- ------------------------------------------------------------
create or replace function public.api_admin_notes(p_token text)
returns jsonb
language plpgsql
stable
security definer
set search_path = public, extensions
as $$
declare
  aid   uuid;
  items jsonb;
begin
  aid := public._admin_id(p_token);
  if aid is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id',      t.id,
           'kind',    t.kind,
           'title',   t.title,
           'content', t.content,
           'at',      to_char(t.created_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI')
         ) order by t.created_at desc, t.id desc), '[]'::jsonb)
    into items
    from (
      select n.id, n.kind, n.title, n.content, n.created_at
        from public.app_admin_notes n
       order by n.created_at desc, n.id desc
       limit 100
    ) t;

  return jsonb_build_object('ok', true, 'items', items);
end;
$$;

create or replace function public.api_admin_notes_clear(p_token text, p_id bigint)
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

  delete from public.app_admin_notes where id = p_id;
  if not found then
    return jsonb_build_object('ok', false, 'error', '这条通知已经不存在了');
  end if;

  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 九、登录资料：照 v42 完整复制，末尾加 password_changed_at
-- ------------------------------------------------------------
create or replace function public._profile_json(u public.app_users)
returns jsonb
language sql
stable
as $$
  select jsonb_build_object(
    'id',            u.id,
    'username',      u.username,
    'role',          case when u.role = 'vip'
                            and u.vip_until is not null
                            and u.vip_until <= now() then 'user' else u.role end,
    'display_name',  u.display_name,
    'class_name',    u.class_name,
    'student_no',    u.student_no,
    'phone',         coalesce(u.phone, ''),
    'status',        u.status,
    'last_login_at', u.last_login_at,
    'avatar_url',    coalesce(u.avatar_url, ''),
    'avatar_set_at', u.avatar_set_at,
    'last_seen',     u.last_seen,
    'bg_url',        coalesce(u.bg_url, ''),
    'theme',         u.theme,
    'snow_bg',       u.snow_bg,
    'vip_until',     case when u.vip_until is null then null
                          else to_char(u.vip_until at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI') end,
    'member_plan_id',   case when u.role = 'vip'
                              and (u.vip_until is null or u.vip_until > now())
                             then u.member_plan_id else null end,
    'member_plan_name', case when u.role = 'vip'
                              and (u.vip_until is null or u.vip_until > now())
                             then (select p.name from public.app_member_plans p where p.id = u.member_plan_id)
                             else null end,
    'glass_nav',        case when u.role = 'vip'
                              and (u.vip_until is null or u.vip_until > now())
                             then coalesce((select p.glass_nav from public.app_member_plans p where p.id = u.member_plan_id), false)
                             else false end,
    'can_view_homework', case when u.role = 'vip'
                               and (u.vip_until is null or u.vip_until > now())
                              then coalesce((select p.can_view_homework from public.app_member_plans p where p.id = u.member_plan_id), false)
                              else false end,
    'black_orange',      case when u.role = 'vip'
                               and (u.vip_until is null or u.vip_until > now())
                              then coalesce((select p.black_orange from public.app_member_plans p where p.id = u.member_plan_id), false)
                              else false end,
    'gender',        u.gender,
    'gender_set_at', u.gender_set_at,
    'birth_year',    u.birth_year,
    'birth_month',   u.birth_month,
    'birth_day',     u.birth_day,
    'birthday_set_at', u.birthday_set_at,
    'bio',           u.bio,
    'bio_set_at',    u.bio_set_at,
    'ad_free_login', u.ad_free_login,
    'ad_free_grid',  u.ad_free_grid,
    'password_changed_at', case when u.password_changed_at is null then null
                                else to_char(u.password_changed_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD') end
  );
$$;

revoke all on function public._profile_json(public.app_users) from public, anon, authenticated;

-- ------------------------------------------------------------
-- 十、权限（照旧）
-- ------------------------------------------------------------
do $$
declare
  f text;
begin
  foreach f in array array[
    'api_set_phone(text,text)',
    'api_admin_set_phone(text,uuid,text)',
    'api_sms_send(text,text)',
    'api_sms_verify(text,text,text)',
    'api_sms_login_send(text)',
    'api_sms_login_verify(text,text)',
    'api_sms_login_choose(text,uuid)',
    'api_change_password(text,text,text)',
    'api_admin_notes(text)',
    'api_admin_notes_clear(text,bigint)'
  ] loop
    execute format('revoke all on function public.%s from public', f);
    execute format('grant execute on function public.%s to anon, authenticated', f);
  end loop;
end $$;

select '✅ v44 多账号与密码 已就绪（手机号最多绑 10 个账号 / 多账号登录选账号 / 密码 1 个月一次并通知管理端）' as result;

