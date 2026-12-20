-- ============================================================
-- v72 · 邮箱绑定（验证码邮件）
-- ------------------------------------------------------------
-- 1) app_users 增加 email / email_at
-- 2) app_email_codes：每个账号一条待验证的验证码（15 分钟有效）
-- 3) api_email_status       查当前绑定的邮箱
-- 4) api_email_send_code    生成 6 位验证码（前端用推送链接发邮件）
-- 5) api_email_bind         校验验证码并绑定
-- 说明：邮件由前端调用 push.spug.cc 的模板链接发送，所以验证码会返回给
--       当前登录的本人；数据库只负责生成、限频和校验。
-- 可重复执行。
-- ============================================================

alter table public.app_users add column if not exists email    text default '';
alter table public.app_users add column if not exists email_at timestamptz;

update public.app_users set email = '' where email is null;
alter table public.app_users alter column email set default '';

-- 一个邮箱只能绑一个账号（空串不算）
create unique index if not exists app_users_email_uniq
  on public.app_users (lower(email)) where coalesce(email, '') <> '';

create table if not exists public.app_email_codes (
  user_id    uuid        primary key references public.app_users(id) on delete cascade,
  email      text        not null,
  code       text        not null,
  tries      int         not null default 0,
  expires_at timestamptz not null,
  sent_at    timestamptz not null default now()
);
alter table public.app_email_codes enable row level security;
revoke all on public.app_email_codes from anon, authenticated;

-- ------------------------------------------------------------
-- 查状态
-- ------------------------------------------------------------
create or replace function public.api_email_status(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  return jsonb_build_object(
    'ok', true,
    'email', coalesce(u.email, ''),
    'email_at', case when u.email_at is null then null
                    else to_char(u.email_at at time zone 'Asia/Shanghai', 'YYYY-MM-DD HH24:MI') end
  );
end
$$;
revoke all on function public.api_email_status(text) from public;
grant execute on function public.api_email_status(text) to anon, authenticated;

-- ------------------------------------------------------------
-- 发验证码（只生成，不真发邮件）
-- ------------------------------------------------------------
create or replace function public.api_email_send_code(p_token text, p_email text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  c    public.app_email_codes;
  v    text;
  vc   text;
  wait int;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;
  if u.status <> 'active' then
    return jsonb_build_object('ok', false, 'error', '这个账号已被停用');
  end if;

  v := lower(trim(coalesce(p_email, '')));
  if v = '' then
    return jsonb_build_object('ok', false, 'error', '请先填邮箱');
  end if;
  if length(v) > 120 or v !~ '^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$' then
    return jsonb_build_object('ok', false, 'error', '邮箱格式不对');
  end if;
  if exists (select 1 from public.app_users x
              where lower(coalesce(x.email, '')) = v and x.id <> u.id) then
    return jsonb_build_object('ok', false, 'error', '这个邮箱已经绑定了别的账号');
  end if;

  select * into c from public.app_email_codes where user_id = u.id;
  if c.user_id is not null then
    wait := greatest(0, 60 - floor(extract(epoch from (now() - c.sent_at)))::int);
    if wait > 0 then
      return jsonb_build_object('ok', false, 'error', '发得太快了，' || wait || ' 秒后再试', 'wait', wait);
    end if;
  end if;

  vc := lpad((floor(random() * 1000000))::int::text, 6, '0');

  insert into public.app_email_codes as t (user_id, email, code, tries, expires_at, sent_at)
  values (u.id, v, vc, 0, now() + interval '15 minutes', now())
  on conflict (user_id) do update
    set email = excluded.email, code = excluded.code, tries = 0,
        expires_at = excluded.expires_at, sent_at = excluded.sent_at;

  return jsonb_build_object('ok', true, 'email', v, 'code', vc, 'minute', 15);
end
$$;
revoke all on function public.api_email_send_code(text, text) from public;
grant execute on function public.api_email_send_code(text, text) to anon, authenticated;

-- ------------------------------------------------------------
-- 校验并绑定
-- ------------------------------------------------------------
create or replace function public.api_email_bind(p_token text, p_email text, p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  c public.app_email_codes;
  v text;
  k text;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  v := lower(trim(coalesce(p_email, '')));
  k := trim(coalesce(p_code, ''));

  select * into c from public.app_email_codes where user_id = u.id for update;
  if c.user_id is null then
    return jsonb_build_object('ok', false, 'error', '先点「获取验证码」');
  end if;
  if lower(c.email) <> v then
    return jsonb_build_object('ok', false, 'error', '邮箱和收验证码的不一样，重新获取');
  end if;
  if c.expires_at <= now() then
    delete from public.app_email_codes where user_id = u.id;
    return jsonb_build_object('ok', false, 'error', '验证码过期了，重新获取');
  end if;
  if c.tries >= 6 then
    delete from public.app_email_codes where user_id = u.id;
    return jsonb_build_object('ok', false, 'error', '错太多次了，重新获取验证码');
  end if;
  if c.code <> k then
    update public.app_email_codes set tries = tries + 1 where user_id = u.id;
    return jsonb_build_object('ok', false, 'error', '验证码不对，还可以试 ' || (5 - c.tries) || ' 次');
  end if;

  if exists (select 1 from public.app_users x
              where lower(coalesce(x.email, '')) = v and x.id <> u.id) then
    return jsonb_build_object('ok', false, 'error', '这个邮箱已经绑定了别的账号');
  end if;

  update public.app_users set email = v, email_at = now() where id = u.id;
  delete from public.app_email_codes where user_id = u.id;

  return jsonb_build_object('ok', true, 'email', v);
end
$$;
revoke all on function public.api_email_bind(text, text, text) from public;
grant execute on function public.api_email_bind(text, text, text) to anon, authenticated;

select '✅ v72 邮箱绑定 已就绪' as result;
