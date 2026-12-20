-- ============================================================
-- v84 · 更多 · 账本（每位同学自己的收支记录）
-- 用法：Supabase → SQL Editor → 整段粘贴 → Run。可重复执行。
--
-- 数据只属于当前登录用户：
--   app_ledger      一个人可以有多条记录，RLS 开启并禁止浏览器直接读写
--   api_ledger_list   读自己的全部记录
--   api_ledger_add    新增一笔（in = 存入，out = 消耗）
--   api_ledger_delete 删除自己的一笔
--   api_ledger_clear  清空自己的记录
-- 所有操作都必须带登录 token，只能操作自己的数据。
-- ============================================================

create table if not exists public.app_ledger (
  id         uuid primary key default gen_random_uuid(),
  user_id    uuid not null references public.app_users(id) on delete cascade,
  kind       text not null check (kind in ('in', 'out')),
  amount     numeric(14,2) not null check (amount > 0 and amount <= 100000000),
  note       text not null default '' check (char_length(note) <= 40),
  created_at timestamptz not null default now()
);

create index if not exists app_ledger_user_time_idx
  on public.app_ledger (user_id, created_at desc);

alter table public.app_ledger enable row level security;
revoke all on table public.app_ledger from public, anon, authenticated;

-- ------------------------------------------------------------
-- 读自己的全部账本记录（按时间倒序）
-- ------------------------------------------------------------
create or replace function public.api_ledger_list(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  v_items jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', l.id,
           'kind', l.kind,
           'amount', l.amount,
           'note', l.note,
           'created_at', l.created_at
         ) order by l.created_at desc, l.id desc), '[]'::jsonb)
    into v_items
    from public.app_ledger l
   where l.user_id = u.id;

  return jsonb_build_object('ok', true, 'items', v_items);
end;
$$;

-- ------------------------------------------------------------
-- 新增一笔：由服务端校验类型、金额、备注
-- p_kind: 'in' 存入 / 'out' 消耗
-- ------------------------------------------------------------
create or replace function public.api_ledger_add(
  p_token text,
  p_kind text,
  p_amount numeric,
  p_note text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u       public.app_users;
  v_kind  text := lower(btrim(coalesce(p_kind, '')));
  v_note  text := btrim(coalesce(p_note, ''));
  v_amt   numeric;
  v_item  public.app_ledger;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if v_kind not in ('in', 'out') then
    return jsonb_build_object('ok', false, 'error', '类型只能是存入或消耗');
  end if;
  if p_amount is null then
    return jsonb_build_object('ok', false, 'error', '请输入金额');
  end if;
  v_amt := round(p_amount, 2);
  if v_amt <= 0 then
    return jsonb_build_object('ok', false, 'error', '金额要大于 0');
  end if;
  if v_amt > 100000000 then
    return jsonb_build_object('ok', false, 'error', '金额太大了');
  end if;
  if char_length(v_note) > 40 then
    return jsonb_build_object('ok', false, 'error', '备注最多 40 个字');
  end if;

  insert into public.app_ledger (user_id, kind, amount, note)
  values (u.id, v_kind, v_amt, v_note)
  returning * into v_item;

  return jsonb_build_object('ok', true, 'item', jsonb_build_object(
    'id', v_item.id,
    'kind', v_item.kind,
    'amount', v_item.amount,
    'note', v_item.note,
    'created_at', v_item.created_at
  ));
end;
$$;

-- ------------------------------------------------------------
-- 删除自己的一笔
-- ------------------------------------------------------------
create or replace function public.api_ledger_delete(p_token text, p_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  v_n integer;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  delete from public.app_ledger
   where id = p_id and user_id = u.id;
  get diagnostics v_n = row_count;
  if v_n = 0 then
    return jsonb_build_object('ok', false, 'error', '这笔记录不存在或已经删除');
  end if;

  return jsonb_build_object('ok', true);
end;
$$;

-- ------------------------------------------------------------
-- 清空自己的全部记录
-- ------------------------------------------------------------
create or replace function public.api_ledger_clear(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u public.app_users;
  v_n integer;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  delete from public.app_ledger where user_id = u.id;
  get diagnostics v_n = row_count;
  return jsonb_build_object('ok', true, 'deleted', v_n);
end;
$$;

-- ------------------------------------------------------------
-- 权限：只允许通过 RPC 使用，表本身不允许客户端直接读写
-- ------------------------------------------------------------
revoke all on function public.api_ledger_list(text) from public;
revoke all on function public.api_ledger_add(text, text, numeric, text) from public;
revoke all on function public.api_ledger_delete(text, uuid) from public;
revoke all on function public.api_ledger_clear(text) from public;
grant execute on function public.api_ledger_list(text) to anon, authenticated;
grant execute on function public.api_ledger_add(text, text, numeric, text) to anon, authenticated;
grant execute on function public.api_ledger_delete(text, uuid) to anon, authenticated;
grant execute on function public.api_ledger_clear(text) to anon, authenticated;

notify pgrst, 'reload schema';

select '✅ v84 账本已就绪' as result;
