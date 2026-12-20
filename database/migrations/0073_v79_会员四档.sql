-- v79 会员四档改名（Pro / Work / ProMax / HP）+ 价格写库 + 别人的档位接口
-- 幂等：重复执行不会出问题；不会删除任何方案，也不会动任何人的 member_plan_id，
-- 所以已经开通的会员一个都不会掉。

-- 1) 价格列（原来没有这一列，订单里的价格一直是空串）
alter table public.app_member_plans
  add column if not exists price numeric(10,2);

-- 2) 按老名字改名（先改名，再写价格，避免重复执行时互相影响）
update public.app_member_plans set name = 'HP'
 where name ~* 'super\s*work';
update public.app_member_plans set name = 'ProMax'
 where name ~* 'super' and name !~* 'lite|work|max';
update public.app_member_plans set name = 'Work'
 where name ~* '作业|work' and name !~* 'super|hp|promax';
update public.app_member_plans set name = 'Pro'
 where name ~* 'lite';

-- 3) 价格和档位顺序（sort 越小档位越高：HP > ProMax > Work > Pro）
update public.app_member_plans set price = 24.9, sort = 1 where name = 'HP';
update public.app_member_plans set price = 14.9, sort = 2 where name = 'ProMax';
update public.app_member_plans set price = 12.9, sort = 3 where name = 'Work';
update public.app_member_plans set price =  9.9, sort = 4 where name = 'Pro';

-- 3.1) 专属能力跟着档位走：
--      Pro     什么额外的都没有
--      Work    看作业参考答案
--      ProMax  毛玻璃底栏 + 黑橙主题
--      HP      毛玻璃 + 黑橙 + 参考答案（全都有）
update public.app_member_plans
   set glass_nav         = (name in ('ProMax', 'HP')),
       black_orange      = (name in ('ProMax', 'HP')),
       can_view_homework = (name in ('Work', 'HP'))
 where name in ('Pro', 'Work', 'ProMax', 'HP');

-- 4) 别人的档位：论坛、评论区要显示「他是哪一档」
create or replace function public.api_user_tiers(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  u   public.app_users;
  res jsonb := '{}'::jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_object_agg(x.id::text, coalesce(mp.name, '')), '{}'::jsonb)
    into res
    from public.app_users x
    left join public.app_member_plans mp on mp.id = x.member_plan_id
   where x.role is distinct from 'admin';

  return jsonb_build_object('ok', true, 'tiers', res);
end $$;

revoke all on function public.api_user_tiers(text) from public;
grant execute on function public.api_user_tiers(text) to anon, authenticated;

-- 5) 管理端不能再改价格/权益：只保留「看谁在用」
--    （前端已经把编辑入口去掉，这里再兜一层，防止旧页面还能提交）
create or replace function public.api_admin_member_plan_save(
  p_token text, p_id uuid, p_name text,
  p_glass boolean default false,
  p_homework boolean default false,
  p_black_orange boolean default false
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare u public.app_users;
begin
  u := public._session_user(p_token);
  if u.id is null or u.role <> 'admin' then
    return jsonb_build_object('ok', false, 'error', '没有权限');
  end if;
  return jsonb_build_object('ok', false, 'error', '会员档位已经固定，价格和权益不能再改，只能看谁在用');
end $$;

revoke all on function public.api_admin_member_plan_save(text, uuid, text, boolean, boolean, boolean) from public;
grant execute on function public.api_admin_member_plan_save(text, uuid, text, boolean, boolean, boolean) to anon, authenticated;

-- 6) 下单时允许客户端把「年卡折后价」传进来（原来的函数只会读方案表里的月价）
create or replace function public.api_order_create(
  p_token    text,
  p_plan_id  uuid,
  p_days     int,
  p_note     text default '',
  p_price    text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u       public.app_users;
  pl      public.app_member_plans;
  d       int;
  used    int;
  price   text := '';
  note    text;
  newid   bigint;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  if p_plan_id is null then
    return jsonb_build_object('ok', false, 'error', '请选择一个会员方案');
  end if;

  select * into pl from public.app_member_plans where id = p_plan_id;
  if pl.id is null then
    return jsonb_build_object('ok', false, 'error', '这个会员方案已经不存在了');
  end if;

  d := coalesce(p_days, 0);
  if d < 1 or d > 3650 then
    return jsonb_build_object('ok', false, 'error', '天数要在 1-3650 之间');
  end if;

  select count(*) into used
    from public.app_orders
   where user_id = u.id and status = 'pending';
  if used >= 3 then
    return jsonb_build_object('ok', false, 'error', '已经有 3 个待处理订单，等管理员处理完再下吧');
  end if;

  /* 优先用客户端传过来的价格（年卡 8 折），没有就用方案表里的月价 */
  price := coalesce(nullif(trim(coalesce(p_price, '')), ''),
                    coalesce(to_jsonb(pl) ->> 'price', ''));
  note  := left(trim(coalesce(p_note, '')), 200);

  insert into public.app_orders (user_id, plan_id, days, price, note, status)
  values (u.id, p_plan_id, d, price, note, 'pending')
  returning id into newid;

  return jsonb_build_object('ok', true, 'id', newid);
end;
$$;

-- 旧的四参数版本会和新的重载打架，删掉
drop function if exists public.api_order_create(text, uuid, int, text);

revoke all on function public.api_order_create(text, uuid, int, text, text) from public;
grant execute on function public.api_order_create(text, uuid, int, text, text) to anon, authenticated;

select name, price, sort from public.app_member_plans order by sort;
