-- v65 管理端改别人的生日
create or replace function public.api_admin_set_birthday(
  p_token text, p_user_id uuid, p_year int, p_month int, p_day int)
returns jsonb language plpgsql security definer set search_path = public, extensions
as $$
declare u public.app_users; y int; m int; d int;
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录'); end if;
  if u.role not in ('admin', 'staff') then return jsonb_build_object('ok', false, 'error', '没有权限'); end if;
  if p_user_id is null then return jsonb_build_object('ok', false, 'error', '先选一个人'); end if;

  y := nullif(p_year, 0);
  m := nullif(p_month, 0);
  d := nullif(p_day, 0);
  if y is not null and (y < 1990 or y > 2025) then
    return jsonb_build_object('ok', false, 'error', '年份看着不对');
  end if;
  if m is not null and (m < 1 or m > 12) then
    return jsonb_build_object('ok', false, 'error', '月份要是 1-12');
  end if;
  if d is not null and (d < 1 or d > 31) then
    return jsonb_build_object('ok', false, 'error', '日期要是 1-31');
  end if;
  if y is null and (m is not null or d is not null) then
    return jsonb_build_object('ok', false, 'error', '只填月日的话也要选年份');
  end if;

  update public.app_users
     set birth_year = y, birth_month = m, birth_day = d, birthday_set_at = now()
   where id = p_user_id;
  if not found then return jsonb_build_object('ok', false, 'error', '这个账号不在了'); end if;
  return jsonb_build_object('ok', true, 'year', y, 'month', m, 'day', d);
end $$;
revoke all on function public.api_admin_set_birthday(text, uuid, int, int, int) from public;
grant execute on function public.api_admin_set_birthday(text, uuid, int, int, int) to anon, authenticated;

select '✅ v65 管理端改生日 已就绪' as result;
