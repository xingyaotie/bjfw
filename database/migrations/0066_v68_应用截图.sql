-- v68 应用支持多张截图
alter table public.app_apps add column if not exists shots jsonb not null default '[]'::jsonb;

create or replace function public.api_apps_list(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  apps jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then
    return jsonb_build_object('ok', false, 'error', '登录已过期，请重新登录');
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', a.id, 'name', a.name, 'intro', a.intro,
           'cover_url', a.cover_url, 'shots', coalesce(a.shots, '[]'::jsonb),
           'variants', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', v.id, 'kind', v.kind, 'price', v.price, 'note', v.note,
                      'pkg_url', case when paid.id is not null then v.pkg_url else '' end,
                      'is_link', v.is_link,
                      'pending', exists (select 1 from public.app_app_orders o
                                          where o.variant_id = v.id and o.user_id = u.id and o.status = 'pending'),
                      'paid', (paid.id is not null)
                    ) order by v.sort, v.id)
               from public.app_app_variants v
               left join lateral (
                 select o.id from public.app_app_orders o
                  where o.variant_id = v.id and o.user_id = u.id and o.status = 'paid' limit 1
               ) paid on true
              where v.app_id = a.id
           ), '[]'::jsonb)
         ) order by a.sort, a.created_at), '[]'::jsonb)
    into apps
    from public.app_apps a
   where a.on_sale;

  return jsonb_build_object('ok', true, 'items', apps);
end
$$;
revoke all on function public.api_apps_list(text) from public;
grant execute on function public.api_apps_list(text) to anon, authenticated;

create or replace function public.api_admin_apps(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u    public.app_users;
  apps jsonb;
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期'); end if;
  if u.role not in ('admin', 'staff') then return jsonb_build_object('ok', false, 'error', '没有权限'); end if;

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', a.id, 'name', a.name, 'intro', a.intro,
           'cover_url', a.cover_url, 'shots', coalesce(a.shots, '[]'::jsonb),
           'on_sale', a.on_sale, 'sort', a.sort,
           'variants', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'id', v.id, 'kind', v.kind, 'price', v.price, 'note', v.note,
                      'pkg_url', v.pkg_url, 'is_link', v.is_link,
                      'sold', (select count(*) from public.app_app_orders o
                                where o.variant_id = v.id and o.status = 'paid')
                    ) order by v.sort, v.id)
               from public.app_app_variants v where v.app_id = a.id
           ), '[]'::jsonb)
         ) order by a.sort, a.created_at), '[]'::jsonb)
    into apps
    from public.app_apps a;

  return jsonb_build_object('ok', true, 'items', apps);
end
$$;
revoke all on function public.api_admin_apps(text) from public;
grant execute on function public.api_admin_apps(text) to anon, authenticated;

create or replace function public.api_admin_app_save(
  p_token text, p_id uuid, p_name text, p_intro text, p_cover text,
  p_on_sale boolean, p_sort int, p_variants jsonb, p_shots jsonb default '[]'::jsonb)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  u   public.app_users;
  nm  text;
  aid uuid;
  it  jsonb;
  sh  jsonb := case when p_shots is null then '[]'::jsonb else p_shots end;
begin
  u := public._session_user(p_token);
  if u.id is null then return jsonb_build_object('ok', false, 'error', '登录已过期'); end if;
  if u.role not in ('admin', 'staff') then return jsonb_build_object('ok', false, 'error', '没有权限'); end if;

  nm := left(trim(coalesce(p_name, '')), 40);
  if nm = '' then return jsonb_build_object('ok', false, 'error', '应用名字要填'); end if;
  if jsonb_typeof(sh) <> 'array' then sh := '[]'::jsonb; end if;

  if p_id is null then
    insert into public.app_apps (name, intro, cover_url, on_sale, sort, shots)
    values (nm, left(coalesce(p_intro, ''), 4000), coalesce(p_cover, ''),
            coalesce(p_on_sale, true), coalesce(p_sort, 100), sh)
    returning id into aid;
  else
    aid := p_id;
    update public.app_apps
       set name = nm, intro = left(coalesce(p_intro, ''), 4000),
           cover_url = coalesce(p_cover, cover_url),
           on_sale = coalesce(p_on_sale, true),
           sort = coalesce(p_sort, sort),
           shots = sh
     where id = p_id;
    if not found then return jsonb_build_object('ok', false, 'error', '这个应用不在了'); end if;
    delete from public.app_app_variants where app_id = p_id;
  end if;

  if p_variants is not null and jsonb_typeof(p_variants) = 'array' then
    for it in select * from jsonb_array_elements(p_variants) loop
      insert into public.app_app_variants (app_id, kind, price, note, pkg_url, is_link, sort)
      values (aid, left(coalesce(it->>'kind', ''), 20),
              round(greatest(0, coalesce((it->>'price')::numeric, 0)), 2),
              left(coalesce(it->>'note', ''), 60),
              coalesce(it->>'pkg_url', ''),
              coalesce((it->>'is_link')::boolean, false),
              coalesce((it->>'sort')::int, 100));
    end loop;
  end if;

  return jsonb_build_object('ok', true, 'id', aid);
end
$$;
revoke all on function public.api_admin_app_save(text, uuid, text, text, text, boolean, int, jsonb, jsonb) from public;
grant execute on function public.api_admin_app_save(text, uuid, text, text, text, boolean, int, jsonb, jsonb) to anon, authenticated;

drop function if exists public.api_admin_app_save(text, uuid, text, text, text, boolean, int, jsonb);

select '✅ v68 应用截图 已就绪' as result;
