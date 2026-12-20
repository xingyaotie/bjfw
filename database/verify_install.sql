-- 安装后自检：在 SQL Editor 里运行，核对数据库对象数量与关键函数是否存在。
select
  (select count(*) from public.app_users) as users,
  (select count(*) from public.app_ledger) as ledger_rows;

select count(*) as public_tables
from information_schema.tables
where table_schema = 'public' and table_type = 'BASE TABLE';

select count(*) as api_functions
from pg_proc p
join pg_namespace n on n.oid = p.pronamespace
where n.nspname = 'public' and p.proname like 'api\_%' escape '\';

select p.proname as function_name
from pg_proc p
join pg_namespace n on n.oid = p.pronamespace
where n.nspname = 'public'
  and p.proname in (
    'api_login', 'api_resume', 'api_get_boot_info', 'api_grades_get', 'api_grades_save',
    'api_ledger_list', 'api_ledger_add', 'api_ledger_delete', 'api_ledger_clear',
    'api_classroom_get', 'api_admin_classroom_create', 'api_admin_classroom_layout_save', 'api_admin_classroom_seats_save', 'api_admin_set_display_name',
    'api_admin_classroom_allow_student', 'api_classroom_request_submit', 'api_admin_classroom_requests', 'api_admin_classroom_request_decide'
  )
order by p.proname;
