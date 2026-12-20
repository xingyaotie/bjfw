-- ============================================================
-- 创建你的第一位管理员
-- 使用前提：install_all.sql 已经完整执行成功。
--
-- 1. 把下面三个 CHANGE_ME 值改成你自己的账号、显示名和强密码
-- 2. 整段复制到 Supabase → SQL Editor → Run
-- 3. 打开网站，用这个“登录名 + 密码”登录；之后在管理端创建同学账号
--
-- 说明：密码只以 bcrypt 哈希形式写入数据库；本文件不会保存你的真实密码。
-- 如果重复执行，会重置该登录名的密码并确保它是管理员。
-- ============================================================

do $$
declare
  v_username text := 'CHANGE_ME_ADMIN_USERNAME';
  v_password text := 'CHANGE_ME_ADMIN_PASSWORD';
  v_display  text := '管理员';
  v_class    text := '我的班级';
begin
  if v_username = 'CHANGE_ME_ADMIN_USERNAME' or v_password = 'CHANGE_ME_ADMIN_PASSWORD' then
    raise exception '请先把 CHANGE_ME_ADMIN_USERNAME 和 CHANGE_ME_ADMIN_PASSWORD 改成你自己的管理员账号和密码';
  end if;
  if length(v_username) < 2 or length(v_username) > 40 then
    raise exception '管理员登录名长度建议为 2–40 个字符';
  end if;
  if length(v_password) < 8 then
    raise exception '管理员密码至少 8 位，请不要使用 123456 这类弱密码';
  end if;

  insert into public.app_users
    (username, password_hash, role, display_name, class_name, status, created_by)
  values
    (v_username, extensions.crypt(v_password, extensions.gen_salt('bf', 10)),
     'admin', v_display, v_class, 'active', 'bootstrap')
  on conflict (username) do update
    set password_hash = excluded.password_hash,
        role = 'admin',
        display_name = excluded.display_name,
        class_name = excluded.class_name,
        status = 'active';
end;
$$;

select '管理员已创建或更新；现在可以用该账号登录。' as result;
