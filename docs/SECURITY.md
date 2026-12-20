# 安全说明

## 1. 信任边界

这个项目使用 Supabase 的「公开发布 key + 服务端函数」模式：

- 浏览器中只保存 **Publishable key / anon public key**。它本来就会发给每一个访问者。
- **真正不能被公开的是** `service_role` / secret key、数据库密码、数据库连接串、管理员真实密码、邮件推送 URL 中的个人令牌。
- 所有表启用了 RLS，并 `revoke all ... from anon, authenticated`：拿着 publishable key 也不能直接 `select/insert/update/delete` 任意表。
- 业务动作只能通过 GRANT 给 `anon` / `authenticated` 的 `api_*` RPC 调用；函数是 `security definer`，并在函数内部调用 `_session_user(p_token)` / `_admin_id(p_token)` 校验并限制数据范围。

## 2. 账号与会话

- 密码使用 `extensions.crypt(..., gen_salt('bf', 10))`（bcrypt）保存，不存储明文。
- 登录 token 存在 `app_sessions`，有过期时间；支持退出、强制下线、多设备管理、心跳续期。
- 管理员账号由 `database/create_admin.sql` 由部署者自己设置；迁移文件里**没有**默认管理员，也没有任何硬编码密码。
- 管理员 RPC 会校验 `_admin_id(p_token)`；普通用户只能读取/修改自己的数据。

## 3. 账本数据

`v84` 的账本单独做了用户隔离：

- 表 `app_ledger` 的 `user_id` 默认由 `_session_user(p_token)` 返回的 id 决定，不接受前端传入。
- `api_ledger_list` 只返回 `user_id = 当前用户` 的记录。
- `api_ledger_delete` 的 WHERE 条件同时限制 `id = p_id and user_id = 当前用户`。
- `api_ledger_clear` 只删除当前用户自己的记录。
- 服务端校验 `kind ∈ {in,out}`、金额四舍五入两位且 `0 < amount ≤ 100000000`、备注 `≤ 40` 字。
- 没有面向管理员的「查看所有人的账本」接口；账本是私人的。

## 4. 其他保护

### 4.1 教室座位

- `app_classroom` 开启 RLS，并 `revoke all ... from public, anon, authenticated`；浏览器不能直接读写。
- 所有登录用户只能调用 `api_classroom_get(p_token)` 读取；创建、布局保存、姓名保存都要求通过 `_admin_id(p_token)` 校验的管理员。
- 姓名保存只接受当前布局里实际存在的桌椅 id，空白名字会被忽略，单个名字最多 20 字。
- 座位布局是 20×20 的 JSON 数据，服务端校验坐标范围、重复占位、桌椅 id 和讲台连续 3 格；封闭性由编辑器和保存前检查共同约束，墙外或门口不能放桌椅 / 讲台。
- 导出的图片只含标题、讲台、姓名和表格线，不含学生头像、墙门或任何账号信息；XLS / CSV / TXT 也只含姓名。
- 管理端「用户管理 → 改名」调用 `api_admin_set_display_name`：只允许管理员，只改 `display_name`，长度 1–20 字；不返回或修改密码哈希，也不允许普通用户调用。

### 4.2 同学调整申请

- `app_classroom_request` 开启 RLS，并 `revoke all ... from public, anon, authenticated`；浏览器不能直接读写。
- 管理员才能调用 `api_admin_classroom_allow_student`、`api_admin_classroom_requests`、`api_admin_classroom_request_decide`；普通用户只能调用 `api_classroom_request_submit`（需管理员已开启）并只通过 `api_classroom_get` 看到自己的最新申请状态。
- 提交和同意时都按当前 `app_classroom.layout` 的桌椅 id 校验 seats，姓名最多 20 字；同意后才会替换正式座位表，拒绝不改座位。
- 同一用户最多保留一条申请；重新提交覆盖自己的上一条，`created_at` / `updated_at` 更新，审核结果写入 `reviewed_by` / `reviewed_at`。

- **限流与攻击日志**：`app_rate`、`app_attack_log` 以及若干 RPC 内的频率限制。
- **后台管理**：管理员的所有写操作有对应校验；部分操作写审计备注。
- **文件与链接**：相册 / 头像 / 背景图只接受 https URL 或由管理员配置的存储地址；前端展示用户文本时使用 `esc()` 转义。
- **定位**：定位相关功能会请求浏览器权限；位置只用于登录提醒与管理端查看，具体以页面提示为准。
- **邮件 / 短信验证码**：验证码有有效时间与发送间隔限制。邮件发送地址在 `config.js` 里由你自己填写，不随仓库分发。

## 5. 上线前自查清单

发布公开仓库或把站点交给别人之前，请逐项确认：

- [ ] `config.js` 中没有 `service_role` / secret key / 数据库密码；只有 Project URL 和 Publishable / anon key。
- [ ] 全仓库搜索不到数据库连接串、数据库密码、真实管理员密码、真实手机号 / 邮箱 / 定位、真实学校名 / 班级名称、个人域名或邮件推送地址。
- [ ] `database/create_admin.sql` 中的 `CHANGE_ME_...` 已经替换为你自己的账号密码；不要把填好的真实密码再提交回公开仓库（可以只在 Supabase SQL Editor 本地运行）。
- [ ] 没有把 `app_version.json` 中填成带有个人令牌的地址；如果设置 `apkUrl` 或邮件推送，请只使用你自己的。
- [ ] 已经执行过 `database/verify_install.sql`，核心函数存在且数量正常。
- [ ] 更新前端时已修改 `sw.js` 的 `CACHE` 版本号，避免用户长时间看到旧页面。
- [ ] 如公开了演示数据 / 截图，先检查里面没有真实姓名、头像、定位、手机号、邮箱、账号。

## 6. 发现漏洞怎么办

这是一个班级自建项目，没有专门的安全团队。如果你发现明显的权限绕过、数据泄露或注入问题，建议：

1. 不要在公开 issue 里贴出利用细节或真实数据；
2. 私下联系仓库维护者；
3. 修复时优先修改 SQL RPC 的鉴权条件和 WHERE 范围，而不是仅在前端隐藏按钮。

## 7. 设计上注意的取舍

- `api_login` 等 RPC 需要允许未登录调用，因此发布了 `anon` execute 权限；它们内部会校验账号状态、密码哈希和限流。
- 验证码发送需要的第三方 key 不在仓库里；`config.js` 的 `emailPushUrl` 只是接收参数的转发地址，请不要填别人的。
- 前端 publishable key 的公开是 Supabase 的正常用法；如果未来要更换 key，只改 `config.js` 的 `supabaseKey` 并同步更新 Supabase 项目的 key 设置即可。
- 任何「前端 hide / 按钮 disabled」都不算权限控制；真正的权限必须在 SQL 函数里校验。
