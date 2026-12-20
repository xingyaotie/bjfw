# 数据库后端（Supabase / PostgreSQL）

这里包含 xkyctp 班级服务平台所需的全部数据库对象：表、索引、RLS、函数和权限。

## 快速安装

1. 新建一个空的 Supabase 项目。
2. Supabase 控制台 → **SQL Editor → New query**。
3. 打开 [`install_all.sql`](install_all.sql)，全选、复制、粘贴、**Run**。
   - 这是 `migrations/` 中编号 0001–0081 的完整合并版，已按依赖顺序排列。
   - 整个过程只创建 / 更新这个项目的 `public` 架构和 `api_*` 函数，不会碰其他项目。
4. 修改并运行 [`create_admin.sql`](create_admin.sql)，创建你自己的管理员（迁移里不包含任何默认密码）。
5. 运行 [`verify_install.sql`](verify_install.sql) 自检。

> 如果 Supabase SQL Editor 对一次粘贴的长度有限制：按 [`migrations/README.md`](migrations/README.md) 的顺序，逐个运行 `0001` → `0079`。所有迁移都设计为可重复执行（幂等）。

## 文件

| 文件 | 说明 |
| --- | --- |
| `install_all.sql` | 完整安装脚本（推荐） |
| `create_admin.sql` | 管理员引导脚本：把 `CHANGE_ME_ADMIN_USERNAME` / `CHANGE_ME_ADMIN_PASSWORD` 改成你自己的账号和至少 8 位的密码后运行 |
| `verify_install.sql` | 安装后检查表、RPC 与账本函数是否存在 |
| `migrations/0001_…` – `migrations/0081_…` | 编号后的原始迁移文件，便于审阅和单独升级 |
| `migrations.json` | 编号、原始文件名对照表 |
| `migrations/README.md` | 迁移顺序表 |

## 迁移包含什么

按安装顺序，迁移大致覆盖：

1. **核心账号**：用户、会话、公告、登录 / 改密 / 管理端用户管理（`0001_init`）
2. **班级模块**：作业、魔方、平台设置、社区 / 站内信 / 反馈、调试、付费与更多、会员与广告、广告改版与排期、课表（`0002`–`0011`）
3. **功能扩展**：主题与类别、急救箱与雪山、会员方案、论坛、资料与勋章、搜索、签到宝石与好友、安全与细节、社交与看板、账号与相册、短信与多账号、排行榜、头像、保护与上线、收藏与周报、商城、软件市场、邮箱登录等（`0012`–`0072`）
4. **后期更新**：会员四档、登录地点（GPS）、管理端用户邮箱、成绩分析（`0076_v82_...`）、管理端查看成绩（`0077_v83_...`）、账本（`0078_v84_...`）、教室座位（`0079_v85_...`）、用户改名（`0080_v86_...`）、同学调整申请（`0081_v87_...`）

> 文件名中的 `vXX` 是原项目的迭代编号。部分版本号在原项目里不存在（纯前端改动没有 SQL），所以按顺序重新编号为 0001–0081，但保留了原文件名方便对照。

## 安全模型

- **表默认不可直接访问**：每张 `app_*` 表开启 RLS，并执行 `revoke all on ... from anon, authenticated`。
- **RPC 是唯一入口**：所有业务读写都走 `api_*` 函数。函数是 `security definer` 并设置 `search_path = public, extensions`，内部用 `_session_user(p_token)` / `_admin_id(p_token)` 检查身份。
- **权限最小化**：只给需要的 `anon` / `authenticated` 授予函数执行权；内部 `_*` 函数不授予。
- **密码**：`app_users.password_hash` 使用 `extensions.crypt(..., extensions.gen_salt('bf', 10))` 加密（bcrypt）；明文不会落库。
- **账本隔离**：`app_ledger` 仅当前用户可通过 `api_ledger_*` 访问自己的记录；见 `migrations/0078_v84_账本.sql`。
- **教室座位**：`app_classroom` 只允许管理员通过 `api_admin_classroom_*` 编辑；所有登录用户只读 `api_classroom_get`。
- **用户改名**：`api_admin_set_display_name` 只允许管理员调用，只改显示名，不改登录名和密码。
- **同学调整申请**：管理员用 `api_admin_classroom_allow_student` 开关；同学提交到 `app_classroom_request`，管理员查看后同意/拒绝；普通用户不能看别人的申请。

## 管理员与初始数据

- 迁移中**没有写死任何管理员账号或默认密码**；原项目默认口令相关片段已移除。
- `install_all.sql` 只插入一条中性的欢迎公告（如果公告表为空），不插入任何真实用户、成绩、定位或个人信息。
- 创建管理员请编辑并运行 `create_admin.sql`。重复运行该脚本会重置这个登录名的密码并保持管理员身份。

## 升级 / 再次执行

- 小更新：把新 SQL 放进 `migrations/` 下一个编号，在 Supabase SQL Editor 运行；同时把同一份追加到 `install_all.sql`。
- 重复执行 `install_all.sql` 对已有项目是幂等的（它主要是 `create table if not exists` 和 `create or replace function`），但在生产项目上操作前建议先备份 / 在测试项目试跑。

## 关于旧版兼容

迁移中保留了历史上的魔方、会员、广告、商城、软件市场和早先的象棋预约（`xq_*`）等表和函数。它们不影响核心班级功能；如果想让新项目更精简，可以在你确认不需要后自行写一个迁移清理。不要直接删 `install_all.sql` 里的表定义，因为后面的迁移会引用前面积累的类型和函数。
