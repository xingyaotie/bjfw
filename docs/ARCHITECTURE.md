# 架构与数据流

## 1. 总览

```text
浏览器 / PWA
  └─ index.html（HTML + CSS + 原生 JS 单文件）
       ├─ supabase.min.js  →  https://<你的项目>.supabase.co/rest/v1/rpc/api_*
       ├─ qrcode.js        →  生成兑换券 / 分享二维码（本地 Canvas）
       ├─ jsQR.js          →  扫码识别（按需加载）
       ├─ sw.js            →  离线缓存页面与静态文件
       └─ config.js        →  公开配置：Supabase URL / Publishable key / 可选项

Supabase（PostgreSQL）
  ├─ 76 张业务表
  ├─ 278 个 api_* RPC（以实际安装后的数据库为准）
  └─ 所有表开启 RLS；前端没有表级直接读写权限，只允许执行被授权的 RPC
```

### 设计取舍

- **单文件前端**：`index.html` 同时包含样式、登录页、用户端和管理端，不需要打包器、npm 或构建步骤。把文件丢到任何静态托管上都能跑。
- **RPC 作为唯一后端入口**：每个业务动作对应一个 `api_*` 函数；函数内部通过 `_session_user(p_token)` / `_admin_id(p_token)` 等校验调用者，避免把表权限暴露给浏览器。
- **数据库做权限边界**：每张 `app_*` 表默认 `enable row level security`，并 `revoke all ... from anon, authenticated`。即使拿到公开的 publishable key，也无法绕开 RPC 直接读表。
- **前端零依赖打包**：第三方库全部放在仓库本地（`supabase.min.js`、`qrcode.js`、`jsQR.js`），弱网或 CDN 受限时仍然能用。
- **PWA**：`manifest.json` + `sw.js` 让网站在手机上可安装、可离线打开；页面采用缓存优先 + 后台更新，`config.js` 与 `app_version.json` 网络优先。

## 2. 启动流程

1. 浏览器加载 `config.js`，得到 `window.XKYCTP_CONFIG`。
2. 页面自带的 supabase-js 多源加载器先加载本地 `supabase.min.js`（必要时才尝试 CDN）。
3. 主脚本在 `bootWithSupa()` 里读取 `supabaseUrl` / `supabaseKey`，创建 Supabase client。
   - 如果还是 `YOUR_...` 占位符，会显示友好的「还没有配置数据库」提示。
4. 如果 localStorage 里存在未过期的会话，自动调用 `api_resume` 续期；否则停留在登录页。
5. 登录 / 恢复成功后进入主界面：
   - 普通用户 / 会员：底部「搜索、班级、论坛、更多」四个入口
   - 管理员：额外显示「管理」入口与管理端标签
   - 附属端（如只负责作业、菜单的账号）：只显示作业 / 菜单管理
6. 所有业务数据都通过 `api('api_xxx', { p_token: ..., ... })` 调用 Supabase RPC。

## 3. 目录说明

| 路径 | 用途 |
| --- | --- |
| `index.html` | 全部前端（约 1 MB，约 2.1 万行；含样式、结构、交互、管理端） |
| `config.js` | **唯一需要填写**的公开配置文件 |
| `sw.js` | Service Worker；更新前端时请修改顶部 `CACHE` 版本号 |
| `manifest.json` | PWA 名称、图标、主题色、安装入口 |
| `supabase.min.js` | 自托管的 supabase-js v2 UMD 构建 |
| `qrcode.js` / `jsQR.js` | 二维码生成 / 扫码识别（第三方，见 CREDITS） |
| `app_version.json` | 版本号、版本说明和可选 APK 地址 |
| `database/install_all.sql` | 81 个迁移合并成的完整安装脚本 |
| `database/migrations/` | 编号后的原始迁移 SQL（0001–0081） |
| `database/create_admin.sql` | 管理员引导脚本（运行前需自己改占位符） |
| `docs/` | 部署、架构、功能、安全、素材说明 |

## 4. 数据库

数据库由 81 个迁移构成，已按原项目的执行顺序重新编号。主要包括：

### 账号与身份

- `app_users`：用户、角色（`admin` / `user` / `vip`）、密码哈希、班级名、状态、宝石等
- `app_sessions`：登录 token、过期时间（支持多设备 / 踢下线）
- `app_bans`、`app_mutes`、`app_login_ip`、`app_login_geo`、`app_geo_alerts`：封禁、禁言、登录与定位提醒
- `app_sms_codes`、`app_email_codes`：短信 / 邮箱验证码；`app_rate`、`app_attack_log`：限流与异常记录

### 班级日常

- `app_announcements`（公告 / 热点）、`app_news_applies`（同学投稿）
- `app_homework`、`app_hw_projects`、`app_hw_branches`（作业 / 参考答案）
- `app_timetable`（课表）、`app_settings`（食堂菜单、平台设置等）
- `app_album`（相册）、`app_fav`（收藏）、`app_medals` / `app_medal_levels` / `app_medal_users`（勋章）

### 社交与成长

- `app_forum_posts` / `app_forum_replies` / `app_forum_cats` / `app_forum_likes` / `app_forum_reads`（论坛）
- `app_friends`、`app_chat`（好友 / 私聊）、`app_mails` 及其子表（站内信）
- `app_checkin` / `app_checkin_rewards` / `app_daily_claims`（签到、连胜、每日任务）
- `app_rank_boards` / `app_rank_scores`（排行榜）、`app_grades`（成绩分析）、`app_ledger`（账本）
- `app_classroom`（教室座位：教室名称、编号、20×20 布局、座位姓名；只保存当前一间教室）

### 商城、会员与其他

- `app_shop_items`、`app_shop_buys`、`app_shop_orders`、`app_shop_campaign`（商城）
- `app_member_plans`、`app_member_cards`、`app_orders`、`app_vip_coupons`（会员 / 兑换券）
- `app_apps` / `app_app_variants` / `app_app_orders`（软件市场）
- `app_cube_tutorials` / `app_cube_perms` / `app_cube_debug*`（魔方）
- `app_ad_*`、`app_admin_notes`、`app_pay_requests`、`app_reports` 等

> 早期的象棋预约模块（`xq_*` 表与函数）也保留在迁移里，它是历史集成的一部分，不配置也不会影响班级主功能。

迁移里**不包含**任何真实管理员账号或默认密码。安装后使用 `create_admin.sql` 生成管理员；真实学校名、班级名（默认值为中性的 `我的班级`）和原项目的任何数据都不会随仓库发布。

## 5. RPC 约定

- 名称：绝大多数以 `api_` 开头，由 PostgREST 暴露为 `/rest/v1/rpc/<函数名>`。
- 参数：会话 token 统一叫 `p_token`；其他参数以 `p_` 开头。
- 返回：统一为 JSON 对象，常见形式：

```json
{ "ok": true, "items": [] }
```

失败时：

```json
{ "ok": false, "error": "登录已过期，请重新登录" }
```

- 鉴权：`_session_user(p_token)` 返回当前登录用户；`_admin_id(p_token)` 校验管理员。所有写操作都在函数内再做金额、长度、角色等校验。
- 权限：迁移会给需要的 RPC 执行 `grant execute ... to anon, authenticated`；内部辅助函数和表本身不向客户端授权。

## 6. 前端结构（index.html 内）

1. `<style>`：约 2000 行 CSS，含多套主题变量（默认红、暗金、丹霞、天蓝、寒潭、黑橙等）
2. 页面骨架：登录页、用户端、管理端、模块视图 `#modView`、底部导航、toast、弹窗
3. 一个大的 IIFE：状态、缓存、API 封装、登录、各个查看/管理功能

关键入口：

| 函数 / 对象 | 作用 |
| --- | --- |
| `api(fn, params)` / `apiRaw` | 统一 RPC 调用，写操作自动清空 10 秒读缓存 |
| `openModule(mod, name)` | 打开全屏业务模块（如论坛、成绩、账本等） |
| `renderMore()` | 更多页；最上方是账本入口，其余为反馈、推广信息、魔方、参考答案等 |
| `renderLedger()` / `paintLedger()` | 账本的列表与汇总；调用 `api_ledger_*` RPC |
| `bootWithSupa()` | 配置校验、创建 Supabase client、启动登录/恢复会话 |
| `appTabs()` / `buildTabbar()` | 用户端底部四个入口 |

## 7. Service Worker 与更新

- 页面导航采用缓存优先 + 后台更新：先秒开本地缓存，同时后台拉新页面写回缓存。
- `config.js` 采用网络优先，离线时退回缓存配置。
- `app_version.json` 不拦截，保证版本信息实时。
- 外域请求（Supabase 等）完全不拦截，避免影响数据。
- 更新前端后请修改 `sw.js` 的 `CACHE` 版本号，让旧缓存被清掉。

## 8. 账本模块（v84）

账本是最新加入的模块，遵循同样的 RPC 安全模型：

| 对象 | 说明 |
| --- | --- |
| `app_ledger` | 一条记录 = `id`、`user_id`、`kind`（`in` / `out`）、`amount numeric(14,2)`、`note`、`created_at` |
| `api_ledger_list(p_token)` | 返回当前用户全部记录（倒序） |
| `api_ledger_add(p_token, p_kind, p_amount, p_note)` | 服务端校验金额、类型、备注长度后新增 |
| `api_ledger_delete(p_token, p_id)` | 只能删除自己的记录 |
| `api_ledger_clear(p_token)` | 清空自己的记录 |

前端在「更多」最上方显示「账本」，打开后计算当前余额、本月存入/消耗；没有把账本数据存进 localStorage，也没有管理端查看他人账本的接口。

## 9. 教室座位模块（v85）

入口在「班级 → 教室座位」，是所有登录用户都能查看的班级功能；创建和编辑只允许管理员。

| 对象 | 说明 |
| --- | --- |
| `app_classroom` | 单行表（`id=1`）：`name` 教室名称、`code` 编号、`layout` 20×20 布局 JSON、`seats` 桌椅 id → 姓名、`allow_student_edit` 是否允许同学调整 |
| `app_classroom_request` | 同学调整申请：`requested_by`、`seats`、`status`（pending/approved/rejected）、`created_at`、`reviewed_by`、`reviewed_at`；每个用户一条（重新提交会覆盖自己的上一条） |
| `api_classroom_get(p_token)` | 所有登录用户读取当前教室（不存在时 `exists=false`） |
| `api_admin_classroom_create(p_token, p_name, p_code)` | 管理员创建唯一教室 |
| `api_admin_classroom_layout_save(p_token, p_layout)` | 保存墙 / 门 / 桌椅 / 三格讲台；被移除的桌椅名字同时清除 |
| `api_admin_classroom_seats_save(p_token, p_seats)` | 保存姓名（最多 20 字、最多 400 个桌椅；服务端校验桌椅 id 必须是当前布局里的） |
| `api_admin_set_display_name(p_token, p_user_id, p_display_name)` | 管理员修改用户的显示名（1–20 字，只改 `display_name`，不改登录名 / 密码 / 角色） |
| `api_admin_classroom_allow_student(p_token, p_allow)` | 管理员开关「允许同学调整」 |
| `api_classroom_request_submit(p_token, p_seats)` | 登录用户提交 / 更新自己的调整方案；需管理员已开启，服务端按当前布局校验桌椅 id 与姓名 |
| `api_admin_classroom_requests(p_token)` | 管理员查看所有待处理申请（含提交人、时间、完整 seats） |
| `api_admin_classroom_request_decide(p_token, p_request_id, p_approve)` | 管理员同意（再次校验后替换正式 seats）或拒绝（不改座位） |

`layout` 结构：`{ version, rows:20, cols:20, walls:[[r,c]], doors:[[r,c]], desks:[{id,r,c}], podium:{r,c}|null }`，其中讲台占锚点起的同一排连续 3 格。

前端还包含：

- **20×20 编辑桌椅**：每格 `+` 可放置桌椅 / 墙 / 门 / 讲台；墙和门是边界，8 方向泛洪从画布边缘判断室内外，墙外或门口禁止放桌椅和讲台；保存前检查教室已封闭。
- **编辑座位**：点击桌椅输入姓名、空位显示 ＋；可按住已有名字的同学拖到空座位 / 有人的桌椅（拖到有人位置先弹窗确认是否对调），也可以拖到 20 个「待放置位」暂存后再拖回；保存前要求待放置位清空。撤销栈保存 `{seats, waiting}` 快照。
- **一键调座位**：方案 A（前三排 / 后排分组，每组向前 1 排、向右 2 格循环）、方案 B（全体向左 2 列、向前 1 排）、方案 C（全体向右 1 列、向后 1 排）。方向固定按学生视角（向前 = 朝讲台）；目标位置没有桌椅时沿同方向继续找下一个有桌椅的位置。可连续点击、每一步可撤销。
- **视角**：学生视角（讲台在上，看到同学背影）/ 老师视角（整间教室旋转 180°，讲台在下，面向同学）。
- **图形 / 文字**：图形保存后按墙内包围盒裁剪、墙缩成细黑边界（门为金色小标记）；文字为纯姓名座位表，按物理列保留并加宽走廊列，相邻桌椅更紧凑。
- **下载**：TXT 文字（按排纯姓名）、CSV 原始数据（保留走廊空列）、XLS 打印表格（SpreadsheetML：带边框、走廊列留空、讲台按实际三格合并、默认 A4 横向缩到一页）、PNG 图片（3508×2480 A4 横版，与文字视图同款：标题、讲台、姓名、表格线；不画人物 / 桌椅 / 墙 / 门，不带日期）。所有导出都只显示姓名。

## 10. 同学调整申请（v87）

- 管理员在教室视图点击「允许同学调整」开关（`api_admin_classroom_allow_student`）。
- 同学端看到「调整座位」后进入同一套座位编辑器，改好后按钮是「发送」而不是「保存座位」。发送前会拦截待放置位里还有人的情况；没有改动也会提示。
- `api_classroom_request_submit` 把 `{id, seats, status:'pending'}` 写入 `app_classroom_request`；同一用户重复提交只更新自己那一条，不会产生多份待处理。
- `api_admin_classroom_requests` 只返回 `pending` 的申请；管理端列表展示提交人、时间、改了几个座位，可打开预览（文字座位表）后「同意并应用」或「拒绝」。
- 同意时 `api_admin_classroom_request_decide` 再按当前布局校验一次 `seats`，通过后替换 `app_classroom.seats` 并把申请标为 `approved`；拒绝只改状态。`api_classroom_get` 会把当前用户最新申请状态放进 `my_request`，前端据此显示等待中 / 已同意 / 已拒绝。
- 管理员停留在教室页时，前端每 6 秒拉一次待处理申请；只有列表发生变化时才重画。
