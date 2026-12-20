<div align="center">
  <img src="logo.png" alt="xkyctp 班级服务平台" width="104">

  # xkyctp 班级服务平台

  **一个入口，装下整个班级。**

  <sub>班级公告 · 作业课表 · 成绩分析 · 个人账本 · 同学论坛 · 签到成长 · 校园商城</sub>

  [![最新版本](https://img.shields.io/github/v/release/xingyaotie/bjfw?style=for-the-badge&label=最新版本&color=d4a853)](https://github.com/xingyaotie/bjfw/releases)
  [![Stars](https://img.shields.io/github/stars/xingyaotie/bjfw?style=for-the-badge&color=e8b04a)](https://github.com/xingyaotie/bjfw/stargazers)

  ![HTML5](https://img.shields.io/badge/HTML5-E34F26?style=flat-square&logo=html5&logoColor=white)
  ![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?style=flat-square&logo=javascript&logoColor=black)
  ![Supabase](https://img.shields.io/badge/Supabase-3ECF8E?style=flat-square&logo=supabase&logoColor=white)
  ![PWA](https://img.shields.io/badge/PWA-offline--ready-5A0FC8?style=flat-square&logo=pwa&logoColor=white)
  ![No Build](https://img.shields.io/badge/build-zero-2d3748?style=flat-square)
</div>

---

## ✨ 这是什么

**xkyctp 班级服务平台**是一个开源的**班级管理**与班级日常一站式 Web 平台：把通知、作业、课表、成绩、账本、论坛、相册、签到、商城和管理端，全都收进同一个轻量入口。

打开一个链接就能用——无需安装，手机和电脑访问的是同一个页面。它也可以作为一套开源模板，换成你自己的班级来部署。**下面的内容面向想部署自己班级平台的用户。**

> [!TIP]
> 在手机浏览器里选择「添加到主屏幕」，就可以像 App 一样全屏使用，支持离线缓存与自动更新。

## 🧭 功能地图

| 分类 | 可以做什么 |
| --- | --- |
| 📣 **班级热点** | 公告置顶、滚动横幅、同学投稿、管理员审核 |
| 📚 **班级日常** | 作业与参考答案、每周课表、食堂菜单、班级相册 |
| 📊 **成绩分析** | 三次考试语数英成绩与排名、趋势图、五维雷达、强弱学科和学习建议 |
| 💰 **个人账本** | 存入 / 消耗、余额、本月汇总、备注、历史记录；只对自己可见 |
| 💬 **论坛** | 发帖、跟评、点赞、收藏、分类、引用、@、举报、已读回执与搜索 |
| 👥 **好友与消息** | 好友申请、私聊、站内信、消息中心、未读提醒 |
| 🏆 **签到成长** | 每日签到、连续签到、补签保护、宝石、每日任务、勋章、排行榜、周报 |
| 🛍️ **商城与会员** | 宝石商品、现金商品、兑换券、会员方案与主题配色 |
| 🔎 **全局搜索 / 天气** | 默认全搜同学、帖子、公告、排行榜与功能；管理员自定义的榜也能按榜名搜到并直接进入；搜索页右上角天气胶囊，点开看详细天气与未来 7 天 |
| 🛠️ **管理端** | 用户与身份、公告、作业、论坛、反馈、邮件、成绩、商城、签到、看板与设置 |
| 📱 **PWA / App** | 添加到主屏幕、离线缓存、Android WebView 壳支持 |

## 🎨 主题配色

共 18 套主题配色，入口在 **我的 → 主题配色**；新增黄粉（黄→粉渐变）、苹果青、落日夏、火烈粉、荧光绿、蓝橙、申布伦黄 7 款主题。

![全部主题配色实拍](主题实拍/00_全部主题总览.jpg)

[查看全部 18 套主题的完整实拍 →](主题配色实拍.md)

## 🚀 配置自己的班级平台

想把它变成**你自己班级**的平台？不需要自己买服务器：前端托管在 GitHub Pages，账号和数据放在 Supabase。准备一个 GitHub 账号与一个 Supabase 账号即可开始。

### 1. 准备数据库

1. 打开 [supabase.com](https://supabase.com/)，登录并新建一个空项目。
2. 进入项目的 **SQL Editor → New query**，把 `database/install_all.sql` 全文粘贴进去，点击 **Run**。
   - 这是按顺序合并好的完整后端：建表、索引、行级权限（RLS）与全部 `api_*` RPC 函数都在其中。
- 如果编辑器不支持一次粘贴长脚本，就按 `database/migrations/` 里的编号 `0001 → 0083` 顺序逐个运行。
3. 打开 `database/create_admin.sql`，把 `CHANGE_ME_ADMIN_USERNAME` 和 `CHANGE_ME_ADMIN_PASSWORD` 改成**你自己的管理员登录名和强密码**，再粘贴到 SQL Editor 运行。
   - 迁移脚本里没有任何默认管理员或默认密码，这一步不能省。
4. 运行 `database/verify_install.sql` 可以自检数据库对象是否完整。

### 2. 填写配置

在项目根目录打开 `config.js`，只需要改前面两项：

```js
window.XKYCTP_CONFIG = {
  supabaseUrl: 'https://你的项目ref.supabase.co',
  supabaseKey: '你的 Publishable key（或旧版 anon public key）',
  siteUrl: '',
  apkUrl: '',
  emailPushUrl: ''
};
```

- `supabaseUrl`：Supabase 控制台 **Project Settings / API** 里的 **Project URL**。
- `supabaseKey`：同一页的 **Publishable key**（旧称 **anon public key**）。
- `siteUrl`、`apkUrl`、`emailPushUrl` 都是可选填，先留空即可；`siteUrl` 留空会自动使用当前访问地址。
- ⚠️ **只能填 Publishable / anon key。** 绝对不要把 `service_role` key、数据库密码或数据库连接串写进 `config.js` 或任何前端文件。

> `config.js` 只保存可以公开的配置；真实的权限边界在数据库的 RLS 和 `api_*` 函数里。

### 3. 配置邮箱与手机号（电话卡）绑定

这两项都是可选的：不配置不影响账号密码登录；想开放「我的 → 账号安全」里的邮箱绑定、手机号绑定，就看下面。

#### 邮箱绑定

1. 准备一个邮件推送地址：在 push.spug.cc 创建邮件模板，或者使用你自己的邮件中转接口。
2. 把完整地址填进 `config.js` 的 `emailPushUrl`：

   ```js
   emailPushUrl: 'https://你的邮件推送地址'
   ```

3. 前端发送验证码时会自动在后面拼接 `to`（收件邮箱）、`scene`（绑定 / 登录等场景）、`code`（6 位验证码）、`minute=15`、`unsubscribe_url` 参数；接口成功时返回类似 `{"code":200}` 的 JSON 即可。
4. 配好后，同学在「我的 → 账号安全 → 邮箱」输入邮箱，点「获取验证码」，填入邮件里的 6 位验证码，再点「验证并绑定」。

> `emailPushUrl` 会出现在前端代码里，等同于公开信息。不要把带私人令牌的地址提交到公开仓库；建议使用不带敏感凭据的中转接口，或只在你自己部署的版本里填写。

#### 手机号（电话卡）绑定

短信验证走 Supabase 的 `pg_net` 扩展直接请求 Spug 短信模板，需要设置两处：

1. **开启 pg_net**：Supabase Dashboard → **Database → Extensions** → 搜索 `pg_net` → 启用。
2. **准备短信模板**：在 push.spug.cc 创建短信模板，它会给你一个模板编码。发送接口是 `https://push.spug.cc/sms/<模板编码>`，请求体包含 `to`（手机号）和 `code`（验证码）。
3. **后台填模板编码**：用管理员账号登录平台 → 管理端「安全」→「短信验证码设置」→ 在「Spug 推送模板编码」里填入你的模板编码 → 保存。
4. 状态应显示「短信验证：已开启」。如果提示未开启，先检查 `pg_net` 是否已启用、模板编码是否已保存。
5. 同学在「我的 → 账号安全 → 手机号」输入 11 位手机号 → 获取验证码 → 填写收到的 6 位验证码 → 验证并绑定。

> 如果暂时不配置短信：绑定手机号时会提示「短信通道未启用」，这是正常的；账号密码登录仍可正常使用。

### 4. 上传并上线

1. 在 GitHub 新建一个仓库，把 `index.html`、`config.js`、`database/`、`docs/`、图标和其余全部文件上传到仓库**根目录**。
2. 进入仓库 **Settings → Pages**：Source 选 `Deploy from a branch`，Branch 选 `main`，目录选 `/ (root)`，点 **Save**。
3. 等 1–2 分钟，打开 GitHub 给出的站点地址。
4. 用你在第 1 步设置的管理员登录名和密码登录 → 到管理端修改班级名称、发布公告、创建同学账号即可。

完整的图文步骤、邮件 / 短信 / 自定义域名 / 更新缓存等说明见 `docs/DEPLOYMENT.md`。

> [!IMPORTANT]
> 这份配置说明对应的是**完整开源模板**（包含 `config.js`、`database/` 和 `docs/`）。如果当前仓库里没有看到这些文件，请先确认你使用的开源模板包是否已经完整上传；只有 `index.html` 是无法让新的 Supabase 项目开箱即用的。

## 🆕 最近更新

- **v1.3.8.9.2 · 教室座位上线**：「班级 → 教室座位」支持创建教室、20×20 编辑墙 / 门 / 桌椅 / 讲台、输入名字排座；可拖动换座并确认是否对调，预设 20 个待放置位暂存同学；方案 A/B/C 可连续点击并撤销；图形 / 文字座位表、学生视角 / 老师视角；下载 A4 横版文字图片、可打印的 XLS 表格、CSV 和 TXT。管理端可开启「允许同学调整」，同学发送调整方案后，管理端可查看并同意或拒绝。管理端「用户管理」还可修改用户名。
- **个人账本上线**：「更多 → 账本」，记录自己的收入与支出，服务端持久保存，数据仅本人可见。
- **更多页重新整理**：账本入口放在「更多」最上方，一眼就能找到。
- **配置说明上线**：新增从零搭建自己班级平台的完整步骤。
- 更多历史版本与更新记录见 [Releases](https://github.com/xingyaotie/bjfw/releases)。

## 📱 部署后的使用流程

1. 按上面的步骤完成部署，用管理员账号登录。
2. 在管理端设置班级名称、发布公告，并创建你班级的同学账号。
3. 把站点链接发给班级成员；手机浏览器里选择「添加到主屏幕」就能像 App 一样使用。

> 账号由管理员在后台统一创建和重置；忘记密码可以找管理员重置。

## 🧩 技术栈

| 层 | 实现 |
| --- | --- |
| **前端** | 原生 HTML / CSS / JavaScript，单个 `index.html`，零构建、零 npm 依赖 |
| **后端** | Supabase（PostgreSQL）+ 自有 RPC，所有表开启 RLS |
| **登录** | 自建会话 token + bcrypt 密码哈希；支持账号密码、手机号 / 邮箱验证码 |
| **离线** | `manifest.json` + `sw.js`（Service Worker 缓存优先 + 后台更新） |
| **第三方库** | 自托管 `supabase.min.js`、`qrcode.js`、`jsQR.js` |
| **部署** | GitHub Pages + 自定义域名；Android WebView 壳作为可选增强 |

## 📂 项目结构

```text
.
├── index.html               # 前端全部代码：登录、用户端、管理端
├── config.js                # 自己的 Supabase 地址、Publishable key 等配置
├── database/                # 完整安装 SQL、管理员引导与迁移
├── docs/                    # 部署、架构、功能与安全说明
├── supabase.min.js          # supabase-js（自托管）
├── qrcode.js / jsQR.js      # 二维码生成 / 识别
├── manifest.json            # PWA 应用清单
├── sw.js                    # Service Worker 离线缓存
├── app_version.json         # 客户端版本与更新说明
├── logo.png / icon-*.png    # 品牌图标与 PWA 图标
├── music.m4a                # 站点背景音乐
└── xkyctp.apk               # Android 安装包（可选）
```

## 🔐 安全与隐私

- 所有数据读写通过后端 RPC 完成，数据表启用行级权限，不向外暴露直接读写能力。
- 密码使用 bcrypt 哈希存储，明文不会落库。
- 账本为每位同学的个人空间：只能查看、添加、删除自己的记录；没有面向他人的查询接口。
- 定位、相册、手机号、邮箱等敏感功能应由管理员按需开启，并遵守学校与当地的相关要求。

> [!NOTE]
> 仅面向班级内部使用。请勿将同学的个人信息、账号、照片或定位数据用于其他用途。

## 💬 反馈与建议

发现 Bug、有功能建议，或者觉得哪里可以做得更好？

欢迎在 [Issues](https://github.com/xingyaotie/bjfw/issues) 留言。

如果这个小小平台曾帮你节省一点时间，欢迎给仓库点一颗 ⭐ **[Star](https://github.com/xingyaotie/bjfw/stargazers)**。

## 🙏 致谢

感谢每一位愿意使用、提出建议、帮忙发现问题的用户与贡献者。  
也感谢开源社区提供的 [Supabase](https://supabase.com)、[supabase-js](https://github.com/supabase/supabase-js)、[qrcodejs](https://github.com/davidshimjs/qrcodejs) 与 [jsQR](https://github.com/cozmo/jsQR)。

## ☕ 打赏

如果这个平台帮到了你，欢迎请我喝杯咖啡：

**打赏：[https://xingyaotie.icu](https://xingyaotie.icu)**

感谢每一份心意，愿喜欢的事继续发生。

<div align="center">
  <br>
  <sub><strong>一个入口，装下整个班级。</strong></sub>
  <br>
  <sub>© 2026 xingyaotie · xkyctp</sub>
</div>
## 和同学一起改代码

想一起改？请看 [GitHub 协作指南](GitHub协作指南.md)：从加 collaborator、clone、开分支、提 PR，到 SQL 迁移、版本号/缓存和回滚都写清楚了。
