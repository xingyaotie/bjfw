# 部署与上线

本文从「什么都没有」开始，到「同学们能通过链接打开自己的班级平台」。

---

## 0. 准备清单

- 一个 GitHub 账号
- 一个 Supabase 账号（免费套餐即可开始）
- 不需要 Node.js、不需要 npm、不需要服务器、不需要买域名

---

## 1. 建自己的 Supabase 后端

1. 登录 [supabase.com](https://supabase.com/) → **New project**，选一个你附近的 Region，设置一个只有你知道的数据库密码（这个密码不要写进仓库）。
2. 进入项目，左侧打开 **SQL Editor → New query**。
3. 在仓库里打开 [`database/install_all.sql`](../database/install_all.sql)，全选、复制、粘贴到 SQL Editor，点击 **Run**。
   - 脚本较长（约 84 万字节）；如果你用的 SQL Editor 不接受这么长的粘贴，可以按 [`database/migrations/README.md`](../database/migrations/README.md) 的编号 `0001 → 0081` 逐个运行。
   - 全部执行成功后，数据库里会有账号、公告、作业、论坛、签到、成绩、账本、管理端等所需的表与 `api_*` 函数。
4. 打开 [`database/create_admin.sql`](../database/create_admin.sql)，把三个 `CHANGE_ME_...` 分别改成：
   - `CHANGE_ME_ADMIN_USERNAME` → 你的管理员登录名（比如 `teacher`，不要照抄任何示例）
   - `CHANGE_ME_ADMIN_PASSWORD` → 至少 8 位的强密码（不要用 123456）
   - 想显示的称呼可以改 `v_display` / `v_class`

   改好后在 SQL Editor 里 **Run** 一次。它会创建管理员；重复运行会把该账号的密码重置为你这次填的密码。
5. 运行 [`database/verify_install.sql`](../database/verify_install.sql) 自检：应当能看到 `api_login`、`api_resume`、`api_grades_get`、`api_ledger_list` 等关键函数，以及 `app_users` / `app_ledger` 等表。
6. 在 Supabase 控制台的 **Project Settings → API**（不同版本也可能显示为 **Data API / API Keys**）找到并复制：
   - **Project URL**：`https://<你的项目ref>.supabase.co`
   - **Publishable key**（旧称 **anon public key**）

> 只需要 Publishable / anon key。**不要**复制或公开 `service_role` / secret key，也不要复制数据库密码或连接串。  
> 如果复制的是 legacy anon JWT，同样可用。

---

## 2. 填写 `config.js`

打开仓库根目录的 `config.js`，把前两项填成你刚才复制的值：

```js
window.XKYCTP_CONFIG = {
  supabaseUrl: 'https://你的项目ref.supabase.co',
  supabaseKey: '你的 Publishable key 或 anon public key',
  siteUrl: '',
  apkUrl: '',
  emailPushUrl: ''
};
```

暂时只改前两行、其余保持空字符串即可。三个可选字段后面再填。

> 第一次打开网站时如果看到「站点暂时打不开：还没有配置数据库…」，说明 `config.js` 里的地址或 key 还是占位符，回去改好并刷新即可。

---

## 3. 上传到 GitHub 并开启 GitHub Pages

### 3.1 创建仓库

1. GitHub 右上角 **+ → New repository**。
2. 输入名字（比如 `our-class-platform`），选择 **Public**（或 Private 也可以，Pages 仍能用；开源建议 Public）。
3. 不要勾选自动生成 README（否则上传时会产生冲突）。
4. 点 **Create repository**。

### 3.2 上传整个文件夹

最简单的两种方式任选其一：

- **网页上传**：在新仓库页面点 **Add file → Upload files**，把本项目文件夹里**所有内容**拖进去（保留 `database/`、`docs/` 等子目录）；提交信息可以写 `Initial open-source release`，点 **Commit changes**。
- **Git 命令行**：

```bash
cd xkyctp-class-platform
git init
git add .
git commit -m "Initial open-source release"
git branch -M main
git remote add origin https://github.com/你的用户名/our-class-platform.git
git push -u origin main
```

根目录必须有 `index.html`、`config.js`、`manifest.json`、`sw.js`、`supabase.min.js` 等文件；不要把它们只放在某个子文件夹里。

### 3.3 开启 Pages

1. 仓库页 → **Settings → Pages**。
2. **Build and deployment**：
   - Source：`Deploy from a branch`
   - Branch：`main`，目录 `/ (root)` → **Save**
3. 等 1–2 分钟，刷新 Settings → Pages 页面，顶部会出现：
   `Your site is live at https://你的用户名.github.io/仓库名/`
4. 打开这个地址。首次加载较慢是正常的（`index.html` 约 1 MB，包含全部功能）。

---

## 4. 第一次打开与管理员设置

1. 用 `create_admin.sql` 创建的登录名和密码登录。
2. 进入管理端后，先做这几件事：
   - 修改自己的管理员资料 / 密码（如果之后要改密码）。
   - 在「身份管理」或相应设置里把班级名改成你们班的（数据库默认值是 `我的班级`）。
   - 在「班级热点 / 公告」发布第一条班级公告。
   - 在「用户管理」里批量给同学创建账号，把登录名和初始密码发给本人，提醒他们首次登录后修改密码。
3. 学生用手机打开同一个网址，浏览器菜单里选「添加到主屏幕」就会像 App 一样全屏使用。

> 由于本模板不含任何默认管理员，请务必先运行 `create_admin.sql`，否则只能看到登录页、无法进入系统。

---

## 5. 可选配置

### 5.1 让二维码 / 分享链接指向正确地址

保持 `siteUrl: ''` 时，程序会自动使用当前访问地址。  
如果你既有 GitHub Pages 地址又有自定义域名，建议填上最终使用的地址，例如：

```js
siteUrl: 'https://class.your-domain.com'
```

不要把 `siteUrl` 写成带 `index.html` 的完整文件地址。

### 5.2 邮件验证码（可选）

`config.js` 的 `emailPushUrl` 是一个「收到请求后帮我们发验证码邮件」的转发地址。前端会发出类似这样的 GET：

```text
https://你的邮件推送地址?to=name@example.com&scene=登录验证&code=123456&minute=15&unsubscribe_url=https://你的站点
```

页面期待响应是 JSON，并且成功时包含 `code: 200`，例如 `{"code":200,"msg":"ok"}`。  
你可以用现成的邮件模板推送服务，也可以用 Cloudflare Workers / 自己的后端写一个符合这个约定的接口。  
**不配置这一项也能正常用账号密码登录**；只是「邮箱验证码登录」不会发出邮件，页面会提示联系管理员。

> 不要把别人的邮件推送 key / 模板地址抄进自己的仓库，那相当于替别人发信。

### 5.3 手机号绑定 / 短信验证码（可选）

短信验证通过 Supabase 的 `pg_net` 扩展发送，配置分两部分：

1. **启用 pg_net**：Supabase Dashboard → **Database → Extensions** → 搜索 `pg_net` → 启用。
2. **填写短信模板编码**：在 push.spug.cc 创建短信模板（发送接口形如 `https://push.spug.cc/sms/<模板编码>`，请求体为 `{"to":"手机号","code":"验证码"}`），然后把模板编码填入平台管理端 →「安全」→「短信验证码设置」→「Spug 推送模板编码」→ 保存。
3. 配置成功后后台状态会显示「短信验证：已开启」；同学可在「我的 → 账号安全 → 手机号」输入 11 位手机号、获取并填写 6 位验证码后绑定。

如果提示「短信通道未启用」，先检查 `pg_net` 有没有启用、模板编码有没有保存。不配置时绑定手机号不可用，账号密码登录不受影响。

### 5.4 Android 安装包（可选）

本项目本身是 PWA：手机浏览器里「添加到主屏幕」即可获得独立图标、全屏界面和离线缓存。  
如果你想额外提供 APK：

1. 用你自己的 Android WebView 壳打包，并把起始地址指向你的站点（不要在壳里写死别人的地址）。
2. 把 APK 放到站点根目录，例如 `xkyctp.apk`。
3. 在 `config.js` 填：`apkUrl: './xkyctp.apk'`。
4. 需要显示版本号时，编辑根目录 `app_version.json`：`versionName` / `versionCode` 填 APK 安装包自身的真实版本，`apkVersionName` 是下载卡片显示的安装包版本，`webVersionName` 是网页版版本；`notes` 填更新说明。不要只改网页版本却把 `versionName` 写得比 APK 新，否则 App 会误报有更新、下载到的仍是旧安装包。

留空 `apkUrl` 时，页面会自动隐藏 Android 下载入口，不会出现坏链接。

### 5.5 自定义域名

1. GitHub 仓库 → **Settings → Pages → Custom domain** 填你的域名，按提示配 DNS。
2. 或在仓库根目录新建 `CNAME` 文件，内容只有一行，例如 `class.your-domain.com`。
3. 在 `config.js` 把 `siteUrl` 改成 `https://class.your-domain.com`。

本模板**不包含任何原作者域名或 CNAME**，请使用你自己拥有的域名。

---

## 6. 之后如何更新

1. 修改根目录 `index.html`（全部前端代码都在里面）。
2. 把 `sw.js` 里的 `CACHE` 版本号改一下，例如 `xkyctp-template-v1` → `xkyctp-template-v2`。  
   服务 Worker 对页面采用「缓存优先 + 后台更新」，不改版本号老访客可能要刷新两次才看到新版本。
3. 提交并推送到 `main`。
4. 等 GitHub Pages 构建完成，刷新页面；必要时 Ctrl+F5 / 强行刷新一次。

如果改了 `config.js`：它是网络优先加载的，在线时刷新一次就生效；离线时仍会使用上次缓存的配置。

如果改了数据库：把新的 SQL 放在 `database/migrations/` 下一个编号，并同步进 `install_all.sql`，方便以后的人一键新建。

---

## 7. 常见问题

| 现象 | 原因 / 处理 |
| --- | --- |
| 「还没有配置数据库…」 | `config.js` 里的 `supabaseUrl` / `supabaseKey` 没改或没保存。 |
| 「数据库缺少这个功能…」 | SQL 没跑完或只跑了一部分。重新在 SQL Editor 运行 `install_all.sql`（它是幂等的），再刷新。 |
| 登录提示账号或密码不正确 | 先确认运行过 `create_admin.sql` 且改好占位符；如果忘了密码，把 `create_admin.sql` 密码改掉重跑一遍即可重置。 |
| 打开看到旧版本 | `sw.js` 的 `CACHE` 版本没改，或浏览器还挂着旧的 Service Worker。改版本号后强刷；仍然不行就在浏览器清除该站点数据。 |
| 手机添加到主屏幕后没更新 | 关掉主屏幕里的旧窗口再重开；SW 会在后台拉新页面。 |
| 图片 / 头像不显示 | Supabase 存储/相册用的是外部 URL；检查你的网络是否能访问对应图床，以及上传时填的 https 地址是否有效。 |
| 邮件验证码没收到 | 没有配置 `emailPushUrl` 或该服务拒绝。先用账号密码登录，再按 5.2 配置自己的邮件推送。 |
| GitHub Pages 404 | 仓库根目录没有 `index.html`（不要把它放进子目录）；或 Pages 的 Branch / Folder 设错；或构建还没结束。 |

---

## 8. 上线前安全检查（给仓库所有者）

在你把仓库公开或发给别人之前，确认：

- [ ] `config.js` 里只有 Publishable / anon key，没有 `service_role` / secret key / 数据库密码。
- [ ] 仓库里没有 `.env`、数据库连接串、个人邮件推送地址、真实管理员密码或日志。
- [ ] 数据库中的管理员账号是你自己的强密码；不要沿用任何教程或示例里的密码。
- [ ] 如果之前部署过公开测试数据，确认没有个人姓名、手机号、定位等真实信息被提交进 SQL / 演示截图。
- [ ] 选一个清楚的许可证（这个仓库默认用 MIT）并保留第三方库的许可说明。

更完整的安全模型见 [`SECURITY.md`](SECURITY.md)。
