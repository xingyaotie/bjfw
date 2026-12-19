<div align="center">
  <img src="logo.png" alt="xkyctp 班级服务平台" width="104">

  # xkyctp 班级服务平台

  **一个入口，装下整个班级。**

  <sub>班级公告 · 作业课表 · 成绩分析 · 个人账本 · 同学论坛 · 签到成长 · 校园商城</sub>

  [![在线访问](https://img.shields.io/badge/🌐_在线访问-xingyaotie.cn-c0392b?style=for-the-badge)](https://xingyaotie.cn)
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

**xkyctp 班级服务平台**是一个由同学自己搭建的班级日常平台：把通知、作业、课表、成绩、账本、论坛、相册、签到、商城和管理端，全都收进同一个轻量入口。

打开一个链接就能用——无需安装、无需注册，手机和电脑访问的是同一个页面。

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
| 🛍️ **商城与会员** | 宝石商品、现金商品、兑换券、会员方案与限定主题 |
| 🔎 **全局搜索** | 找人、搜帖子、搜热点、输入关键词直达功能入口 |
| 🛠️ **管理端** | 用户与身份、公告、作业、论坛、反馈、邮件、成绩、商城、签到、看板与设置 |
| 📱 **PWA / App** | 添加到主屏幕、离线缓存、Android WebView 壳支持 |

## 🆕 最近更新

- **个人账本上线**：「更多 → 账本」，记录自己的收入与支出，服务端持久保存，数据仅本人可见。
- **更多页重新整理**：账本入口放在「更多」最上方，一眼就能找到。
- 更多历史版本与更新记录见 [Releases](https://github.com/xingyaotie/bjfw/releases)。

## 📱 使用方式

1. 打开 **[xingyaotie.cn](https://xingyaotie.cn)**。
2. 使用管理员发放的登录名和密码登录。
3. 手机用户可选择「添加到主屏幕」；电脑端可直接使用完整管理后台。

> 账号由班级管理员统一创建和重置。忘记密码请联系管理员。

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
> 本站由本班同学自建，非学校官方平台；仅面向班级内部使用。请勿将同学的个人信息、账号、照片或定位数据用于其他用途。

## 💬 反馈与建议

发现 Bug、有功能建议，或者觉得哪里可以做得更好？

欢迎在 [Issues](https://github.com/xingyaotie/bjfw/issues) 留言，或登录后在平台内「更多 → 反馈」里告诉管理员。

如果这个小小平台曾帮你节省一点时间，欢迎给仓库点一颗 ⭐ **[Star](https://github.com/xingyaotie/bjfw/stargazers)**。

## 🙏 致谢

感谢每一位愿意使用、提出建议、帮忙发现问题的同学。  
也感谢开源社区提供的 [Supabase](https://supabase.com)、[supabase-js](https://github.com/supabase/supabase-js)、[qrcodejs](https://github.com/davidshimjs/qrcodejs) 与 [jsQR](https://github.com/cozmo/jsQR)。

<div align="center">
  <br>
  <sub><strong>一个入口，装下整个班级。</strong></sub>
  <br>
  <sub>© 2026 xingyaotie · xingyaotie.cn</sub>
</div>
