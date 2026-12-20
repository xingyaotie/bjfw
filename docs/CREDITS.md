# 第三方库与素材说明

## 自托管第三方库

| 文件 | 项目 | 版本 / 来源 | 许可证 |
| --- | --- | --- | --- |
| `supabase.min.js` | [supabase-js](https://github.com/supabase/supabase-js) | 2.118.0 UMD（文件头由 jsDelivr 保留的原始构建信息） | MIT |
| `qrcode.js` | QR Code Generator for JavaScript（Kazuhiko Arase） | 文件头声明版权 2009 | MIT |
| `jsQR.js` | [jsQR](https://github.com/cozmo/jsQR) | 文件内 webpack UMD 构建 | Apache-2.0 |

以上库的版权归各自作者所有，随本项目原样保留；使用 / 再分发时请遵守其许可证。源代码仓库里没有修改它们的压缩文件。

## 前端平台

- [Supabase](https://supabase.com/)：数据库、RPC 与身份服务。可免费创建项目。
- [GitHub Pages](https://pages.github.com/)：静态站点托管。
- 系统字体：页面使用系统自带的微软雅黑 / 苹方等字体，不内嵌字体文件。

## 项目素材

- `logo.png`、`icon-192.png`、`icon-512.png`、`icon-maskable-512.png`、`apple-touch-icon.png`、`avatar_default.png`：项目原有的品牌图标与默认头像。
- `music.m4a`：项目原有的背景音乐（文件元数据里保留了生成工具信息）。它不属于 MIT 代码许可证的授权范围；公开再分发前请确认你拥有相应的使用 / 分发权利。如果不想保留，删除它并移除 `index.html` 中的 `<audio id="bgm" ...>` 即可。
- 其余业务代码为本项目原创。

## 免责声明

本项目是一个由班级同学自建的内部工具，不是学校官方平台。使用、部署和向同学开放前，请根据所在学校与当地的要求确认信息收集、相册、定位等功能的合规性，并只收集真正需要的个人数据。
