/**
 * xkyctp 班级服务平台 · 公开配置
 *
 * 上手时只需要改这个文件里的前两项：
 *   supabaseUrl  → Supabase 项目的 Project URL
 *   supabaseKey  → Supabase 项目的 Publishable key（旧项目叫 anon public key）
 *
 * 两者都在 Supabase 控制台 → Project Settings / API 里。
 * 注意：这里只能放 Publishable / anon key，绝对不要放 service_role key 或数据库密码。
 * 其余三项可按需填写，留空即可。
 */
window.XKYCTP_CONFIG = {
  supabaseUrl: 'https://YOUR_PROJECT_REF.supabase.co',
  supabaseKey: 'YOUR_SUPABASE_PUBLISHABLE_KEY',

  // 可选：你的站点地址。留空时自动使用当前访问地址（用于二维码、分享、退订链接）
  siteUrl: '',

  // 可选：Android 安装包地址。例如 './xkyctp.apk' 或 'https://example.com/app.apk'
  // 留空时不显示 Android 下载入口；本项目本身是 PWA，可直接添加到主屏幕使用。
  apkUrl: '',

  // 可选：邮件验证码的发送服务地址。留空时不发邮件验证码，账号密码登录不受影响。
  emailPushUrl: ''
};
