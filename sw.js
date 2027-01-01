/* 徐中班级平台 · 离线缓存（PWA）
   策略（与 APK 同样的缓存体验）：
   - 页面先拿上次缓存，秒开；同时在后台强制拉最新页并写回缓存（等待后台请求完成）；
   - 新版本发布后，页面会用 app_version.json 的 webBuild 自动比对，发现变了就自动刷新一次；
   - 静态资源「缓存优先 + 后台更新」，常用脚本（含扫码库）首次安装就预缓存；
   - 外域请求（Supabase、邮件推送）一律不拦截，避免影响登录和数据。
   改了网页把下面 CACHE 和 app_version.json 的 webBuild 一起改一下。 */
var CACHE = 'xkyctp-2027-01-01c';

var CORE = [
  './',
  './index.html',
  './manifest.json',
  './supabase.min.js',
  './html5-qrcode.min.js',
  './qrcode.js',
  './jsQR.js',
  './icon-192.png'
];

self.addEventListener('install', function (e) {
  e.waitUntil(
    caches.open(CACHE).then(function (c) {
      return Promise.all(CORE.map(function (u) {
        return c.add(new Request(u, { cache: 'reload' })).catch(function () {});
      }));
    }).then(function () { return self.skipWaiting(); })
  );
});

self.addEventListener('activate', function (e) {
  e.waitUntil(
    caches.keys().then(function (keys) {
      return Promise.all(keys.filter(function (k) { return k !== CACHE; }).map(function (k) {
        return caches.delete(k);
      }));
    }).then(function () { return self.clients.claim(); }).then(function () {
      /* 新 SW 生效后，把还停在旧页面/旧后端的窗口强制刷到新页面；旧版首页没带 webBuild 检查时就靠这里 */
      return self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(function (list) {
        return Promise.all(list.map(function (c) {
          try { return c.navigate(c.url).catch(function () {}); } catch (err) { return Promise.resolve(); }
        }));
      });
    }).catch(function () {})
  );
});

self.addEventListener('fetch', function (e) {
  var req = e.request;
  if (req.method !== 'GET') return;

  var url;
  try { url = new URL(req.url); } catch (err) { return; }
  if (url.origin !== self.location.origin) return;
  /* 版本号文件必须实时，不能被缓存挡住 */
  if (url.pathname.indexOf('/app_version.json') >= 0) return;
  /* 大文件音频不走缓存，省空间也省流量 */
  if (url.pathname.indexOf('.m4a') >= 0) return;

  if (req.mode === 'navigate') {
    /* 和 APK 的 WebView 缓存一样：先用上次的整页秒开，不在启动时干等慢网。
       同时后台强制拉最新页（cache: no-store）写回缓存；用 waitUntil 等它跑完。
       下一次打开就是新页；配合页面里的 webBuild 比对，新版本发布后会自动刷新。 */
    e.respondWith((async function () {
      var cached = null;
      try { cached = await caches.match('./index.html'); } catch (err) {}
      var netP = fetch(req, { cache: 'no-store' }).then(function (r) {
        if (r && r.ok) {
          var copy = r.clone();
          return caches.open(CACHE).then(function (c) { return c.put('./index.html', copy); }).catch(function () {}).then(function () { return r; });
        }
        return cached || r;
      }).catch(function () { return cached; });
      if (cached) {
        e.waitUntil(netP.catch(function () {}));
        return cached;
      }
      var r = await netP;
      return r || new Response('离线状态：请联网后再打开', { status: 503, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
    })());
    return;
  }

  e.respondWith(
    caches.match(req).then(function (hit) {
      var net = fetch(req).then(function (r) {
        if (r && r.ok) {
          var copy = r.clone();
          caches.open(CACHE).then(function (c) { c.put(req, copy); }).catch(function () {});
        }
        return r;
      }).catch(function () { return hit; });
      if (hit) e.waitUntil(net.catch(function () {}));
      return hit || net;
    })
  );
});
