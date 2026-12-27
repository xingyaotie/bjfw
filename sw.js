/* 徐中班级平台 · 离线缓存（PWA）
   策略：页面先抢 1.6 秒最新版，网络慢/断网直接用上次缓存的整页，后台再更新；
        静态资源走「缓存优先 + 后台更新」；
        外域请求（Supabase、邮件推送）一律不拦截，避免影响登录和数据。
   改了网页把下面 CACHE 的版本号改一下就行，旧缓存会自动清掉。 */
var CACHE = 'xkyctp-2026-12-27b';

/* 只预缓存「打开登录页必需」的小文件；二维码扫描等大脚本等用到时再按需缓存 */
var CORE = [
  './',
  './index.html',
  './manifest.json',
  './supabase.min.js',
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
    }).then(function () { return self.clients.claim(); })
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
    /* 先给缓存一个机会：网络 1.6 秒内回来就用新版，慢/断网就直接用上次的页面。
       网络请求继续在后台跑，成功后写回缓存，下次打开就是新版。
       这样 APK 再次打开时不用干等 GitHub Pages，也不会因为断网白屏。 */
    e.respondWith((async function () {
      var cached = null;
      try { cached = await caches.match('./index.html'); } catch (err) {}
      var netP = fetch(req, { cache: 'no-store' }).then(function (r) {
        if (r && r.ok) {
          var copy = r.clone();
          caches.open(CACHE).then(function (c) { c.put('./index.html', copy); }).catch(function () {});
          return r;
        }
        return cached || r;
      }).catch(function () { return cached; });
      if (!cached) return netP.then(function (r) {
        return r || new Response('离线状态：请联网后再打开', { status: 503, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
      });
      var slow = new Promise(function (resolve) { setTimeout(function () { resolve(null); }, 1600); });
      var first = await Promise.race([netP, slow]);
      return first || cached;
    })());
    return;
  }

  e.respondWith(
    caches.match(req).then(function (hit) {
      var net = fetch(req).then(function (r) {
        if (r && r.ok) {
          var copy = r.clone();
          caches.open(CACHE).then(function (c) { c.put(req, copy); });
        }
        return r;
      }).catch(function () { return hit; });
      return hit || net;
    })
  );
});
