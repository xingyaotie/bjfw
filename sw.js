/* 徐中班级平台 · 离线缓存（PWA）
   策略：页面走「缓存优先 + 后台更新」——先拿缓存秒开，同时后台拉新版写回缓存；
        静态资源走「缓存优先 + 后台更新」；
        外域请求（Supabase、邮件推送）一律不拦截，避免影响登录和数据。
   改了网页把下面 CACHE 的版本号改一下就行，旧缓存会自动清掉。 */
var CACHE = 'xkyctp-2026-12-19d';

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
    /* 先开网页：有缓存就直接返回（秒开），后台再去拉新的写进缓存 */
    var netP = fetch(req, { cache: 'no-store' }).then(function (r) {
      if (r && r.ok) {
        var copy = r.clone();
        caches.open(CACHE).then(function (c) { c.put('./index.html', copy); });
      }
      return r;
    });
    e.waitUntil(netP.then(function () {}, function () {}));
    e.respondWith(
      caches.match('./index.html').then(function (hit) {
        if (hit) return hit;
        return netP.catch(function () {
          return caches.match('./').then(function (h) { return h || caches.match('./index.html'); });
        });
      })
    );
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
