// SAURON — service worker mínimo: permite instalar la consola como aplicación y abrirla sin red.
// Red primero (siempre la versión más nueva); la caché solo se usa si no hay conexión. La API nunca se guarda.
const CACHE = "sauron-v3";
const BASE = ["./", "./index.html", "./manifest.webmanifest", "./img/icono-192.png", "./img/icono-512.png"];
self.addEventListener("install", (e) => { self.skipWaiting(); e.waitUntil(caches.open(CACHE).then((c) => c.addAll(BASE)).catch(() => {})); });
self.addEventListener("activate", (e) => e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim())));
self.addEventListener("fetch", (e) => {
  const u = new URL(e.request.url);
  if (e.request.method !== "GET" || u.origin !== location.origin || u.pathname.includes("/api/") || /\/(vt|estado|vigilancia)\b/.test(u.pathname)) return;
  e.respondWith(fetch(e.request).then((r) => { if (r.ok) { const c = r.clone(); caches.open(CACHE).then((k) => k.put(e.request, c)); } return r; }).catch(() => caches.match(e.request)));
});
