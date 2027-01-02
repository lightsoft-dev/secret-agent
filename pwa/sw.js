// Keeps the app's own files available offline. It never caches hub traffic.
const CACHE = "secret-agent-v13";
const SHELL = ["./", "index.html", "app.js", "phone.js", "crypto.js", "jsqr.js", "manifest.webmanifest", "icon-192.png"];

self.addEventListener("install", (e) => e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting())));
self.addEventListener("activate", (e) => e.waitUntil(
  caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()),
));
self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== "GET" || url.origin !== location.origin || url.pathname.includes("/v1/")) return;
  // Network first, so an update is picked up; the cache is for when there is no network.
  e.respondWith(fetch(e.request).then((res) => {
    const copy = res.clone();
    caches.open(CACHE).then((c) => c.put(e.request, copy));
    return res;
  }).catch(() => caches.match(e.request)));
});

// A notification from the hub: something is waiting for a decision, or a key was used without asking. The
// hub's message was encrypted for this browser; the push service could not read it.
self.addEventListener("push", (e) => {
  let message = {};
  try { message = e.data.json(); } catch { /* an empty push still means "open the app" */ }
  e.waitUntil(self.registration.showNotification(message.title || "secret-agent", {
    body: message.body || "Something is waiting for you.",
    tag: message.tag || message.type || "secret-agent",
    silent: message.type === "lease_used",
    icon: "icon-192.png",
    badge: "icon-192.png",
  }));
});

self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  e.waitUntil(self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((open) => (open.length ? open[0].focus() : self.clients.openWindow("./"))));
});
