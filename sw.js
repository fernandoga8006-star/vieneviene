// Viene Viene Digital: permite instalar la app. No guarda copias: siempre usa la versión más nueva.
self.addEventListener('install',e=>self.skipWaiting());
self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));
self.addEventListener('fetch',e=>{if(e.request.mode==='navigate'){e.respondWith(fetch(e.request).catch(()=>new Response('<h1 style="font-family:sans-serif">Sin internet</h1><p style="font-family:sans-serif">Revisa tu conexión y vuelve a abrir Viene Viene Digital.</p>',{headers:{'Content-Type':'text/html; charset=utf-8'}})))}});
