const CACHE_NAME = "wanda-shell-v1";

const APP_FILES = [
    "/",
    "/manifest.webmanifest",
    "/images/wanda-icon-180.png",
    "/images/wanda-icon-192.png",
    "/images/wanda-icon-512.png"
];


// Uygulama dosyalarını önbelleğe al
self.addEventListener("install", event => {

    event.waitUntil((async () => {

        const cache = await caches.open(CACHE_NAME);

        await Promise.all(
            APP_FILES.map(async file => {

                try {
                    const response = await fetch(file);

                    if (response.ok) {
                        await cache.put(file, response);
                    }

                } catch (error) {
                    // Bir dosya yüklenemezse diğerlerine devam et
                }

            })
        );

        await self.skipWaiting();

    })());

});


// Eski önbellekleri temizle
self.addEventListener("activate", event => {

    event.waitUntil((async () => {

        const keys = await caches.keys();

        await Promise.all(
            keys
                .filter(key =>
                    key.startsWith("wanda-shell-") &&
                    key !== CACHE_NAME
                )
                .map(key => caches.delete(key))
        );

        await self.clients.claim();

    })());

});


// İnternet bağlantısı ve önbellek yönetimi
self.addEventListener("fetch", event => {

    const request = event.request;

    if (request.method !== "GET") return;

    const url = new URL(request.url);

    // Başka siteleri ve API isteklerini önbelleğe alma
    if (
        url.origin !== self.location.origin ||
        url.pathname.startsWith("/api/")
    ) {
        return;
    }

    // Sayfaları önce internetten yükle
    if (request.mode === "navigate") {

        event.respondWith((async () => {

            try {

                const response = await fetch(request);

                if (response.ok) {

                    const cache = await caches.open(CACHE_NAME);

                    await cache.put("/", response.clone());
                }

                return response;

            } catch (error) {

                return await caches.match("/") ||
                    new Response("WANDA şu anda çevrimdışı.", {
                        status: 503,
                        headers: {
                            "Content-Type": "text/plain; charset=utf-8"
                        }
                    });

            }

        })());

        return;
    }

    // Görseller ve diğer dosyalar için önbellek
    event.respondWith((async () => {

        const cached = await caches.match(request);

        if (cached) return cached;

        try {

            const response = await fetch(request);

            if (response.ok) {

                const cache = await caches.open(CACHE_NAME);

                await cache.put(request, response.clone());
            }

            return response;

        } catch (error) {

            return new Response("", { status: 503 });
        }

    })());

});