'use strict';

self.addEventListener('push', e => {
    let d = { title: 'Asian Bistro', body: 'New order received' };
    try {
        const parsed = e.data.json();
        if (parsed && typeof parsed === 'object') {
            d = {
                title: String(parsed.title || 'Asian Bistro').slice(0, 100),
                body: String(parsed.body || 'New order received').slice(0, 200)
            };
        }
    } catch {}
    e.waitUntil(
        self.registration.showNotification(d.title, {
            body: d.body,
            icon: '/icon.svg',
            tag: 'order-' + Date.now()
        })
    );
});

self.addEventListener('notificationclick', e => {
    e.notification.close();
    e.waitUntil(self.clients.openWindow('/admin.html'));
});
