const $ = s => document.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const cash = n => '₹' + Number(n || 0).toLocaleString('en-IN');
const dt = n => n ? new Date(n).toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' }) : '—';

// Purge legacy localStorage admin token if present
try { localStorage.removeItem('ab4-admin'); } catch {}

let authenticated = false;
let csrfToken = '';
let state;
let tab = 'Orders';
let filter = 'All';
let search = '';
let menuSearch = '';
let sound = localStorage.getItem('ab4-sound') !== 'off';
let audio;
let pendingSound = false;
let stream;
let refreshing = false;
let streamLive = false;
let streamSeen = 0;
let revision = '';
let refreshPending = false;
let nextAdminPoll = 0;
let updateTask = null;
let authEpoch = 0;
let initializing = false;
let known = new Set();
let initial = true;
const statuses = ['New', 'Accepted', 'Preparing', 'Ready', 'Completed', 'Cancelled'];

document.addEventListener('error', e => {
    const img = e.target;
    if (img && img.tagName === 'IMG' && img.dataset.fallback === 'icon') {
        img.src = '/icon.svg';
    }
}, true);

async function api(url, method = 'GET', data) {
    const headers = { 'Content-Type': 'application/json' };
    if (method !== 'GET' && csrfToken) {
        headers['X-CSRF-Token'] = csrfToken;
    }
    const r = await fetch('/api/admin/' + url, {
        method,
        credentials: 'same-origin',
        headers,
        ...(method !== 'GET' ? { body: JSON.stringify(data || {}) } : {})
    });
    const d = await r.json();
    if (r.status === 401 && url !== 'login') {
        authenticated = false;
        authEpoch++; revision = ''; streamLive = false;
        csrfToken = '';
        stream?.abort();
        login();
    }
    if (!r.ok) {
        throw Object.assign(Error(d.error || 'Request failed'), { status: r.status, mfaRequired: Boolean(d.mfaRequired) });
    }
    return d;
}

function toast(msg) {
    const t = $('#toast');
    t.textContent = msg;
    t.hidden = false;
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => { t.hidden = true; }, 6500);
}

function login() {
    $('#app').innerHTML = `<div class="login"><div class="eyebrow">Restaurant workspace · V5.0</div><h1>ASIAN BISTRO</h1>
        <div class="field"><label for="pass">Admin password</label>
            <div class="login-password">
                <input id="pass" type="password" autocomplete="current-password" autocapitalize="none" autocorrect="off" spellcheck="false">
                <button id="togglePassword" type="button" aria-label="Show password" aria-controls="pass">
                    <svg aria-hidden="true" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
                        <path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z"/>
                        <circle cx="12" cy="12" r="3"/>
                        <path class="eye-slash" d="M3 3l18 18"/>
                    </svg>
                </button>
            </div>
        </div>
        <div class="field" id="totpWrap" hidden><label>Authenticator code (6 digits)</label><input id="totp" type="text" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" placeholder="000000"></div><button class="primary full" id="signin">Sign in</button><p id="err" class="muted"></p></div>`;
    const password = $('#pass');
    const toggle = $('#togglePassword');
    toggle.onpointerdown = e => e.preventDefault(); // Keep the input focused while typing.
    toggle.onclick = () => {
        const show = password.type === 'password';
        password.type = show ? 'text' : 'password';
        toggle.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
    };
    const submitLogin = async () => {
        try {
            const payload = { password: $('#pass').value };
            if (!$('#totpWrap').hidden && $('#totp').value.trim()) {
                payload.totp = $('#totp').value.trim();
            }
            const d = await api('login', 'POST', payload);
            csrfToken = d.csrfToken || '';
            authenticated = true;
            await init();
        } catch (err) {
            if (err.mfaRequired) {
                $('#totpWrap').hidden = false;
                $('#totp').focus();
            }
            $('#err').textContent = err.message;
        }
    };
    $('#signin').onclick = submitLogin;
    $('#pass').onkeydown = e => { if (e.key === 'Enter') submitLogin(); };
    $('#totp').onkeydown = e => { if (e.key === 'Enter') submitLogin(); };
}

const tabs = ['Orders', 'Menu', 'Tables & billing', 'Location security', 'Payments', 'Bills', 'Payment settings', 'Notifications', 'Settings', 'Table QR codes'];

function shell() {
    $('#app').innerHTML = `<div class="admin-shell"><aside class="sidebar"><div class="side-brand"><div class="brand-emblem">AB</div><div>Cozy & Neighborhood<br><small>Management suite · V5.0</small></div></div><div class="nav-label">WORKSPACE</div><nav class="side-nav">${tabs.map(k => `<button data-tab="${esc(k)}">${esc(k)}</button>`).join('')}</nav><div class="sidebar-bottom"><a href="/" target="_blank" rel="noopener">Customer menu ↗</a><button id="logout">Sign out</button></div></aside><main class="admin-main"><div class="workspace-top"><div><small>Restaurant management</small><br><strong id="workspaceDate">${dayLabel(dayKey(Date.now()))}</strong></div><span class="connection" id="connection">Connected</span></div><div id="content"></div></main></div>`;
    document.querySelectorAll('[data-tab]').forEach(b => { b.onclick = () => { tab = b.dataset.tab; render(); }; });
    $('#logout').onclick = async () => {
        try {
            const sub = await navigator.serviceWorker?.getRegistration().then(r => r?.pushManager.getSubscription());
            await api('logout', 'POST', sub?.endpoint ? { endpoint: sub.endpoint } : {});
            await sub?.unsubscribe();
        } catch {}
        authenticated = false;
        authEpoch++; revision = ''; streamLive = false;
        csrfToken = '';
        stream?.abort();
        login();
    };
    render();
}

const heading = (t, s = '') => `<div class="admin-head"><div><div class="eyebrow">RESTAURANT WORKSPACE</div><h1>${esc(t)}</h1><p>${esc(s)}</p></div></div>`;

function render() {
    refreshDay();
    document.querySelectorAll('[data-tab]').forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
    ({
        Orders: ordersView,
        Menu: menuView,
        'Tables & billing': tablesView,
        'Location security': locationSecurityView,
        Payments: paymentsView,
        Bills: billsView,
        'Payment settings': paymentSettings,
        Notifications: notifications,
        Settings: settingsView,
        'Table QR codes': qrView
    }[tab])();
}

async function readDelta() {
    const epoch = authEpoch;
    const d = await api('state?delta=1' + (revision ? '&since=' + encodeURIComponent(revision) : ''));
    if (epoch !== authEpoch || !authenticated) throw Error('Session changed');
    let next;
    if (d.full) next = d.full;
    else {
        if (!state || !revision) throw Error('Missing initial snapshot');
        next = { ...state, ...d.changes };
        for (const [key, patch] of Object.entries(d.rows || {})) {
            const byId = new Map(next[key].map(v => [v.id, v]));
            for (const id of patch.remove) byId.delete(id);
            for (const row of patch.upsert) byId.set(row.id, row);
            next[key] = patch.order ? patch.order.map(id => byId.get(id)) : [...byId.values()];
            if (next[key].some(v => !v)) { revision = ''; throw Error('State resync required'); }
        }
    }
    next.csrfToken = d.csrfToken;
    revision = d.revision;
    return next;
}
function update(force = false) {
    if (!authenticated || initializing) return Promise.resolve();
    if (refreshing) { if (force) refreshPending = true; return updateTask; }
    refreshing = true;
    updateTask = (async () => {
        do { refreshPending = false; await updateOnce(); } while (refreshPending && authenticated);
    })().finally(() => { refreshing = false; updateTask = null; });
    return updateTask;
}
async function updateOnce() {
    try {
        const next = await readDelta();
        if (next.csrfToken) csrfToken = next.csrfToken;
        const fresh = next.orders.filter(o => !known.has(o.id) && !o.legacy);
        if (!initial && fresh.length) {
            toast(`${fresh.length} new order(s) · ${tableName(fresh.at(-1).table)}`);
            beep();
        }
        initial = false;
        known = new Set(next.orders.map(o => o.id));
        const change = JSON.stringify(next) !== JSON.stringify(state);
        state = next;
            const dayChanged = refreshDay();
        $('#connection')?.classList.remove('offline');
        if ((change || dayChanged) && ['Orders', 'Tables & billing', 'Payments', 'Bills'].includes(tab)) {
            const field = document.activeElement?.id;
            const pos = ['orderSearch', 'historySearch'].includes(field) ? document.activeElement.selectionStart : null;
            render();
            if (pos !== null && $('#' + field)) {
                $('#' + field).focus();
                $('#' + field).setSelectionRange(pos, pos);
            }
        }
    } catch {
        revision = ''; // On an incomplete update, request a fresh snapshot.
        $('#connection')?.classList.add('offline');
    }
}

async function init() {
    initializing = true;
    revision = ''; authEpoch++; authenticated = true;
    try { state = await readDelta(); } catch (err) { authenticated = false; throw err; }
    finally { initializing = false; }
    csrfToken = state.csrfToken || csrfToken;
    authenticated = true;
    known = new Set(state.orders.map(o => o.id));
    initial = false;
    shell();
    events();
}

async function events() {
    stream?.abort();
    streamLive = false;
    const ctl = stream = new AbortController();
    try {
        const r = await fetch('/api/admin/events', { credentials: 'same-origin', signal: ctl.signal });
        if (!r.ok) return;
        streamLive = true; streamSeen = Date.now();
        update(true);
        const reader = r.body.getReader();
        const dec = new TextDecoder();
        let buf = '';
        while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            streamSeen = Date.now();
            buf += dec.decode(value, { stream: true });
            let at;
            while ((at = buf.indexOf('\n\n')) >= 0) {
                const line = buf.slice(0, at);
                buf = buf.slice(at + 2);
                if (line.startsWith('data: ')) {
                    const event = JSON.parse(line.slice(6));
                    if (event.type === 'payment') toast(event.msg);
                    update(true);
                }
            }
        }
    } catch {}
    finally {
        if (stream === ctl) { streamLive = false; nextAdminPoll = 0; }
        if (!ctl.signal.aborted && authenticated) setTimeout(() => { if (authenticated && stream === ctl) events(); }, 5000);
    }
}

setInterval(() => {
    if (!authenticated || initializing) return;
    const live = streamLive && Date.now() - streamSeen < 45000;
    if (streamLive && !live) events();
    if (Date.now() < nextAdminPoll) return;
    nextAdminPoll = Date.now() + (document.hidden ? 60000 : live ? 30000 : 5000);
    update();
}, 1000);
document.addEventListener('visibilitychange', () => { if (!document.hidden) { nextAdminPoll = 0; update(true); } });
window.addEventListener('online', () => { nextAdminPoll = 0; update(true); });
setInterval(() => {
    if (state && authenticated && refreshDay() && ['Orders', 'Bills'].includes(tab)) render();
}, 1000);

function beep() {
    if (!sound) return;
    if (!audio || audio.state !== 'running') {
        pendingSound = true;
        return;
    }
    try {
        const o = audio.createOscillator();
        const g = audio.createGain();
        o.connect(g);
        g.connect(audio.destination);
        o.frequency.value = 740;
        g.gain.setValueAtTime(.16, audio.currentTime);
        g.gain.exponentialRampToValueAtTime(.001, audio.currentTime + .7);
        o.start();
        o.stop(audio.currentTime + .7);
    } catch {}
}

const tableName = t => t === 'Takeaway' ? t : 'Table ' + String(t).padStart(2, '0');

function ordersView() {
    const today = dayKey(Date.now());
    const r = report(today);
    const older = state.orders.filter(o => dayKey(o.createdAt) !== today && activeOrder(o));
    $('#content').innerHTML = heading('Order management', dayLabel(today) + ' · Today only · IST · Live updates')
        + `<div class="stats">${[['Orders today', r.orders.length], ['New orders today', r.orders.filter(o => o.status === 'New').length], ['Active tables', state.sessions.filter(s => s.status !== 'Closed' && s.table !== 'Takeaway').length], ['Verified sales today', cash(r.sales)]].map(([k, v]) => `<div class="stat"><span>${esc(k)}</span><strong>${esc(v)}</strong></div>`).join('')}</div>`
        + (older.length ? `<div class="notice daily-warning"><span>${older.length} unfinished order(s) from earlier dates. They are still active.</span><button class="add" id="olderOrders">View in Bills</button></div>` : '')
        + `<section class="panel"><div class="daily-heading"><div><h2>Today's orders</h2><p class="muted">${esc(dayLabel(today))} · Resets at midnight IST</p></div><button class="add" id="openBills">Bills &amp; Excel</button></div><div class="order-tools"><input id="orderSearch" placeholder="Search today's orders / table / customer" value="${esc(search)}"><select id="filter">${['All', ...statuses].map(s => `<option ${s === filter ? 'selected' : ''}>${esc(s)}</option>`).join('')}</select><button class="primary" id="sound">${esc(soundLabel())}</button></div><div id="tickets" class="order-list-v2"></div></section>`;
    $('#orderSearch').oninput = e => { search = e.target.value; tickets(); };
    $('#filter').onchange = e => { filter = e.target.value; tickets(); };
    $('#sound').onclick = enableSound;
    $('#openBills').onclick = () => { tab = 'Bills'; render(); };
    if ($('#olderOrders')) {
        $('#olderOrders').onclick = () => { older.forEach(o => expandedDays.add(dayKey(o.createdAt))); tab = 'Bills'; render(); };
    }
    tickets();
}

function soundLabel() {
    return !sound ? 'Enable sound' : audio?.state === 'running' ? 'Sound enabled' : 'Sound on · click to activate';
}

function syncSoundUI() {
    const b = $('#sound');
    const n = $('#enableSound');
    const hint = $('#soundHint');
    if (b) b.textContent = soundLabel();
    if (n) n.textContent = !sound ? 'Enable sound' : audio?.state === 'running' ? 'Test sound' : 'Activate sound';
    if (hint) {
        hint.textContent = !sound
            ? 'Sound muted. Your preference is saved on this browser.'
            : audio?.state === 'running'
                ? 'Sound enabled. Your preference is saved on this browser.'
                : 'Sound preference saved. If the browser blocks autoplay, click or tap anywhere on the dashboard once.';
    }
}

function saveSound(enabled) {
    sound = enabled;
    try { localStorage.setItem('ab4-sound', enabled ? 'on' : 'off'); } catch {}
    if (!enabled) pendingSound = false;
    syncSoundUI();
}

function audioReady() {
    syncSoundUI();
    if (sound && audio?.state === 'running' && pendingSound) {
        pendingSound = false;
        beep();
    }
}

function unlockSound(test = false) {
    if (!sound) return;
    try {
        if (!audio || audio.state === 'closed') {
            const AudioCtx = window.AudioContext || window.webkitAudioContext;
            if (!AudioCtx) throw Error('Audio unavailable');
            audio = new AudioCtx();
            audio.onstatechange = audioReady;
        }
        if (audio.state === 'running') {
            audioReady();
            if (test) beep();
            return;
        }
        const result = audio.resume();
        syncSoundUI();
        Promise.resolve(result).then(() => {
            audioReady();
            if (test && sound && audio?.state === 'running') beep();
        }).catch(() => syncSoundUI());
    } catch {
        syncSoundUI();
        if (test && $('#toast')) toast('Audio unavailable in this browser');
    }
}

function enableSound() { saveSound(true); unlockSound(true); }

function autoUnlockSound(event) {
    if (!sound || !event.isTrusted || audio?.state === 'running') return;
    if (event.target?.closest?.('#sound,#enableSound,#mute')) return;
    unlockSound();
}

document.addEventListener('click', autoUnlockSound, true);
document.addEventListener('keydown', autoUnlockSound, true);

function ticketHTML(list) {
    return list.map(o => {
        const sess = state.sessions.find(x => x.id === o.sessionId);
        const locked = Boolean(o.legacy || sess?.status === 'Closed');
        return `<article class="ticket"><div class="ticket-top"><div><strong>${esc(tableName(o.table))}</strong><small>${esc(dt(o.createdAt))} · ${esc(o.customer)} ${o.legacy ? '· V3 history' : ''}</small></div><span class="state-chip state-${esc(o.status)}">${esc(o.status)}</span></div><div class="ticket-body"><div class="ticket-id">${esc(o.id)}</div>${o.items.map(i => `<div class="ticket-line"><span class="ticket-qty">${Number(i.qty)}×</span><span>${esc(i.name)}</span><b>${cash(i.qty * i.price)}</b></div>`).join('')}${o.notes ? `<div class="ticket-note">${esc(o.notes)}</div>` : ''}</div><div class="ticket-bottom"><strong>${cash(o.total)}</strong><select data-order="${esc(o.id)}" ${locked ? 'disabled title="Closed or historical order"' : ''}>${statuses.map(s => `<option ${s === o.status ? 'selected' : ''}>${esc(s)}</option>`).join('')}</select></div></article>`;
    }).join('') || '<div class="empty">No orders found.</div>';
}

function bindOrderControls(root = document) {
    root.querySelectorAll('[data-order]').forEach(b => {
        b.onchange = () => mutate('orders/' + encodeURIComponent(b.dataset.order), 'PATCH', { status: b.value });
    });
}

function tickets() {
    const list = report(dayKey(Date.now())).orders.filter(o => (filter === 'All' || filter === o.status) && [o.id, tableName(o.table), o.customer].join(' ').toLowerCase().includes(search.toLowerCase()));
    $('#tickets').innerHTML = ticketHTML(list);
    bindOrderControls($('#tickets'));
}

async function mutate(url, method, data) {
    try {
        await api(url, method, data);
        await update(true);
        if (state.csrfToken) csrfToken = state.csrfToken;
        render();
        toast('Saved successfully');
    } catch (err) {
        alert(err.message);
        render();
    }
}

function menuView() {
    $('#content').innerHTML = heading('Menu catalog', 'Edit dish details, pricing, photos and availability.')
        + `<section class="panel"><div class="order-tools"><input id="menuSearch" placeholder="Find dish" value="${esc(menuSearch)}"><button class="primary" id="addDish">+ Add dish</button></div><div id="dishes"></div></section>`;
    $('#menuSearch').oninput = e => { menuSearch = e.target.value; dishRows(); };
    $('#addDish').onclick = () => editDish({ id: crypto.randomUUID?.() || Date.now().toString(), name: '', category: '', price: 0, available: true, image: '', demo: false }, true);
    dishRows();
}

function dishRows() {
    $('#dishes').innerHTML = state.menu
        .filter(i => [i.name, i.category].join(' ').toLowerCase().includes(menuSearch.toLowerCase()))
        .map(i => `<div class="catalog-row"><img alt="" src="${esc(i.image || '/icon.svg')}" loading="lazy" data-fallback="icon"><div><b>${esc(i.name)}</b><small>${esc(i.category)} · ${cash(i.price)} ${i.demo ? '· Sample photo' : ''}</small></div><button class="add" data-toggle="${esc(i.id)}">${i.available ? 'Available' : 'Out of stock'}</button><button class="add" data-edit="${esc(i.id)}">Edit</button></div>`)
        .join('');
    document.querySelectorAll('[data-edit]').forEach(b => {
        b.onclick = () => editDish({ ...state.menu.find(i => i.id === b.dataset.edit) });
    });
    document.querySelectorAll('[data-toggle]').forEach(b => {
        b.onclick = () => {
            const i = state.menu.find(x => x.id === b.dataset.toggle);
            if (!i) return;
            mutate('dish', 'PUT', { item: { id: i.id, name: i.name, category: i.category, price: i.price, available: !i.available, image: i.image, demo: Boolean(i.demo) } });
        };
    });
}

function safePreviewUrl(v) {
    if (!v) return '/icon.svg';
    if (v.startsWith('/api/photo/') || v.startsWith('https://') || (v.startsWith('data:image/jpeg;base64,') || v.startsWith('data:image/webp;base64,'))) return v;
    return '/icon.svg';
}

function editDish(i, isNew = false) {
    i = { ...i }; // Never edit the authoritative cached snapshot in place.
    $('#content').innerHTML = heading(isNew ? 'Add dish' : 'Edit dish')
        + `<section class="panel"><div class="field"><label>Dish name</label><input id="dn" value="${esc(i.name)}"></div><div class="field"><label>Category</label><input id="dc" value="${esc(i.category)}"></div><div class="field"><label>Price (₹)</label><input type="number" id="dp" min="0" step="0.01" value="${esc(i.price)}"></div><div class="field"><label><input type="checkbox" id="da" ${i.available ? 'checked' : ''}> Available</label></div><div class="field"><label>Photo URL (HTTPS) or upload a photo</label><input id="di" value="${i.image.startsWith('data:') ? '' : esc(i.image)}"><input type="file" id="df" accept="image/jpeg,image/png,image/webp"><img id="preview" class="edit-preview" src="${esc(safePreviewUrl(i.image))}" data-fallback="icon"><button class="add" id="removePhoto">Remove photo</button></div><button class="primary" id="saveDish">Save dish</button> <button class="add" id="cancel">Cancel</button> ${isNew ? '' : '<button class="add" id="delete">Delete dish</button>'}</section>`;
    $('#di').oninput = () => {
        i.image = $('#di').value.trim();
        i.demo = false;
        $('#preview').src = safePreviewUrl(i.image);
    };
    $('#df').onchange = async () => {
        const f = $('#df').files[0];
        if (!f) return;
        try {
            const bitmap = await createImageBitmap(f);
            const scale = Math.min(1, 600 / Math.max(bitmap.width, bitmap.height));
            const c = document.createElement('canvas');
            c.width = Math.max(1, Math.round(bitmap.width * scale));
            c.height = Math.max(1, Math.round(bitmap.height * scale));
            c.getContext('2d').drawImage(bitmap, 0, 0, c.width, c.height);
            bitmap.close?.();
            i.image = c.toDataURL('image/webp', .76);
            if (!i.image.startsWith('data:image/webp;base64,')) i.image = c.toDataURL('image/jpeg', .76);
            i.demo = false;
            $('#di').value = '';
            $('#preview').src = i.image;
        } catch {
            alert('Unable to read image');
        }
    };
    $('#removePhoto').onclick = () => { i.image = ''; i.demo = false; $('#di').value = ''; $('#preview').src = '/icon.svg'; };
    $('#cancel').onclick = render;
    $('#saveDish').onclick = () => {
        i.name = $('#dn').value.trim();
        i.category = $('#dc').value.trim();
        i.price = Number($('#dp').value);
        i.available = $('#da').checked;
        if (!i.name || !i.category || !$('#dp').value) return alert('Name, category and price required');
        mutate('dish', 'PUT', { item: { id: i.id, name: i.name, category: i.category, price: i.price, available: i.available, image: i.image, demo: Boolean(i.demo) } });
    };
    if (!isNew) {
        $('#delete').onclick = () => {
            if (confirm('Remove this dish from customer menu?')) mutate('dish/delete', 'POST', { id: i.id });
        };
    }
}

function tablesView() {
    const live = state.sessions.filter(x => x.status !== 'Closed');
    $('#content').innerHTML = heading('Tables & billing', 'Verified guests open the table automatically. Staff can also open an empty table.')
        + `<div class="table-grid">${Array.from({ length: state.restaurant.tableCount }, (_, i) => {
            const t = String(i + 1);
            const x = live.find(s => s.table === t);
            return `<section class="panel"><h3>${esc(tableName(t))}</h3><p class="muted">${x ? esc(x.status) : 'Available'}</p>${x ? `<b>${Number(x.deviceCount || 0)} approved device(s)</b><p>${cash(x.bill.total)} · ${Number(x.bill.orders.length)} orders</p>${x.status === 'Open' && x.bill.orders.every(o => o.status === 'Cancelled') ? `<button class="add" data-close="${esc(x.id)}">Close empty table</button>` : ''}` : `<button class="primary" data-open="${esc(t)}">Open table</button>`}</section>`;
        }).join('')}</div><h2>Takeaway sessions</h2>`
        + (live.filter(x => x.table === 'Takeaway').map(x => `<div class="panel">${esc(x.id.slice(0, 8))} · ${esc(x.status)} · ${cash(x.bill.total)} ${x.status === 'Open' && x.bill.orders.every(o => o.status === 'Cancelled') ? `<button class="add" data-close="${esc(x.id)}">Close empty session</button>` : ''}</div>`).join('') || '<p class="muted">No open takeaways.</p>');
    document.querySelectorAll('[data-open]').forEach(b => { b.onclick = () => mutate('session', 'POST', { table: b.dataset.open }); });
    document.querySelectorAll('[data-close]').forEach(b => { b.onclick = () => { if (confirm('Close this empty session?')) mutate('session/close', 'POST', { id: b.dataset.close }); }; });
}

function locationSecurityView() {
    const g=state.geofence || {};
    $('#content').innerHTML=heading('Location security','Orders are locked until a restaurant location is saved. GPS applies to dine-in and takeaway.') + `<section class="panel geo-panel"><h2>Restaurant boundary</h2><p class="muted">Set the centre while physically at the restaurant. The circle is a local metric preview. Optionally load a street map underneath it. GPS cannot prove physical presence against spoofing.</p><div class="geo-coordinates"><div class="field"><label>Latitude</label><input id="geoLat" type="number" step="any" min="-85" max="85" value="${esc(g.latitude ?? '')}"></div><div class="field"><label>Longitude</label><input id="geoLon" type="number" step="any" min="-180" max="180" value="${esc(g.longitude ?? '')}"></div></div><button class="add" id="geoHere">Set current location</button> <a id="geoMap" target="_blank" rel="noopener noreferrer" hidden>Open street map ↗</a><p id="geoStatus" role="status" class="muted"></p><div class="field"><label>Allowed radius: <strong id="geoRadiusLabel"></strong></label><input id="geoRadius" type="range" min="10" max="150" step="1" value="${esc(g.radius ?? 50)}"></div><div class="field"><label>Maximum GPS uncertainty (metres)</label><input id="geoAccuracy" type="number" min="5" max="100" value="${esc(g.maxAccuracy ?? 25)}"></div><div class="field"><label>GPS verification mode</label><select id="geoMode"><option value="balanced" ${g.mode!=='strict'?'selected':''}>Balanced — recommended</option><option value="strict" ${g.mode==='strict'?'selected':''}>Strict — conservative boundary</option></select><p class="muted">Balanced checks the reported point inside the radius and requires acceptable accuracy. Strict also requires the uncertainty circle inside.</p></div><button class="add" id="geoLoadMap">Load street map</button><p class="muted">Optional: sends the map area, browser IP and site origin to OpenStreetMap. No customer location is sent.</p><div class="geo-map-frame"><canvas id="geoTiles" width="340" height="340" aria-hidden="true"></canvas><svg id="geoPreview" class="geo-preview" viewBox="0 0 340 340" role="img" aria-label="Metric restaurant boundary preview"><defs><pattern id="geoGrid" width="20" height="20" patternUnits="userSpaceOnUse"><path d="M20 0H0V20" fill="none" stroke="#d5ded2"/></pattern></defs><rect id="geoBase" width="340" height="340" fill="#edf1eb"/><rect id="geoGridRect" width="340" height="340" fill="url(#geoGrid)"/><path d="M170 10V330M10 170H330" stroke="#a3b2a3" stroke-dasharray="4 4"/><circle id="geoCircle" cx="170" cy="170" r="50" fill="#4a7857" fill-opacity=".2" stroke="#244638" stroke-width="2"/><circle cx="170" cy="170" r="5" fill="#244638"/><text x="170" y="158" text-anchor="middle" fill="#244638" font-size="11">Restaurant centre</text><path d="M20 310h50m-50 -4v8m50 -8v8" stroke="#244638"/><text x="45" y="303" text-anchor="middle" font-size="10">50 m</text><text x="322" y="18" font-size="12" fill="#244638">N</text></svg><a id="geoMapCredit" class="geo-map-credit" href="https://www.openstreetmap.org/copyright" target="_blank" rel="noopener noreferrer" hidden>© OpenStreetMap contributors</a></div><p id="geoMapStatus" role="status" class="muted"></p><p class="muted">Click the map or grid to move the centre by that distance. The radius stays centred on the new point. Test the edges of your actual dining area.</p><button class="primary" id="geoSave">Save location security</button></section><section class="panel"><h2>Emergency access PIN</h2><p class="muted">Only issue to a guest physically present. Single use, expires in 5 minutes. A join PIN authorizes one order within 5 minutes; afterwards use GPS or a new PIN.</p><div class="field"><label>Table</label><select id="geoTable">${Array.from({length:state.restaurant.tableCount},(_,i)=>`<option value="${i+1}">Table ${i+1}</option>`).join('')}<option value="Takeaway">Takeaway</option></select></div><button class="primary" id="geoPin">Generate PIN</button><p id="geoPinResult" role="status" class="geo-pin-result"></p></section>`;
    const coordinates=()=>({latitude:$('#geoLat').value===''?NaN:Number($('#geoLat').value),longitude:$('#geoLon').value===''?NaN:Number($('#geoLon').value)});
    let mapEpoch=0, mapCentre='';
    function resetMap(){mapEpoch++;mapCentre='';$('#geoBase').setAttribute('fill','#edf1eb');$('#geoGridRect').setAttribute('visibility','visible');$('#geoMapCredit').hidden=true;$('#geoTiles').getContext('2d').clearRect(0,0,340,340);$('#geoMapStatus').textContent='';}
    const draw=()=>{const r=Number($('#geoRadius').value);$('#geoCircle').setAttribute('r',r);$('#geoRadiusLabel').textContent=r+' m';const c=coordinates();if(mapCentre && mapCentre!==JSON.stringify(c))resetMap();const a=$('#geoMap');a.hidden=!(Number.isFinite(c.latitude)&&Number.isFinite(c.longitude)&&Math.abs(c.latitude)<=85&&Math.abs(c.longitude)<=180);if(!a.hidden)a.href=`https://www.openstreetmap.org/?mlat=${c.latitude}&mlon=${c.longitude}#map=19/${c.latitude}/${c.longitude}`;};
    for(const id of ['geoLat','geoLon','geoRadius']) $('#'+id).oninput=draw;
    $('#geoLoadMap').onclick=async()=>{
        const c=coordinates(); if(!Number.isFinite(c.latitude)||!Number.isFinite(c.longitude)||Math.abs(c.latitude)>85||Math.abs(c.longitude)>180){$('#geoMapStatus').textContent='Set valid coordinates first.';return;}
        resetMap(); const epoch=mapEpoch; mapCentre=JSON.stringify(c); $('#geoMapStatus').textContent='Loading optional map…';
        const canvas=$('#geoTiles'); const ctx=canvas.getContext('2d'); const cos=Math.cos(c.latitude*Math.PI/180);
        // Approximate local scale: the map and boundary preview share metres per pixel.
        const z=Math.max(1,Math.min(19,Math.round(Math.log2(156543.03392804097*cos/0.75))));const n=2**z, world=n*256;
        const metresPerPixel=156543.03392804097*cos/n, scale=metresPerPixel;
        const lat=c.latitude*Math.PI/180;
        const x=(c.longitude+180)/360*world, y=(1-Math.asinh(Math.tan(lat))/Math.PI)/2*world;
        const left=x-170/scale, top=y-170/scale, right=x+170/scale, bottom=y+170/scale;
        const tasks=[];
        for(let ty=Math.floor(top/256);ty<=Math.floor(bottom/256);ty++)for(let tx=Math.floor(left/256);tx<=Math.floor(right/256);tx++){
            if(ty<0||ty>=n)continue;
            const px=((tx%n)+n)%n;
            tasks.push(new Promise(resolve=>{const img=new Image();img.referrerPolicy='strict-origin-when-cross-origin';img.addEventListener('load',()=>{if(epoch===mapEpoch&&canvas.isConnected)ctx.drawImage(img,(tx*256-left)*scale,(ty*256-top)*scale,256*scale+.5,256*scale+.5);resolve(true);},{once:true});img.addEventListener('error',()=>resolve(false),{once:true});img.src=`https://tile.openstreetmap.org/${z}/${px}/${ty}.png`;}));
        }
        const done=await Promise.all(tasks);if(epoch!==mapEpoch||!canvas.isConnected)return;
        if(!done.length||!done.every(Boolean)){resetMap();$('#geoMapStatus').textContent='Street map unavailable; the local radius grid still works.';return;}
        $('#geoBase').setAttribute('fill','none');$('#geoGridRect').setAttribute('visibility','hidden');$('#geoMapCredit').hidden=false;$('#geoMapStatus').textContent='Map preview loaded. Confirm the centre before saving.';
    };
    $('#geoHere').onclick=()=>{
        if(!window.isSecureContext||!navigator.geolocation){$('#geoStatus').textContent='Trusted HTTPS is required for GPS.';return;}
        const btn=$('#geoHere'), status=$('#geoStatus');btn.disabled=true;status.textContent='Finding best location reading…';
        let samples=[],watcher,timer,finished=false;
        const finish=err=>{
            if(finished)return;finished=true;clearTimeout(timer);if(watcher!==undefined)navigator.geolocation.clearWatch(watcher);
            if(!btn.isConnected)return;btn.disabled=false;
            samples=samples.filter(p=>Date.now()-p.timestamp<20000).sort((a,b)=>a.coords.accuracy-b.coords.accuracy);
            if(!samples.length||err?.code===1){status.textContent='Location unavailable. Enable precise location or enter coordinates manually.';return;}
            const p=samples[0];$('#geoLat').value=p.coords.latitude.toFixed(7);$('#geoLon').value=p.coords.longitude.toFixed(7);
            status.textContent='Reported accuracy: '+Math.round(p.coords.accuracy)+' m. '+(p.coords.accuracy>25?'Weak GPS signal; check the map or retry before saving.':'Confirm the centre before saving.');draw();
        };
        timer=setTimeout(()=>finish(),10000);
        try{watcher=navigator.geolocation.watchPosition(p=>{if(!btn.isConnected){finish();return;}if(!Number.isFinite(p.coords.latitude)||!Number.isFinite(p.coords.longitude)||!Number.isFinite(p.coords.accuracy)||p.coords.accuracy<=0||!Number.isFinite(p.timestamp)||Date.now()-p.timestamp>20000)return;if(!samples.some(x=>x.timestamp===p.timestamp))samples.push(p);if(samples.length>=3||(samples.length>=2&&Math.min(...samples.map(x=>x.coords.accuracy))<=15))finish();},e=>{if(e.code===1)finish(e);},{enableHighAccuracy:true,maximumAge:0,timeout:10000});if(finished)navigator.geolocation.clearWatch(watcher);}catch(e){finish(e);}
    };
    $('#geoPreview').onclick=e=>{const c=coordinates();if(!Number.isFinite(c.latitude)||!Number.isFinite(c.longitude))return;const svg=$('#geoPreview'),p=svg.createSVGPoint();p.x=e.clientX;p.y=e.clientY;const q=p.matrixTransform(svg.getScreenCTM().inverse());const lat=c.latitude+(170-q.y)/111194.9266,lon=c.longitude+(q.x-170)/(111194.9266*Math.cos(c.latitude*Math.PI/180));if(Math.abs(lat)>85||Math.abs(lon)>180)return;$('#geoLat').value=lat.toFixed(7);$('#geoLon').value=lon.toFixed(7);draw();};
    $('#geoSave').onclick=async()=>{try{const c=coordinates();if(!Number.isFinite(c.latitude)||!Number.isFinite(c.longitude))throw Error('Set valid coordinates first.');if(!confirm('Save this ordering boundary? Existing emergency PINs will be invalidated.'))return;await api('geofence','PUT',{...c,radius:Number($('#geoRadius').value),maxAccuracy:Number($('#geoAccuracy').value),mode:$('#geoMode').value});await update(true);toast('Location security saved');}catch(e){toast(e.message);}};
    $('#geoPin').onclick=async()=>{try{const table=$('#geoTable').value;const r=await api('geofence/pin','POST',{table});if($('#geoPinResult'))$('#geoPinResult').textContent=`${tableName(table)} · ${r.pin} · expires ${dt(r.expiresAt)}`;}catch(e){toast(e.message);}};
    draw();
}


function paymentsView() {
    $('#content').innerHTML = heading('Payments', 'Pending bills can be confirmed directly after checking the actual credit in the restaurant UPI app or soundbox. No customer reference required.')
        + `<section class="panel">${[...state.payments].reverse().map(p => `<div class="payment-row"><div><b>${esc(tableName(p.table))} · ${cash(p.total)}</b><p class="muted">${esc(p.id)} · ${esc(dt(p.createdAt))} · ${esc(p.method)} · ${esc(p.status)}</p>${p.upi ? `<p>Payee: ${esc(p.upi)}${p.reference ? ' · Ref: ' + esc(p.reference) : ''}</p>` : ''}</div><div>${['Awaiting payment', 'Pending verification'].includes(p.status) ? `<button class="primary" data-confirm="${esc(p.id)}">Verify &amp; mark paid</button>` : ''}${['Awaiting payment', 'Pending verification'].includes(p.status) ? `<button class="add" data-reject="${esc(p.id)}">Reject / unlock</button>` : ''}${p.status === 'Paid' ? `<button class="add" data-print="${esc(p.id)}">${p.invoice ? 'GST invoice' : 'Receipt'}</button>` : ''}</div></div>`).join('') || '<p>No payments yet.</p>'}</section>`;
    document.querySelectorAll('[data-confirm]').forEach(b => {
        b.onclick = () => {
            const p = state.payments.find(x => x.id === b.dataset.confirm);
            if (!p) return;
            if (confirm('Confirm ' + cash(p.total) + ' received for ' + tableName(p.table) + ' via ' + p.method + '? Match this bill to a unique received payment (check recipient, amount and transaction time). Do not reuse a payment. This saves the receipt and closes the table.')) {
                b.disabled = true;
                const manualInvoice = Boolean(p.gst) && !confirm('Issue the built-in B2C GST invoice? Choose OK ONLY for an eligible unregistered local consumer. Choose Cancel for a business/GSTIN, high-value or other special invoice; payment will still be recorded and a separate invoice must be issued.');
                mutate('payment', 'POST', { id: p.id, action: 'confirm', manualInvoice });
            }
        };
    });
    document.querySelectorAll('[data-reject]').forEach(b => {
        b.onclick = () => {
            if (confirm('Reject only after checking that payment was NOT received. Unlock the bill?')) {
                mutate('payment', 'POST', { id: b.dataset.reject, action: 'reject' });
            }
        };
    });
    document.querySelectorAll('[data-print]').forEach(b => {
        b.onclick = () => {
            const p = state.payments.find(x => x.id === b.dataset.print);
            if (p) printReceipt(p);
        };
    });
}

function printReceipt(p) {
    if (!p || p.status !== 'Paid') return alert('Receipt is available only after payment verification.');
    const w = window.open('', '_blank');
    if (!w) return alert('Allow popups to open the receipt');
    const doc = w.document;
    const restaurant = String(p.restaurant || 'ASIAN BISTRO');
    doc.title = `Receipt ${String(p.id || '')}`;
    doc.documentElement.lang = 'en';
    const meta = doc.createElement('meta');
    meta.name = 'viewport'; meta.content = 'width=device-width, initial-scale=1';
    doc.head.appendChild(meta);
    const sheet = doc.createElement('link');
    sheet.rel = 'stylesheet';
    sheet.href = new URL('/styles.css', location.href).href;
    doc.head.appendChild(sheet);
    doc.body.className = 'ab-receipt-page';
    const el = (tag, parent, cls, text) => {
        const node = doc.createElement(tag);
        if (cls) node.className = cls;
        if (text != null) node.textContent = String(text);
        parent.appendChild(node);
        return node;
    };
    const cash = n => '₹' + Number(n || 0).toLocaleString('en-IN', {minimumFractionDigits: 2, maximumFractionDigits: 2});
    const paid = new Date(p.paidAt);
    const fmtDate = d => Number.isFinite(d.getTime()) ? d.toLocaleDateString('en-IN', {timeZone:'Asia/Kolkata', day:'2-digit', month:'short', year:'numeric'}) : '—';
    const fmtTime = d => Number.isFinite(d.getTime()) ? d.toLocaleTimeString('en-IN', {timeZone:'Asia/Kolkata', hour:'2-digit', minute:'2-digit', hour12:true}) : '—';
    const tableLabel = p.table === 'Takeaway' ? 'Takeaway' : 'Table ' + String(p.table || '—').padStart(2, '0');
    const inv = p.invoice;
    const card = el('main', doc.body, 'ab-receipt');
    const head = el('header', card, 'ab-r-head');
    el('p', head, 'ab-r-kicker', 'AN ASIAN DINING EXPERIENCE');
    el('h1', head, 'ab-r-brand', restaurant);
    el('p', head, 'ab-r-kind', inv ? 'GST tax invoice · B2C' : 'Payment receipt');
    const contact = (state?.restaurant?.name === restaurant ? state.restaurant.phone : '');
    if (contact) el('p', head, 'ab-r-contact', 'Contact: ' + contact);
    const main = el('section', card, 'ab-r-main');
    const status = el('div', main, 'ab-r-status');
    el('span', status, '', '✓ PAYMENT VERIFIED');
    el('strong', status, '', 'PAID');
    const details = el('dl', main, 'ab-r-details');
    const field = (label, value) => {
        if (value == null || value === '') return;
        const row = el('div', details, 'ab-r-field');
        el('dt', row, '', label); el('dd', row, '', value);
    };
    field('Receipt no.', p.id);
    field('Date (IST)', fmtDate(paid));
    field('Time (IST)', fmtTime(paid));
    field('Order location', tableLabel);
    field('Customer', p.customer || [...new Set((state?.orders || []).filter(o => p.sessionId && o.sessionId === p.sessionId && o.status !== 'Cancelled').map(o => o.customer).filter(Boolean))].join(', '));
    field('Payment mode', p.method);
    field('Reference', p.reference);
    if (inv) {
        field('Invoice no.', inv.number);
        field('Invoice issued (IST)', fmtDate(new Date(inv.issuedAt)) + ' · ' + fmtTime(new Date(inv.issuedAt)));
        const supplier = el('section', main, 'ab-r-supplier');
        el('h2', supplier, '', 'Tax invoice details');
        el('p', supplier, '', inv.supplier.name + ' · GSTIN ' + inv.supplier.gstin);
        el('p', supplier, '', inv.supplier.address + ' · ' + inv.supplier.state);
        el('p', supplier, '', 'Place of supply: ' + inv.supplier.state + ' · SAC ' + inv.supplier.sac);
        el('p', supplier, '', 'Intra-state restaurant service · Reverse charge: No');
        el('p', supplier, '', 'Recipient: Unregistered consumer');
    }
    const items = el('table', main, 'ab-r-items');
    const heading = el('tr', el('thead', items));
    for (const h of ['Qty', 'Item', 'Amount']) el('th', heading, '', h).scope = 'col';
    const tbody = el('tbody', items);
    for (const i of (p.items || [])) {
        const row = el('tr', tbody);
        el('td', row, 'ab-r-qty', Number(i.qty) + '×');
        const desc = el('td', row, 'ab-r-item', i.name);
        el('small', desc, 'ab-r-unit', cash(i.price) + ' each');
        el('td', row, 'ab-r-money', cash(i.qty * i.price));
    }
    const totals = el('section', main, 'ab-r-totals');
    const totalLine = (label, amount) => {
        const row = el('div', totals, 'ab-r-total-line');
        el('span', row, '', label); el('strong', row, '', cash(amount));
    };
    if (inv) {
        totalLine('Taxable value', inv.taxable);
        totalLine('CGST ' + inv.rate / 2 + '%', inv.cgst);
        totalLine('SGST ' + inv.rate / 2 + '%', inv.sgst);
    } else {
        totalLine('Bill total', p.total);
    }
    const final = el('div', totals, 'ab-r-grand');
    el('span', final, '', 'TOTAL PAID'); el('strong', final, '', cash(p.total));
    const foot = el('footer', card, 'ab-r-foot');
    el('p', foot, 'ab-r-thanks', 'Thank you for dining with us.');
    el('p', foot, '', p.reference ? 'Payment verified by restaurant staff.' : (p.method === 'UPI' ? 'UPI payment manually verified by staff.' : 'Counter payment verified by staff.'));
    if (inv) {
        el('p', foot, '', 'Prices inclusive of GST. Line amounts above include GST.');
        el('p', foot, 'ab-r-sign', 'Supplier / authorised representative signature: __________________');
    } else {
        el('p', foot, '', p.invoiceManualRequired ? 'Payment acknowledgement only; request a separately issued tax invoice from staff.' : 'Payment acknowledgement, not a GST tax invoice.');
    }
    const actions = el('div', doc.body, 'ab-r-actions');
    const print = el('button', actions, 'ab-r-print', 'Print / Save PDF');
    print.type = 'button';
    print.onclick = () => w.print();
    const close = el('button', actions, 'ab-r-close', 'Close');
    close.type = 'button'; close.onclick = () => w.close();
    try { w.opener = null; } catch {}
}


function paymentSettings() {
    const s = state.settings;
    $('#content').innerHTML = heading('Payment settings', 'Direct restaurant UPI · No gateway')
        + `<section class="panel"><div class="field"><label>Business / account holder name</label><input id="payee" value="${esc(s.payee)}"></div><div class="field"><label>UPI ID</label><input id="upi" placeholder="yourbusiness@bank" value="${esc(s.upi)}"></div><div class="field"><label><input id="upion" type="checkbox" ${s.upiEnabled ? 'checked' : ''}> Enable UPI</label><label><input id="counter" type="checkbox" ${s.counterEnabled ? 'checked' : ''}> Pay at counter</label></div><div class="notice">New bills use updated details. Existing pending bills keep their original UPI ID. Verify payee ownership before saving.</div><div class="field"><label>Confirm admin password</label><input id="confirmPass" type="password" autocomplete="current-password"></div><button class="primary" id="savePay">Save payment settings</button></section><h2>Change history</h2><section class="panel">${[...state.audit].reverse().map(x => `<p>${esc(dt(x.at))} · ${esc(x.from || 'Not set')} → ${esc(x.to || 'Not set')}</p>`).join('') || '<p>No changes yet.</p>'}</section>`;
    $('#savePay').onclick = () => {
        if (confirm('Confirm these are the restaurant’s correct payment details?')) {
            mutate('payment-settings', 'PUT', {
                payee: $('#payee').value,
                upi: $('#upi').value,
                upiEnabled: $('#upion').checked,
                counterEnabled: $('#counter').checked,
                password: $('#confirmPass').value
            });
        }
    };
}

function notifications() {
    $('#content').innerHTML = heading('Notifications', 'Sound and live popups while open; background push on supported devices.')
        + `<section class="panel"><button class="primary" id="enableSound">${!sound ? 'Enable sound' : audio?.state === 'running' ? 'Test sound' : 'Activate sound'}</button> <button class="add" id="mute">Mute sound</button><p id="soundHint"></p><button class="primary" id="push" ${!state.pushKey ? 'disabled' : ''}>Enable mobile push</button> <button class="add" id="unpush">Disable push on this device</button><p class="muted">${state.pushKey ? 'Requires HTTPS (or localhost), permission and supported device. iPhone: add admin site to Home Screen first.' : 'Push dependency missing. Run npm install with internet, restart and try again.'}</p></section>`;
    $('#enableSound').onclick = enableSound;
    $('#mute').onclick = () => saveSound(false);
    syncSoundUI();
    $('#push').onclick = async () => {
        try {
            if (!('serviceWorker' in navigator) || !('PushManager' in window)) throw Error('Push not supported here');
            if (await Notification.requestPermission() !== 'granted') throw Error('Notification permission denied');
            const reg = await navigator.serviceWorker.register('/sw.js');
            await navigator.serviceWorker.ready;
            let key = state.pushKey.replace(/-/g, '+').replace(/_/g, '/');
            key += '='.repeat((4 - key.length % 4) % 4);
            const sub = await reg.pushManager.getSubscription() || await reg.pushManager.subscribe({
                userVisibleOnly: true,
                applicationServerKey: Uint8Array.from(atob(key), c => c.charCodeAt(0))
            });
            await api('push', 'POST', { subscription: sub.toJSON() });
            toast('Push subscription saved');
        } catch (err) {
            alert(err.message);
        }
    };
    $('#unpush').onclick = async () => {
        try {
            const reg = await navigator.serviceWorker.getRegistration();
            const sub = await reg?.pushManager.getSubscription();
            if (sub) {
                await api('push/remove', 'POST', { endpoint: sub.endpoint });
                await sub.unsubscribe();
            }
            toast('Push disabled');
        } catch (err) {
            alert(err.message);
        }
    };
}

function settingsView() {
    const s = state.restaurant;
    $('#content').innerHTML = heading('Restaurant settings')
        + `<section class="panel">${[['name', 'Restaurant name'], ['tagline', 'Tagline'], ['phone', 'Phone'], ['tableCount', 'Number of tables']].map(([k, label]) => `<div class="field"><label>${esc(label)}</label><input id="${esc(k)}" value="${esc(s[k])}"></div>`).join('')}<button class="primary" id="save">Save settings</button></section>`;
    $('#content').insertAdjacentHTML('beforeend', engagementSettingsHTML());
    bindEngagementSettings();
    $('#save').onclick = () => mutate('settings', 'PUT', {
        name: $('#name').value,
        tagline: $('#tagline').value,
        phone: $('#phone').value,
        tableCount: Number($('#tableCount').value)
    });
}

function engagementSettingsHTML(){
    const g=state.engagement||{googleEnabled:true,instagramEnabled:true};
    const a=state.engagementAnalytics||{month:'',paid:0,google:0,instagram:0};
    const rate=a.paid?(100*a.google/a.paid).toFixed(1):'0.0';
    return `<section class="panel ab-eng-settings"><h2>Reviews &amp; Social Media</h2><p class="muted">Optional links shown only after staff verifies payment. Customers can always skip feedback and download their receipt.</p><label class="ab-eng-toggle"><input id="engGoogleEnabled" type="checkbox" ${g.googleEnabled?'checked':''}> Enable Google Reviews</label><div class="field"><label for="engGoogleUrl">Google review link</label><input type="url" id="engGoogleUrl" maxlength="1000" placeholder="https://g.page/r/…/review" value="${esc(g.googleUrl||'')}"><small class="muted">Copy the review link from your Google Business Profile. Leave blank to hide.</small></div><label class="ab-eng-toggle"><input id="engInstagramEnabled" type="checkbox" ${g.instagramEnabled?'checked':''}> Enable Instagram</label><div class="field"><label for="engInstagramUrl">Instagram profile URL</label><input type="url" id="engInstagramUrl" maxlength="1000" placeholder="https://www.instagram.com/restaurant/" value="${esc(g.instagramUrl||'')}"><small class="muted">Leave blank if your restaurant has no Instagram.</small></div><button class="primary" id="engSave">Save review &amp; social settings</button><p class="muted" role="status" id="engSaveStatus"></p></section><section class="panel ab-eng-settings"><h2>Customer engagement</h2><p class="muted">Paid bills in ${esc(a.month)} (IST). Unique bills per clicked channel, not actual reviews or followers.</p><div class="ab-eng-stats"><div><span>Paid bills</span><strong>${Number(a.paid)}</strong></div><div><span>Google review clicks</span><strong>${Number(a.google)}</strong></div><div><span>Instagram clicks</span><strong>${Number(a.instagram)}</strong></div><div><span>Google click rate</span><strong>${rate}%</strong></div></div><button class="add" id="engRefresh">Refresh analytics</button></section>`;
}
function bindEngagementSettings(){
    $('#engSave').onclick=async()=>{
        const btn=$('#engSave');btn.disabled=true;
        try{await api('engagement','PUT',{googleEnabled:$('#engGoogleEnabled').checked,instagramEnabled:$('#engInstagramEnabled').checked,googleUrl:$('#engGoogleUrl').value,instagramUrl:$('#engInstagramUrl').value});await update(true);if(tab==='Settings'&&$('#engSaveStatus'))$('#engSaveStatus').textContent='Saved successfully.';toast('Review & social settings saved');}
        catch(e){if($('#engSaveStatus'))$('#engSaveStatus').textContent=e.message;}
        finally{if(btn.isConnected)btn.disabled=false;}
    };
    const refreshAnalytics=async()=>{await update(true);if(tab==='Settings'&&$('#engRefresh')){
        const panel=$('#engRefresh').closest('section'),tmp=document.createElement('div');tmp.innerHTML=engagementSettingsHTML();panel.replaceWith(tmp.lastElementChild);$('#engRefresh').onclick=refreshAnalytics;
    }};
    $('#engRefresh').onclick=refreshAnalytics;
}

function qrView() {
    $('#content').innerHTML = heading('Table QR codes', 'Use your public HTTPS URL for real customers.')
        + `<section class="panel"><div class="field"><label>Customer website URL</label><input id="base" value="${esc(location.origin + '/')}"></div><button class="primary" id="generate">Generate secure QR cards</button> <button class="add" id="print">Print</button><p class="muted">Replace previous printed table codes once. Regenerate only if a QR is compromised. Existing bills stay accessible.</p><div id="qrs" class="qr-grid"></div></section>`;
    const generate = async () => {
        try {
            const u = new URL($('#base').value);
            if (!['http:', 'https:'].includes(u.protocol)||u.username||u.password) throw Error('Enter a valid website URL');
            u.searchParams.delete('table');u.hash='';const base=u.href;
            const {keys}=await api('table-keys');
            if(!$('#qrs'))return;
            $('#qrs').innerHTML = Array.from({ length: state.restaurant.tableCount }, (_, i) => {
                const table=String(i+1);
                u.searchParams.set('table',table);
                u.hash='key='+keys[table];
                return `<div class="qr-card"><b>${esc(state.restaurant.name)}</b><h3>${esc(tableName(table))}</h3><img width="150" height="150" src="/api/admin/table-qr?table=${table}&amp;base=${encodeURIComponent(base)}"><small>Scan menu · Verify location</small><a href="${esc(u.href)}" target="_blank" rel="noopener noreferrer">Open table link</a><button class="add" data-rotate-qr="${table}">Regenerate QR</button></div>`;
            }).join('');
            $('#qrs').querySelectorAll('[data-rotate-qr]').forEach(btn=>btn.onclick=async()=>{
                if(!confirm('Regenerate this table QR? The old printed code will stop allowing new orders.'))return;
                btn.disabled=true;
                try{await api('table-keys/rotate','POST',{table:btn.dataset.rotateQr});await generate();}catch(e){toast(e.message);btn.disabled=false;}
            });
        } catch(e) { toast(e.message); }
    };
    $('#generate').onclick=generate;
    $('#print').onclick = () => print();
}

// Daily reporting is derived from saved orders and payment records. No database mutation.
const dayFormatter = new Intl.DateTimeFormat('en-CA', { timeZone: 'Asia/Kolkata', year: 'numeric', month: '2-digit', day: '2-digit' });
function dayKey(n) {
    if (!n || !Number.isFinite(Number(n))) return '';
    const parts = Object.fromEntries(dayFormatter.formatToParts(new Date(Number(n))).map(x => [x.type, x.value]));
    return `${parts.year}-${parts.month}-${parts.day}`;
}
function dayLabel(d) {
    return new Date(d + 'T12:00:00Z').toLocaleDateString('en-IN', { timeZone: 'Asia/Kolkata', weekday: 'short', day: 'numeric', month: 'long', year: 'numeric' });
}

let displayedDay = dayKey(Date.now());
let expandedDays = new Set();
let historySearch = '';

function refreshDay() {
    const d = dayKey(Date.now());
    const changed = d !== displayedDay;
    if (changed) {
        displayedDay = d;
        search = '';
        filter = 'All';
    }
    const e = $('#workspaceDate');
    if (e) e.textContent = dayLabel(d);
    return changed;
}

const activeOrder = o => !['Completed', 'Cancelled'].includes(o.status);
const paymentDay = p => dayKey(p.status === 'Paid' && p.paidAt ? p.paidAt : p.createdAt);
const newest = (a, b) => Number(b.createdAt) - Number(a.createdAt);
const sumMoney = list => Math.round(list.reduce((a, x) => a + Number(x.total || 0), 0) * 100) / 100;

function report(d) {
    const orders = state.orders.filter(o => dayKey(o.createdAt) === d).sort(newest);
    const payments = state.payments.filter(p => paymentDay(p) === d).sort(newest);
    const paid = payments.filter(p => p.status === 'Paid' && p.paidAt && dayKey(p.paidAt) === d);
    return {
        orders,
        payments,
        paid,
        sales: sumMoney(paid),
        orderValue: sumMoney(orders.filter(o => o.status !== 'Cancelled')),
        upi: sumMoney(paid.filter(p => p.method === 'UPI')),
        counter: sumMoney(paid.filter(p => p.method === 'Counter'))
    };
}

function reportDates() {
    return [...new Set([dayKey(Date.now()), ...state.orders.map(o => dayKey(o.createdAt)), ...state.payments.map(paymentDay)].filter(Boolean))].sort().reverse();
}

function billsView() {
    const dates = reportDates().filter(d => !historySearch || d.includes(historySearch) || dayLabel(d).toLowerCase().includes(historySearch.toLowerCase()));
    $('#content').innerHTML = heading('Bills', 'Date-wise order history, payment receipts and Excel reports · India time (IST)')
        + `<div class="notice">Orders are grouped by order date. Verified payments are grouped by payment confirmation date, so overnight bills count as sales on the day they are confirmed. Pending/rejected attempts use their creation date. Reports are generated from the latest saved records, not separate duplicate data.</div><section class="panel"><div class="order-tools"><input id="historySearch" placeholder="Find date (YYYY-MM-DD or month)" value="${esc(historySearch)}"><button class="add" id="expandDays">Expand all</button><button class="add" id="collapseDays">Collapse all</button></div><div id="dailyGroups">${dates.map(d => dayGroup(d)).join('') || '<p class="muted">No matching dates.</p>'}</div></section>`;
    $('#historySearch').oninput = e => {
        historySearch = e.target.value;
        const pos = e.target.selectionStart;
        billsView();
        $('#historySearch').focus();
        $('#historySearch').setSelectionRange(pos, pos);
    };
    $('#expandDays').onclick = () => { dates.forEach(d => expandedDays.add(d)); billsView(); };
    $('#collapseDays').onclick = () => { dates.forEach(d => expandedDays.delete(d)); billsView(); };
    document.querySelectorAll('[data-day-toggle]').forEach(b => {
        b.onclick = () => {
            const d = b.dataset.dayToggle;
            expandedDays.has(d) ? expandedDays.delete(d) : expandedDays.add(d);
            billsView();
            document.querySelector(`[data-day-toggle="${CSS.escape(d)}"]`)?.focus();
        };
    });
    document.querySelectorAll('[data-export-day]').forEach(b => { b.onclick = () => downloadDay(b.dataset.exportDay); });
    document.querySelectorAll('[data-history-receipt]').forEach(b => {
        b.onclick = () => {
            const p = state.payments.find(x => x.id === b.dataset.historyReceipt);
            if (p) printReceipt(p);
        };
    });
    bindOrderControls($('#dailyGroups'));
}

function dayGroup(d) {
    const r = report(d);
    const open = expandedDays.has(d);
    const safeDay = esc(d);
    return `<article class="daily-group"><div class="daily-row"><button class="daily-toggle" data-day-toggle="${safeDay}" aria-expanded="${open}" aria-controls="day-${safeDay}"><span class="daily-chevron">${open ? '▾' : '▸'}</span><span><strong>${esc(dayLabel(d))}${d === dayKey(Date.now()) ? ' · Today' : ''}</strong><small>${r.orders.length} orders · ${r.paid.length} paid bills · ${cash(r.sales)} verified sales</small></span></button><button class="add daily-export" data-export-day="${safeDay}">↓ Excel (.xlsx)</button></div>${open ? `<div id="day-${safeDay}" class="daily-body"><div class="daily-summary"><span>Order value <b>${cash(r.orderValue)}</b></span><span>UPI verified <b>${cash(r.upi)}</b></span><span>Counter verified <b>${cash(r.counter)}</b></span></div><h3>Orders</h3><div class="order-list-v2">${ticketHTML(r.orders)}</div><h3>Payment records</h3>${r.payments.map(p => `<div class="payment-row"><div><b>${esc(tableName(p.table))} · ${cash(p.total)}</b><p class="muted">${esc(p.id)} · ${esc(p.method)} · ${esc(p.status)} · ${esc(dt(p.paidAt || p.createdAt))}</p></div>${p.status === 'Paid' ? `<button class="add" data-history-receipt="${esc(p.id)}">${p.invoice ? 'GST invoice' : 'Receipt'}</button>` : ''}</div>`).join('') || '<p class="muted">No payment records for this date.</p>'}</div>` : ''}</article>`;
}

// Minimal dependency-free Office Open XML workbook writer (UTF-8, stored ZIP).
// All user-supplied strings are inline text and formula-prefixed if starting with =,+,-,@,tab,CR.
const safeCell = v => typeof v === 'string' && /^[=+\-@\t\r]/.test(v) ? `'${v}` : v;
const xml = v => String(v ?? '').replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\uFFFE\uFFFF]/g, '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;' }[c]));
const xmlHead = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>';
const ns = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main';
const rel = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships';

function colName(n) {
    let s = '';
    for (n++; n; n = Math.floor((n - 1) / 26)) s = String.fromCharCode(65 + (n - 1) % 26) + s;
    return s;
}

function sheetXML(rows, widths, moneyCols = [], filter = true) {
    const last = colName(widths.length - 1);
    const data = rows.map((row, i) => `<row r="${i + 1}">${row.map((v, j) => {
        const ref = colName(j) + (i + 1);
        const style = i === 0 ? 1 : moneyCols.includes(j) && typeof v === 'number' ? 2 : 0;
        return typeof v === 'number' && Number.isFinite(v)
            ? `<c r="${ref}" s="${style}"><v>${v}</v></c>`
            : `<c r="${ref}" s="${style}" t="inlineStr"><is><t xml:space="preserve">${xml(i === 0 ? v : safeCell(v))}</t></is></c>`;
    }).join('')}</row>`).join('');
    return xmlHead + `<worksheet xmlns="${ns}"><dimension ref="A1:${last}${rows.length}"/><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><cols>${widths.map((w, i) => `<col min="${i + 1}" max="${i + 1}" width="${w}" customWidth="1"/>`).join('')}</cols><sheetData>${data}</sheetData>${filter && rows.length > 1 ? `<autoFilter ref="A1:${last}${rows.length}"/>` : ''}</worksheet>`;
}

function crc32(bytes) {
    let c = 0xffffffff;
    for (const b of bytes) {
        c ^= b;
        for (let j = 0; j < 8; j++) c = (c >>> 1) ^ ((c & 1) ? 0xedb88320 : 0);
    }
    return (c ^ 0xffffffff) >>> 0;
}

function zipStore(files) {
    const enc = new TextEncoder();
    const parts = [];
    const directory = [];
    let offset = 0;
    let dirSize = 0;
    const header = (n, fields) => {
        const a = new Uint8Array(n);
        const v = new DataView(a.buffer);
        for (const [at, value, size] of fields) size === 2 ? v.setUint16(at, value, true) : v.setUint32(at, value, true);
        return a;
    };
    for (const [name, content] of Object.entries(files)) {
        const k = enc.encode(name);
        const b = enc.encode(content);
        const crc = crc32(b);
        const len = b.length;
        const local = header(30, [[0, 0x04034b50, 4], [4, 20, 2], [6, 2048, 2], [12, 33, 2], [14, crc, 4], [18, len, 4], [22, len, 4], [26, k.length, 2]]);
        const central = header(46, [[0, 0x02014b50, 4], [4, 20, 2], [6, 20, 2], [8, 2048, 2], [14, 33, 2], [16, crc, 4], [20, len, 4], [24, len, 4], [28, k.length, 2], [42, offset, 4]]);
        parts.push(local, k, b);
        directory.push(central, k);
        offset += local.length + k.length + b.length;
        dirSize += central.length + k.length;
    }
    const count = Object.keys(files).length;
    return new Blob([...parts, ...directory, header(22, [[0, 0x06054b50, 4], [8, count, 2], [10, count, 2], [12, dirSize, 4], [16, offset, 4]])], { type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' });
}

function workbookForDay(d) {
    const r = report(d);
    const sheets = [
        ['Summary', [['Metric', 'Value'], ['Restaurant', state.restaurant.name], ['Report date (IST)', d], ['Orders', r.orders.length], ['Completed orders', r.orders.filter(o => o.status === 'Completed').length], ['Cancelled orders', r.orders.filter(o => o.status === 'Cancelled').length], ['Order value (excluding cancelled)', r.orderValue], ['Verified payments', r.paid.length], ['Verified UPI receipts', r.upi], ['Verified counter receipts', r.counter], ['Total verified receipts', r.sales], ['Basis', 'Orders by creation date; paid bills by verification date.'], ['Note', 'Invoice columns populated only for eligible new GST bills. Pending/rejected attempts are not sales.']], [42, 78], [], false],
        ['Orders', [['Order ID', 'Order time (IST)', 'Table', 'Customer', 'Status', 'Total INR', 'Notes'], ...r.orders.map(o => [o.id, dt(o.createdAt), tableName(o.table), o.customer, o.status, Number(o.total), o.notes])], [28, 27, 16, 26, 19, 17, 42], [5]],
        ['Order items', [['Order ID', 'Table', 'Dish', 'Category', 'Qty', 'Unit price INR', 'Line total INR', 'Order status'], ...r.orders.flatMap(o => (o.items || []).map(i => [o.id, tableName(o.table), i.name, i.category, Number(i.qty), Number(i.price), Math.round(i.qty * i.price * 100) / 100, o.status]))], [28, 16, 44, 24, 12, 18, 18, 19], [5, 6]],
        ['Payments', [['Bill ID', 'Table', 'Created (IST)', 'Verified (IST)', 'Method', 'Status', 'Bill amount INR', 'Verified receipts INR', 'Reference (if available)', 'Payee UPI', 'GST invoice no.', 'GST rate %', 'Taxable INR', 'CGST INR', 'SGST INR'], ...r.payments.map(p => [p.id, tableName(p.table), dt(p.createdAt), p.paidAt ? dt(p.paidAt) : '', p.method, p.status, Number(p.total), r.paid.includes(p) ? Number(p.total) : 0, p.reference || '', p.upi || '', p.invoice?.number || '', p.invoice?.rate ?? '', p.invoice?.taxable ?? '', p.invoice?.cgst ?? '', p.invoice?.sgst ?? ''])], [28, 16, 27, 27, 16, 24, 18, 22, 28, 32, 20, 16, 18, 18, 18], [6, 7, 11, 12, 13, 14]]
    ];
    const files = {
        '[Content_Types].xml': xmlHead + `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>${sheets.map((_, i) => `<Override PartName="/xl/worksheets/sheet${i + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`).join('')}</Types>`,
        '_rels/.rels': xmlHead + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="${rel}/officeDocument" Target="xl/workbook.xml"/></Relationships>`,
        'xl/workbook.xml': xmlHead + `<workbook xmlns="${ns}" xmlns:r="${rel}"><sheets>${sheets.map(([name], i) => `<sheet name="${xml(name)}" sheetId="${i + 1}" r:id="rId${i + 1}"/>`).join('')}</sheets></workbook>`,
        'xl/_rels/workbook.xml.rels': xmlHead + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">${sheets.map((_, i) => `<Relationship Id="rId${i + 1}" Type="${rel}/worksheet" Target="worksheets/sheet${i + 1}.xml"/>`).join('')}<Relationship Id="rId5" Type="${rel}/styles" Target="styles.xml"/></Relationships>`,
        'xl/styles.xml': xmlHead + `<styleSheet xmlns="${ns}"><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><color rgb="FFFFFFFF"/><sz val="11"/><name val="Calibri"/></font></fonts><fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF244638"/><bgColor indexed="64"/></patternFill></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/><xf numFmtId="4" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>`
    };
    sheets.forEach(([, rows, widths, money, filter], i) => {
        files[`xl/worksheets/sheet${i + 1}.xml`] = sheetXML(rows, widths, money, filter);
    });
    return zipStore(files);
}

async function downloadDay(d) {
    try {
        const next = await api('report-day?date=' + encodeURIComponent(d));
        const previous = state;
        let blob;
        try {
            state = next;
            blob = workbookForDay(d);
        } finally {
            state = previous;
        }
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'ASIAN-BISTRO-Bills-' + String(d).replace(/[^0-9-]/g, '') + '.xlsx';
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 30000);
        toast('Excel report downloaded');
    } catch (err) {
        alert('Unable to export: ' + err.message);
    }
}

unlockSound();
init().catch(() => login());
