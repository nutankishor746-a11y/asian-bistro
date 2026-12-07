const $ = s => document.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const money = n => '₹' + Number(n || 0).toLocaleString('en-IN', { maximumFractionDigits: 2 });

let table = new URLSearchParams(location.search).get('table') || 'Takeaway';
if (!/^[1-9]\d{0,2}$/.test(table)) table = 'Takeaway';

const joinMetaKey = 'ab44-join-meta-' + table;
const activeFlagKey = 'ab44-active-' + table;

// Purge any legacy client-side auth tokens from localStorage
try {
    localStorage.removeItem('ab4-session-' + table);
    localStorage.removeItem('ab44-join-' + table);
} catch {}

let pendingJoin = null;
try {
    pendingJoin = JSON.parse(sessionStorage.getItem(joinMetaKey) || 'null');
} catch {}

let hasSession = false;
let csrfToken = '';
let menu = [];
let cart = [];
let active = 'All';
let bill = null;
let drawer = '';
let busy = false;
let requestId = '';
let snapshot = '';
let nextMenuAt = 0;
let gstInclusive = false;
let sessionEpoch = 0;
let refreshing = false;
let nextBillAt = 0;
let nextJoinAt = 0;
let billTag = '';
let taggedBill = null;
let refreshAgain = false;

$('#tableLabel').textContent = table === 'Takeaway' ? table : 'Table ' + table.padStart(2, '0');

document.addEventListener('error', e => {
    const img = e.target;
    if (img && img.tagName === 'IMG' && img.dataset.fallback === 'hide') {
        img.style.display = 'none';
    }
}, true);

async function api(url, method = 'GET', data) {
    const headers = { 'Content-Type': 'application/json', 'X-Table': table };
    if (method !== 'GET') { billTag = ''; taggedBill = null; }
    if (method !== 'GET' && csrfToken) {
        headers['X-CSRF-Token'] = csrfToken;
    }
    const conditionalBill = method === 'GET' && url.startsWith('/api/bill?');
    const epoch = sessionEpoch;
    if (conditionalBill && billTag && taggedBill && bill) headers['If-None-Match'] = billTag;
    const r = await fetch(url, {
        method,
        credentials: 'same-origin',
        headers,
        ...(method !== 'GET' ? { body: JSON.stringify(data || {}) } : {})
    });
    if (conditionalBill && r.status === 304 && epoch === sessionEpoch && taggedBill) return taggedBill;
    const d = await r.json();
    if (conditionalBill && epoch === sessionEpoch && r.ok) { billTag = r.headers.get('ETag') || ''; taggedBill = d; }
    if (!r.ok) throw Object.assign(Error(d.error || 'Request failed'), { status: r.status, retryAfter: Number(r.headers.get('Retry-After') || 0) });
    return d;
}

function notice(t) {
    const e = $('#notice');
    e.textContent = t;
    e.hidden = false;
    clearTimeout(notice.timer);
    notice.timer = setTimeout(() => { e.hidden = true; }, 8000);
}

function clearJoin() {
    pendingJoin = null;
    try { sessionStorage.removeItem(joinMetaKey); } catch {}
}

function resetSession() {
    clearJoin();
    clearTimeout(notice.timer);
    $('#notice').hidden = true;
    $('#notice').textContent = '';
    sessionEpoch++;
    billTag = ''; taggedBill = null; nextBillAt = 0; nextJoinAt = 0;
    hasSession = false;
    csrfToken = '';
    bill = null;
    cart = [];
    requestId = '';
    drawer = '';
    try { sessionStorage.removeItem(activeFlagKey); } catch {}
    $('#drawer').classList.remove('open');
    $('#drawerBody').innerHTML = '';
    joinView();
    render();
}

function applySession(d) {
    clearJoin();
    clearTimeout(notice.timer);
    $('#notice').hidden = true;
    $('#notice').textContent = '';
    sessionEpoch++;
    billTag = ''; taggedBill = null; nextBillAt = 0; nextJoinAt = 0;
    hasSession = true;
    csrfToken = d.csrfToken || csrfToken;
    bill = d.bill;
    cart = [];
    requestId = '';
    drawer = '';
    try { sessionStorage.setItem(activeFlagKey, '1'); } catch {}
    $('#drawer').classList.remove('open');
    $('#drawerBody').innerHTML = '';
    joinView();
    render();
}

// Never reuse a completed dining session on the customer screen.
function acceptBill(v, live = false) {
    if (v.csrfToken) csrfToken = v.csrfToken;
    if (v.status !== 'Closed') {
        hasSession = true;
        bill = v;
        try { sessionStorage.setItem(activeFlagKey, '1'); } catch {}
        return true;
    }
    const paid = live && bill?.id === v.id && bill.status === 'Billing' && v.payment?.status === 'Paid';
    const offerReceipt = paid && drawer === 'bill';
    const p = v.payment;
    resetSession();
    if (paid) {
        notice('Payment confirmed. Thank you for dining with us!');
        if (offerReceipt) {
            const e = $('#notice');
            e.textContent = 'Payment confirmed. Thank you! ';
            const btn = document.createElement('button');
            btn.className = 'add';
            btn.id = 'paidReceipt';
            btn.textContent = 'Save receipt';
            btn.onclick = () => receipt(p);
            e.appendChild(btn);
            e.hidden = false;
        }
    }
    return false;
}

function joinView() {
    const e = $('#joinBox');
    if (bill) {
        e.innerHTML = `<div class="join-row"><div><b>${esc('Dining session ' + bill.status.toLowerCase())}</b><div class="muted">Current bill: ${money(bill.total)}</div></div><button class="add" id="leave">Leave device session</button></div>`;
        $('#leave').onclick = async () => {
            if (busy) return;
            if (!confirm('Leave this device session? Staff approval will be required to join again.')) return;
            busy = true;
            try {
                await api('/api/session/leave', 'POST', { table });
            } catch {}
            finally {
                busy = false;
                resetSession();
            }
        };
        return;
    }
    if (pendingJoin) {
        e.innerHTML = '<b>Waiting for staff approval</b><p class="muted">Your request has been sent. You can browse the menu while waiting.</p><button class="add" id="cancelJoin">Cancel request</button>';
        $('#cancelJoin').onclick = async () => {
            if (busy) return;
            busy = true;
            sessionEpoch++;
            try {
                await api('/api/join/cancel', 'POST', { table });
                clearJoin();
                joinView();
            } catch (err) {
                notice(err.message);
                if (err.status === 410) {
                    clearJoin();
                    joinView();
                }
            } finally {
                busy = false;
            }
        };
        return;
    }
    e.innerHTML = `<b>${table === 'Takeaway' ? 'Start a takeaway order' : 'Join your table'}</b><p class="muted">${table === 'Takeaway' ? 'Browse and order directly.' : 'Request one-time staff approval to order. No dining code needed.'}</p><button class="primary" id="join">${table === 'Takeaway' ? 'Start order' : 'Request to join'}</button>`;
    $('#join').onclick = requestJoin;
}

async function requestJoin() {
    if (busy || hasSession || pendingJoin) return;
    busy = true;
    sessionEpoch++;
    const btn = $('#join');
    if (btn) btn.disabled = true;
    try {
        if (table === 'Takeaway') {
            applySession(await api('/api/join', 'POST', { table }));
            return;
        }
        pendingJoin = await api('/api/join/request', 'POST', { table });
        try { sessionStorage.setItem(joinMetaKey, JSON.stringify(pendingJoin)); } catch {}
        joinView();
    } catch (err) {
        notice(err.message);
    } finally {
        busy = false;
        if (btn) btn.disabled = false;
    }
}

async function pollJoin() {
    if (!pendingJoin || busy || hasSession) return;
    const j = pendingJoin;
    const epoch = sessionEpoch;
    try {
        const d = await api('/api/join/status', 'POST', { table });
        if (epoch !== sessionEpoch || pendingJoin !== j || busy) return;
        if (d.status === 'Approved') {
            applySession(d);
            notice('Table approved. You can now order!');
        } else if (d.status !== 'Pending') {
            clearJoin();
            joinView();
            notice(d.status === 'Rejected' ? 'Request declined. Please ask staff.' : 'Request expired. Request to join again.');
        }
    } catch (err) {
        if (epoch === sessionEpoch && pendingJoin === j && err.status === 410) {
            clearJoin();
            joinView();
            if (!j.recovered) notice(err.message);
        }
    }
}

function image(d) {
    return d.image
        ? `<div class="dish-photo"><img src="${esc(d.image)}" alt="${esc(d.demo ? 'Illustrative food photo' : d.name)}" loading="lazy" data-fallback="hide"></div>`
        : '<div class="dish-photo no-photo">AB</div>';
}

function render() {
    const cats = ['All', ...new Set(menu.map(d => d.category))];
    if (!cats.includes(active)) active = 'All';
    $('#filters').innerHTML = cats.map(c => `<button class="filter ${c === active ? 'active' : ''}" data-cat="${esc(c)}">${esc(c)}</button>`).join('');
    document.querySelectorAll('[data-cat]').forEach(b => { b.onclick = () => { active = b.dataset.cat; render(); }; });
    const q = $('#search').value.toLowerCase();
    const ds = menu.filter(d => (active === 'All' || d.category === active) && d.name.toLowerCase().includes(q));
    $('#menuGrid').innerHTML = ds.map(d => {
        const n = cart.find(x => x.id === d.id)?.qty || 0;
        const safeId = esc(d.id);
        return `<article class="dish dish-v4"><div class="dish-info"><span class="category-tag">${esc(d.category)}</span><h3>${esc(d.name)}</h3><span class="price">${money(d.price)}</span>${d.demo ? '<small class="demo-label">Sample photo</small>' : ''}</div><div class="dish-media">${image(d)}${!d.available ? '<span class="sold-out">Out of stock</span>' : n ? `<div class="stepper"><button data-id="${safeId}" data-d="-1">−</button><span>${n}</span><button data-id="${safeId}" data-d="1">+</button></div>` : `<button class="add" data-id="${safeId}" data-d="1">ADD +</button>`}</div></article>`;
    }).join('') || '<div class="empty">No matching dishes.</div>';
    document.querySelectorAll('[data-d]').forEach(b => { b.onclick = () => change(b.dataset.id, +b.dataset.d); });
    $('#cartCount').textContent = cart.reduce((a, i) => a + i.qty, 0);
    $('#cartTotal').textContent = money(cart.reduce((a, i) => a + i.qty * i.price, 0));
    $('#sticky').hidden = !cart.length;
}

function change(id, d) {
    if (busy) return;
    if (!bill || bill.status !== 'Open') {
        notice('Join an open dining session first.');
        $('#joinBox').scrollIntoView({ behavior: 'smooth' });
        return;
    }
    const x = cart.find(i => i.id === id);
    const item = menu.find(i => i.id === id);
    if (!item?.available) return;
    if (x) x.qty = Math.min(30, x.qty + d);
    else if (d > 0) cart.push({ ...item, qty: 1 });
    cart = cart.filter(i => i.qty > 0);
    requestId = '';
    render();
    if (drawer === 'cart') cartView();
}

async function refresh(force = false) {
    if (force) { nextMenuAt = 0; nextBillAt = 0; nextJoinAt = 0; }
    if (refreshing) { if (force) refreshAgain = true; return; }
    refreshing = true;
    try {
        if (Date.now() >= nextMenuAt) {
        nextMenuAt = Date.now() + (document.hidden ? 60000 : 15000) + Math.random() * 3000;
        try {
        const d = await api('/api/menu');
        const snap = JSON.stringify(d);
        if (snap !== snapshot) {
            snapshot = snap;
            menu = d.items;
            gstInclusive = Boolean(d.gstInclusive);
            const msg = $('#gstNotice'); if (msg) msg.hidden = !gstInclusive;
            $('#brand').textContent = d.restaurant.name;
            $('#tagline').textContent = d.restaurant.tagline;
            $('#phone').textContent = d.restaurant.phone;
            const n = cart.length;
            cart = cart.filter(i => menu.some(x => x.id === i.id && x.available && x.price === i.price && x.name === i.name));
            if (n !== cart.length) {
                requestId = '';
                notice('Menu changed. Unavailable or repriced items were removed.');
                if (drawer === 'cart') cartView();
            }
            render();
        }
        } catch (err) { if (err.status === 429) nextMenuAt = Date.now() + Math.max(15000, (err.retryAfter || 30)*1000); if (!menu.length) notice(err.message); }
        }
        if (pendingJoin && !hasSession && !busy && Date.now() >= nextJoinAt) {
            nextJoinAt = Date.now() + (document.hidden ? 15000 : 3000);
            await pollJoin();
        }
        if (hasSession && !busy && Date.now() >= nextBillAt) {
            nextBillAt = Date.now() + (document.hidden ? 30000 : (drawer === 'bill' || bill?.status === 'Billing' ? 3000 : 15000));
            const epoch = sessionEpoch;
            try {
                const v = await api('/api/bill?table=' + encodeURIComponent(table));
                if (epoch !== sessionEpoch || !hasSession || busy) return;
                const changed = JSON.stringify(v) !== JSON.stringify(bill);
                if (!acceptBill(v, true)) return;
                if (changed) {
                    joinView();
                    if (drawer === 'bill') billView();
                }
            } catch (err) {
                if (epoch === sessionEpoch && hasSession && !busy && [401, 410].includes(err.status)) {
                    resetSession();
                    notice(err.message);
                }
            }
        }
    } finally {
        refreshing = false;
        if (refreshAgain) { refreshAgain = false; refresh(true).catch(() => {}); }
    }
}

function show(which) {
    drawer = which;
    $('#drawer').classList.add('open');
    $('#drawerTitle').textContent = which === 'cart' ? 'Your order' : 'Your table bill';
    which === 'cart' ? cartView() : billView();
    if (which === 'bill') refresh(true).catch(() => {});
}

function cartView() {
    const e = $('#drawerBody');
    const oldName = $('#name')?.value || '';
    const oldNotes = $('#notes')?.value || '';
    e.innerHTML = cart.map(i => `<div class="cart-line"><div><b>${esc(i.name)}</b><div class="muted">${money(i.price)} each</div></div><div class="qty"><button data-c="${esc(i.id)}" data-delta="-1">−</button>${Number(i.qty)}<button data-c="${esc(i.id)}" data-delta="1">+</button></div></div>`).join('')
        + `<div class="cart-total">Total <span>${money(cart.reduce((a, i) => a + i.qty * i.price, 0))}</span></div><div class="field"><label>Name (optional)</label><input id="name" value="${esc(oldName)}"></div><div class="field"><label>Special instructions</label><textarea id="notes">${esc(oldNotes)}</textarea></div><button class="primary full" id="place" ${busy || !cart.length ? 'disabled' : ''}>Place order</button><p class="muted">Payment after all dishes are served.</p>`;
    e.querySelectorAll('[data-c]').forEach(b => { b.onclick = () => change(b.dataset.c, +b.dataset.delta); });
    $('#place').onclick = async () => {
        if (busy) return;
        busy = true;
        sessionEpoch++;
        const name = $('#name').value;
        const notes = $('#notes').value;
        requestId ||= (globalThis.crypto?.randomUUID?.() || (Date.now() + '-' + Math.random().toString(36).slice(2, 10)));
        $('#place').disabled = true;
        try {
            await api('/api/orders', 'POST', {
                table,
                requestId,
                customer: name,
                notes,
                items: cart.map(({ id, price, qty }) => ({ id, price, qty }))
            });
            cart = [];
            requestId = '';
            if (acceptBill(await api('/api/bill?table=' + encodeURIComponent(table)), true)) {
                joinView();
                render();
                show('bill');
                notice('Order sent to kitchen!');
            }
        } catch (err) {
            alert(err.message);
        } finally {
            busy = false;
            if (drawer === 'cart') cartView();
        }
    };
}

// App-specific UPI links: keep the original payee, amount and bill reference.
function upiAppLinks(upi, ua = navigator.userAgent) {
    const android = /Android/i.test(ua);
    const ios = /iPhone|iPad|iPod/i.test(ua) || (!android && /Macintosh/i.test(ua) && (navigator.maxTouchPoints || 0) > 1);
    if (!android && !ios) return '';
    const query = upi.slice('upi://pay?'.length);
    const apps = [
        ['Google Pay', 'gpay', 'com.google.android.apps.nbu.paisa.user'],
        ['PhonePe', 'phonepe', 'com.phonepe.app'],
        ['Paytm', 'paytmmp', 'net.one97.paytm'],
        ['BHIM', 'bhim', 'in.org.npci.upiapp']
    ];
    const link = (label, href) => `<a class="primary full pay-link" href="${esc(href)}">${esc(label)}</a>`;
    return '<h3>Choose UPI app</h3>'
        + (android ? link('Pay by any UPI app', upi) : '')
        + apps.map(([label, scheme, pkg]) => link(label, android
            ? `intent://pay?${query}#Intent;scheme=upi;package=${pkg};end`
            : `${scheme}://upi/pay?${query}`)).join('')
        + '<p class="muted">Choose an app installed on your phone. If it does not open, use another app, scan the QR from another device, or manually enter the UPI ID and exact amount in your UPI app.</p>';
}

function billView() {
    const e = $('#drawerBody');
    if (!bill) {
        e.innerHTML = '<p>Join a table first.</p>';
        return;
    }
    const p = bill.payment;
    e.innerHTML = `<p class="muted">${esc($('#tableLabel').textContent)} · ${esc(bill.status)}</p>`
        + bill.orders.map(o => `<div class="bill-order"><b>${esc(o.id)}</b> <span class="muted">${esc(o.status)}</span>${o.items.map(i => `<div class="cart-line"><span>${Number(i.qty)} × ${esc(i.name)}</span><b>${money(i.price * i.qty)}</b></div>`).join('')}<b>${money(o.total)}</b></div>`).join('')
        + `<div class="cart-total">Total <span>${money(bill.total)}</span></div>` + ((p?.gst || (bill.status === 'Open' && bill.settings.gstInclusive)) ? '<p class="muted">Prices include GST. Ask staff for a business/GSTIN invoice before paying.</p>' : '');
    if (bill.status === 'Open') {
        if (p?.status === 'Rejected') {
            e.innerHTML += '<p class="notice">Previous payment rejected. Check with staff before paying again.</p>';
        }
        if (bill.total > 0) {
            e.innerHTML += `<p class="muted">Bill can be requested once all orders are completed.</p>${bill.settings.upiEnabled ? '<button class="primary full" data-method="UPI">Request bill · UPI</button>' : ''}${bill.settings.counterEnabled ? '<button class="primary full secondary-btn" data-method="Counter">Pay at counter</button>' : ''}`;
            e.querySelectorAll('[data-method]').forEach(b => {
                b.onclick = () => action('/api/bill/request', { table, method: b.dataset.method });
            });
        }
    } else if (p) {
        e.innerHTML += `<div class="notice"><b>${esc(p.status)}</b> · ${esc(p.method)}<br>${esc(p.id)}</div>`;
        if (p.status === 'Awaiting payment') {
            const upi = 'upi://pay?' + new URLSearchParams({
                pa: p.upi,
                pn: p.payee,
                am: Number(p.total).toFixed(2),
                cu: 'INR',
                tn: p.id,
                tr: p.id
            }).toString();
            const qrSrc = `/api/bill/qr?table=${encodeURIComponent(table)}&bill=${encodeURIComponent(p.id)}`;
            e.innerHTML += `<div class="pay-qr"><img alt="Payment QR" src="${esc(qrSrc)}"><b>${esc(p.upi)}</b><span>${money(p.total)}</span></div>${upiAppLinks(upi)}<div class="notice"><b>After payment, no further action is needed.</b><p>Check the payee and amount in your UPI app. Pay only once. Staff will confirm receipt of funds; this bill updates automatically. If you have paid, please wait or ask staff.</p></div>`;
        }
        if (p.status === 'Pending verification') {
            e.innerHTML += '<p>Waiting for restaurant staff to verify payment.</p>';
        }
        if (p.status === 'Paid') {
            e.innerHTML += '<button class="primary full" id="receipt">Print / Save receipt PDF</button>';
            $('#receipt').onclick = () => receipt(p);
        }
    }
}

async function action(url, data) {
    if (busy) return;
    busy = true;
    sessionEpoch++;
    try {
        if (acceptBill(await api(url, 'POST', data), true)) {
            joinView();
            billView();
        }
    } catch (err) {
        alert(err.message);
    } finally {
        busy = false;
    }
}

function receipt(p) {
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
    const contact = (document.querySelector('#brand')?.textContent === restaurant ? document.querySelector('#phone')?.textContent : '');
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
    field('Customer', p.customer);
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


$('#search').oninput = render;
$('#openCart').onclick = () => show('cart');
$('#openBill').onclick = () => show('bill');
$('#close').onclick = () => { $('#drawer').classList.remove('open'); drawer = ''; };
$('#drawer').onclick = e => { if (e.target.id === 'drawer') $('#close').click(); };

(async () => {
    busy = true;
    const hadSessionFlag = (() => { try { return sessionStorage.getItem(activeFlagKey) === '1'; } catch { return false; } })();
    try {
        try {
            acceptBill(await api('/api/bill?table=' + encodeURIComponent(table)));
        } catch (err) {
            if ([401, 410].includes(err.status)) {
                if (pendingJoin && err.status === 401) {
                    // A pending approval has no guest cookie yet. Keep its metadata.
                    hasSession = false; csrfToken = ''; bill = null;
                } else {
                    resetSession();
                    if (hadSessionFlag) notice(err.message);
                }
            } else {
                notice('Unable to load saved session. Refresh to retry.');
            }
        }
        joinView();
    } finally {
        busy = false;
    }
    if (!hasSession && !pendingJoin && table !== 'Takeaway') {
        // Recover a pending approval after browser/tab reopen from its HttpOnly cookie.
        pendingJoin = { recovered: true };
        await pollJoin();
        joinView();
    }
    await refresh();
})().catch(err => notice(err.message));

setInterval(() => refresh().catch(() => {}), 3000);
document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(true).catch(() => {}); });
window.addEventListener('online', () => refresh(true).catch(() => {}));
window.addEventListener('pageshow', e => { if (e.persisted) refresh(true).catch(() => {}); });
