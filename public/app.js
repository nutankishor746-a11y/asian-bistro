const $ = s => document.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const money = n => '₹' + Number(n || 0).toLocaleString('en-IN', { maximumFractionDigits: 2 });

const pageParams = new URLSearchParams(location.search);
const table = pageParams.get('table') ?? 'Takeaway';
// Fragment keeps QR credentials out of HTTP URL logs and referrers.
const qrKey = new URLSearchParams(location.hash.slice(1)).get('key') || '';
let qrValid = table === 'Takeaway' && !qrKey;
let qrMessage = 'Scan the original QR code at your table to start ordering.';
const qrProof = () => table==='Takeaway' ? {} : {qrKey};

const joinMetaKey = 'ab44-join-meta-' + table;
const activeFlagKey = 'ab44-active-' + table;

// Purge any legacy client-side auth tokens from localStorage
try {
    localStorage.removeItem('ab4-session-' + table);
    localStorage.removeItem('ab44-join-' + table);
} catch {}

try { sessionStorage.removeItem(joinMetaKey); } catch {}

let hasSession = false;
let pinGrant = false;
let csrfToken = '';
let menu = [];
let cart = [];
let active = 'All';
let bill = null;
let completedPayment = null;
let drawer = '';
let detailId = '';
let detailQty = 1;
let orderConfirmed = false;
let returnFocus = null;
let busy = false;
let requestId = '';
let snapshot = '';
let nextMenuAt = 0;
let gstInclusive = false;
let sessionEpoch = 0;
let refreshing = false;
let nextBillAt = 0;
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
    if (!r.ok) throw Object.assign(Error(d.error || 'Request failed'), { status: r.status, geoCode: d.geoCode, retryAfter: Number(r.headers.get('Retry-After') || 0) });
    return d;
}

function notice(t) {
    const e = $('#notice');
    e.textContent = t;
    e.hidden = false;
    clearTimeout(notice.timer);
    notice.timer = setTimeout(() => { e.hidden = true; }, 8000);
}

function resetSession() {
    completedPayment = null;
    clearTimeout(notice.timer);
    $('#notice').hidden = true;
    $('#notice').textContent = '';
    sessionEpoch++;
    billTag = ''; taggedBill = null; nextBillAt = 0;
    hasSession = false;
    pinGrant = false;
    csrfToken = '';
    bill = null;
    cart = [];
    requestId = '';
    drawer = '';
    try { sessionStorage.removeItem(activeFlagKey); } catch {}
    $('#drawer').classList.remove('open');
    document.body.classList.remove('ab-drawer-open');
    orderConfirmed = false;
    $('#drawerBody').innerHTML = '';
    joinView();
    render();
}

function applySession(d) {
    completedPayment = null;
    clearTimeout(notice.timer);
    $('#notice').hidden = true;
    $('#notice').textContent = '';
    sessionEpoch++;
    billTag = ''; taggedBill = null; nextBillAt = 0;
    hasSession = true;
    csrfToken = d.csrfToken || csrfToken;
    bill = d.bill;
    cart = [];
    requestId = '';
    drawer = '';
    try { sessionStorage.setItem(activeFlagKey, '1'); } catch {}
    $('#drawer').classList.remove('open');
    document.body.classList.remove('ab-drawer-open');
    orderConfirmed = false;
    $('#drawerBody').innerHTML = '';
    joinView();
    render();
}

// Never reuse a completed dining session on the customer screen.
function acceptBill(v, live = false) {
    if (v.csrfToken) csrfToken = v.csrfToken;
    if (v.status !== 'Closed') {
        completedPayment = null;
        hasSession = true;
        bill = v;
        try { sessionStorage.setItem(activeFlagKey, '1'); } catch {}
        return true;
    }
    const paid = v.payment?.status === 'Paid';
    const previous=completedPayment;
    resetSession();
    if (paid) {
        completedPayment={payment:v.payment,engagement:v.engagement||{},csrf:v.csrfToken||''};
        let dismissed=false;
        try{dismissed=sessionStorage.getItem('ab-thanks-'+table)===v.payment.id;}catch{}
        if(!dismissed&&previous?.payment.id!==v.payment.id)show('thanks');
        else notice('Payment confirmed. Your receipt is available under My bill.');
    }
    return false;
}

function joinView() {
    const e = $('#joinBox');
    if (!qrValid) {
        e.classList.remove('ab-joined');
        e.innerHTML = `<div class="ab-verify-head"><div><b>Table QR required</b><p class="muted">${esc(qrMessage)}${bill ? ' Your existing bill is still available.' : ''}</p></div></div>`;
        return;
    }
    if (bill) {
        e.classList.add('ab-joined');
        e.innerHTML = `<div class="join-row"><div class="ab-join-copy"><b><span class="ab-status-dot" aria-hidden="true">✓</span> ${esc(bill.status === 'Open' ? 'Table access verified' : 'Dining session ' + bill.status.toLowerCase())}</b><div class="muted">Current bill: ${money(bill.total)}</div></div><button class="add ab-leave" id="leave">Leave device session</button></div>`;
        $('#leave').onclick = async () => {
            if (busy) return;
            if (!confirm('Leave this device session? Location verification will be required to join again.')) return;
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
    e.classList.remove('ab-joined');
    e.innerHTML = `<div class="ab-verify-head"><span class="ab-location-mark" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M20 10c0 5-8 11-8 11S4 15 4 10a8 8 0 1 1 16 0Z"/><circle cx="12" cy="10" r="2.5"/></svg></span><div><b>Verify your location</b><p class="muted">Ordering is available only at the restaurant. Location is checked before ordering; guest coordinates are not saved.</p></div></div><div class="ab-join-actions"><button class="primary" id="join">Verify location &amp; start ordering</button><button class="add ab-secondary" id="joinPin">Use staff PIN</button></div><p class="ab-inline-status" id="joinStatus" role="status" hidden></p>`;
    $('#join').onclick = () => requestJoin(false);
    $('#joinPin').onclick = () => requestJoin(true);
}

function currentLocation() {
    return new Promise((resolve,reject)=>{
        if (!window.isSecureContext || !navigator.geolocation) return reject(Error('Location requires a trusted HTTPS connection. Ask staff for help.'));
        let samples=[], watcher, timer, finished=false;
        const finish = err => {
            if(finished)return;finished=true;clearTimeout(timer);
            if(watcher!==undefined)navigator.geolocation.clearWatch(watcher);
            const fresh=samples.filter(p=>Date.now()-p.timestamp<20000);
            fresh.sort((a,b)=>a.accuracy-b.accuracy || b.timestamp-a.timestamp);
            if(fresh.length && err?.code!==1)resolve(fresh[0]);else reject(Error('Location unavailable. Enable precise location, retry or ask staff for a PIN.'));
        };
        timer=setTimeout(()=>finish(),10000);
        try { watcher=navigator.geolocation.watchPosition(p=>{
            const c=p.coords;
            if(!Number.isFinite(c.latitude)||!Number.isFinite(c.longitude)||!Number.isFinite(c.accuracy)||c.accuracy<=0||!Number.isFinite(p.timestamp)||Date.now()-p.timestamp>20000)return;
            if(!samples.some(s=>s.timestamp===p.timestamp)) samples.push({latitude:c.latitude,longitude:c.longitude,accuracy:c.accuracy,timestamp:p.timestamp});
            if(samples.length>=3 || (samples.length>=2&&Math.min(...samples.map(s=>s.accuracy))<=15))finish();
        },e=>{if(e.code===1)finish(e);},{enableHighAccuracy:true,maximumAge:0,timeout:10000}); if(finished)navigator.geolocation.clearWatch(watcher); } catch(e) { finish(e); }
    });
}
// Retry only ambiguous/low-accuracy GPS failures; never override an outside result.
async function withLocation(send, status) {
    for(let attempt=0;attempt<2;attempt++){
        if(status)status.textContent=attempt?'GPS signal unclear. Retrying fresh location…':'Finding your best GPS reading…';
        try{return await send({location:await currentLocation()});}
        catch(e){if(attempt || !['accuracy','edge'].includes(e.geoCode))throw e;}
    }
}
function staffPin() {
    const pin=prompt('Enter the one-time six-digit PIN from restaurant staff.');
    if (!pin || !/^\d{6}$/.test(pin.trim())) throw Error('Enter a valid six-digit staff PIN.');
    return pin.trim();
}
async function requestJoin(usePin) {
    if (busy || hasSession || !qrValid) return;
    busy=true; sessionEpoch++;
    const btn=$('#join'), pinBtn=$('#joinPin'), status=$('#joinStatus');
    if(btn) { btn.disabled=true; btn.textContent=usePin?'Verifying access…':'Verifying location…'; }
    if(pinBtn) pinBtn.disabled=true;
    if(status) { status.hidden=false; status.classList.remove('ab-error'); status.textContent=usePin?'Enter your staff access code.':'Allow precise location access when asked by your browser.'; }
    try {
        const join=proof=>api('/api/join','POST',{table,...qrProof(),...proof});
        applySession(usePin ? await join({pin:staffPin()}) : await withLocation(join,status));
        pinGrant=usePin;
        // The verified access bar is the confirmation; avoid duplicating it in a toast.
    } catch(err) {
        if(status) { status.hidden=false; status.classList.add('ab-error'); status.textContent=err.message; }
        else notice(err.message);
    } finally {
        busy=false;
        if(btn) { btn.disabled=false; btn.textContent='Verify location & start ordering'; }
        if(pinBtn) pinBtn.disabled=false;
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
    const filterScroll = $('#filters').scrollLeft;
    $('#filters').innerHTML = cats.map(c => `<button class="filter ${c === active ? 'active' : ''}" data-cat="${esc(c)}">${esc(c)}</button>`).join('');
    $('#filters').scrollLeft = filterScroll;
    document.querySelectorAll('[data-cat]').forEach(b => { b.onclick = () => { active = b.dataset.cat; render(); }; });
    const q = $('#search').value.toLowerCase();
    const ds = menu.filter(d => (active === 'All' || d.category === active) && d.name.toLowerCase().includes(q));
    $('#menuGrid').innerHTML = ds.map(d => {
        const n = cart.find(x => x.id === d.id)?.qty || 0;
        const safeId = esc(d.id);
        return `<article class="dish dish-v4"><div class="dish-info"><span class="category-tag">${esc(d.category)}</span><h3><button type="button" class="ab-dish-title" data-detail="${safeId}">${esc(d.name)}</button></h3><span class="price">${money(d.price)}</span>${d.demo ? '<small class="demo-label">Sample photo</small>' : ''}</div><div class="dish-media">${image(d)}${!d.available ? '<span class="sold-out">Out of stock</span>' : n ? `<div class="stepper"><button aria-label="Remove one ${esc(d.name)}" data-id="${safeId}" data-d="-1">−</button><span>${n}</span><button aria-label="Add one ${esc(d.name)}" data-id="${safeId}" data-d="1">+</button></div>` : `<button class="add" aria-label="Add ${esc(d.name)}" data-id="${safeId}" data-d="1">ADD +</button>`}</div></article>`;
    }).join('') || '<div class="empty">No matching dishes.</div>';
    document.querySelectorAll('[data-d]').forEach(b => { b.onclick = () => change(b.dataset.id, +b.dataset.d); });
    document.querySelectorAll('[data-detail]').forEach(b=>{ b.onclick=()=>{ detailId=b.dataset.detail; detailQty=1; show('detail'); }; });
    $('#cartCount').textContent = cart.reduce((a, i) => a + i.qty, 0);
    $('#cartTotal').textContent = money(cart.reduce((a, i) => a + i.qty * i.price, 0));
    $('#sticky').hidden = !cart.length;
}

function change(id, d) {
    if (busy) return;
    if (!qrValid || !bill || bill.status !== 'Open') {
        notice(qrValid?'Verify your location to start ordering.':qrMessage);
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
    if (force) { nextMenuAt = 0; nextBillAt = 0; }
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
            if(drawer==='detail') detailView();
        }
        } catch (err) { if (err.status === 429) nextMenuAt = Date.now() + Math.max(15000, (err.retryAfter || 30)*1000); if (!menu.length) notice(err.message); }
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
    if(which==='bill'&&!bill&&completedPayment)which='thanks';
    if (!drawer) returnFocus=document.activeElement;
    drawer = which;
    $('#drawer').classList.add('open');
    document.body.classList.add('ab-drawer-open');
    $('#drawerTitle').textContent = which === 'cart' ? 'Your order' : which === 'detail' ? 'Dish details' : which==='thanks'?'Payment complete':'Your table bill';
    if(which==='cart') cartView(); else if(which==='detail') detailView(); else if(which==='thanks') thanksView(); else billView();
    $('.cart').scrollTop=0;
    $('#close').focus({preventScroll:true});
    if (which === 'bill') refresh(true).catch(() => {});
}

function closeDrawer() {
    if(busy) return;
    if(drawer==='thanks'&&completedPayment)try{sessionStorage.setItem('ab-thanks-'+table,completedPayment.payment.id);}catch{}
    $('#drawer').classList.remove('open');
    document.body.classList.remove('ab-drawer-open');
    drawer=''; orderConfirmed=false;
    if(returnFocus?.isConnected) returnFocus.focus({preventScroll:true});
    else $('#openBill').focus({preventScroll:true});
    returnFocus=null;
}
function detailView() {
    const e=$('#drawerBody'), item=menu.find(d=>d.id===detailId);
    if(!item) { e.innerHTML='<p class="muted">This dish is no longer available.</p>'; return; }
    const already=cart.find(x=>x.id===item.id)?.qty || 0;
    const limit=Math.max(0,30-already);
    detailQty=Math.min(Math.max(1,detailQty),Math.max(1,limit));
    e.innerHTML=`<div class="ab-detail">${image(item)}<span class="category-tag">${esc(item.category)}</span><h3>${esc(item.name)}</h3><div class="price">${money(item.price)}</div>${item.demo?'<p class="muted">Sample photo</p>':''}${item.description?`<p>${esc(item.description)}</p>`:''}<div class="ab-detail-qty"><b>Quantity</b><div class="stepper"><button id="detailMinus" aria-label="Decrease quantity" ${detailQty<=1?'disabled':''}>−</button><span>${detailQty}</span><button id="detailPlus" aria-label="Increase quantity" ${detailQty>=limit?'disabled':''}>+</button></div></div><button class="primary full" id="detailAdd" ${!item.available||!limit?'disabled':''}>${!item.available?'Out of stock':!limit?'Maximum quantity reached':qrValid&&bill?.status==='Open'?'Add to order · '+money(item.price*detailQty):'Verify location to order'}</button></div>`;
    $('#detailMinus').onclick=()=>{ detailQty--; detailView(); };
    $('#detailPlus').onclick=()=>{ detailQty++; detailView(); };
    $('#detailAdd').onclick=()=>{
        if(busy) return;
        if(!qrValid||bill?.status!=='Open') { closeDrawer(); notice(qrValid?'Verify your location to start ordering.':qrMessage); $('#joinBox').scrollIntoView({behavior:'smooth'}); return; }
        const live=menu.find(d=>d.id===detailId);
        if(!live?.available || live.price!==item.price) { detailView(); return; }
        const existing=cart.find(x=>x.id===detailId);
        if(existing) existing.qty=Math.min(30,existing.qty+detailQty); else cart.push({...live,qty:detailQty});
        requestId=''; render(); closeDrawer();
    };
}
function cartView() {
    const e = $('#drawerBody');
    const oldName = $('#name')?.value || '';
    const oldNotes = $('#notes')?.value || '';
    e.innerHTML = cart.map(i => `<div class="cart-line"><div class="ab-cart-item"><b>${esc(i.name)}</b><div class="muted">${money(i.price)} each</div><strong class="ab-line-price">${money(i.price*i.qty)}</strong></div><div class="qty"><button aria-label="Remove one ${esc(i.name)}" data-c="${esc(i.id)}" data-delta="-1">−</button><span>${Number(i.qty)}</span><button aria-label="Add one ${esc(i.name)}" data-c="${esc(i.id)}" data-delta="1">+</button></div></div>`).join('')
        + `<div class="cart-total">Total <span>${money(cart.reduce((a, i) => a + i.qty * i.price, 0))}</span></div><div class="field"><label for="name">Name (optional)</label><input id="name" autocomplete="given-name" value="${esc(oldName)}"></div><div class="field"><label for="notes">Special instructions</label><textarea id="notes" rows="2">${esc(oldNotes)}</textarea></div><div class="ab-checkout-actions"><button class="primary full" id="place" ${busy || !cart.length ? 'disabled' : ''}>Place order</button><button class="add full ab-secondary" id="placePin" ${busy || !cart.length ? 'disabled' : ''}>Use staff PIN</button><p class="ab-inline-status" id="orderStatus" role="status" hidden></p><p class="muted">Location is checked before ordering. Payment after all dishes are served.</p></div>`;
    e.querySelectorAll('[data-c]').forEach(b => { b.onclick = () => change(b.dataset.c, +b.dataset.delta); });
    const submitOrder = async (usePin) => {
        if (busy || !qrValid) return;
        busy = true;
        sessionEpoch++;
        const name = $('#name').value;
        const notes = $('#notes').value;
        requestId ||= (globalThis.crypto?.randomUUID?.() || (Date.now() + '-' + Math.random().toString(36).slice(2, 10)));
        $('#place').disabled = true;
        $('#placePin').disabled = true;
        $('#place').textContent = usePin?'Submitting order…':'Verifying & placing order…';
        $('#orderStatus').hidden=false;
        $('#orderStatus').textContent='Please keep this screen open.';
        try {
            const submit=proof=>api('/api/orders', 'POST', {
                table, ...qrProof(), ...proof,
                requestId,
                customer: name,
                notes,
                items: cart.map(({ id, price, qty }) => ({ id, price, qty }))
            });
            if(usePin)await submit({pin:staffPin()});else if(pinGrant)await submit({});else await withLocation(submit,$('#orderStatus'));
            pinGrant = false;
            cart = [];
            requestId = '';
            if (acceptBill(await api('/api/bill?table=' + encodeURIComponent(table)), true)) {
                joinView();
                render();
                orderConfirmed=true;
                show('bill');
                notice('Order sent to kitchen!');
            }
        } catch (err) {
            if (err.status === 403) pinGrant = false;
            busy=false;
            if(drawer==='cart') {
                cartView();
                const status=$('#orderStatus'); status.hidden=false; status.classList.add('ab-error'); status.textContent=err.message;
            } else notice(err.message);
        } finally {
            busy = false;
            if (drawer === 'cart' && $('#place').disabled && cart.length) cartView();
        }
    };
    $('#place').onclick=()=>submitOrder(false);
    $('#placePin').onclick=()=>submitOrder(true);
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

function orderProgress(status) {
    const levels=['New','Accepted','Preparing','Ready','Completed'];
    const labels=['Order placed','Accepted','Preparing','Ready to serve','Completed'];
    if(status==='Cancelled') return '<div class="ab-order-cancelled">Cancelled</div>';
    const at=levels.indexOf(status);
    if(at<0) return '';
    return `<ol class="ab-order-progress" aria-label="Order progress">${labels.map((label,i)=>`<li class="${i<at?'done':i===at?'current':'waiting'}" ${i===at?'aria-current="step"':''}><span aria-hidden="true">${i<at?'✓':i===at?'●':'○'}</span>${label}</li>`).join('')}</ol>`;
}
function billView() {
    const e = $('#drawerBody');
    if (!bill) {
        e.innerHTML = '<p>Join a table first.</p>';
        return;
    }
    const p = bill.payment;
    e.innerHTML = (orderConfirmed?'<div class="ab-order-confirm" role="status"><span aria-hidden="true">✓</span><div><b>Order placed!</b><p>Your order has been sent to the kitchen.</p></div></div>':'') + `<p class="muted ab-bill-meta">${esc($('#tableLabel').textContent)} · ${esc(bill.status)}</p>`
        + bill.orders.map(o => `<div class="bill-order"><div class="ab-order-heading"><b>${esc(o.id)}</b> <span class="muted ab-order-state">${esc(o.status)}</span></div>${orderProgress(o.status)}${o.items.map(i => `<div class="cart-line"><span>${Number(i.qty)} × ${esc(i.name)}</span><b>${money(i.price * i.qty)}</b></div>`).join('')}<b>${money(o.total)}</b></div>`).join('')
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

function thanksView() {
    const e=$('#drawerBody'),done=completedPayment;
    if(!done||done.payment.status!=='Paid'){e.textContent='No verified payment.';return;}
    const p=done.payment,g=done.engagement;
    // Only trusted HTTPS URLs supplied by the server are rendered. External links are optional.
    function social(channel,url,title,copy,label){
        if(!url)return '';
        return `<section class="ab-eng-social"><div class="ab-eng-copy"><b>${title}</b><p>${copy}</p></div>${channel==='google'?'<div class="ab-eng-prompts"><p>Not sure what to write? You could mention:</p><ul aria-label="Review topic suggestions"><li>Food &amp; taste</li><li>Service &amp; staff</li><li>Ambience</li><li>Cleanliness</li><li>Value for money</li><li>Waiting time</li></ul><p>Share what you liked or what could be better.</p></div>':''}<a class="ab-eng-link ab-eng-${channel}" data-engagement="${channel}" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${label} <span aria-hidden="true">↗</span></a></section>`;
    }
    e.innerHTML=`<div class="ab-engagement"><header class="ab-eng-paid"><span class="ab-eng-check" aria-hidden="true">✓</span><p class="ab-eng-kicker">${esc(p.restaurant||'ASIAN BISTRO')}</p><h3>Payment successful!</h3><strong>${money(p.total)}</strong><p>Payment verified · ${esc(p.table==='Takeaway'?'Takeaway':'Table '+String(p.table).padStart(2,'0'))}</p></header><div class="ab-eng-thanks"><h3>Thank you for dining with us!</h3><p>We hope you enjoyed your experience.</p></div>${social('google',g.googleUrl,'Share your experience','Your honest feedback matters to us.','Review us on Google')}${social('instagram',g.instagramUrl,'Stay connected','Discover new dishes, offers and updates.','Follow us on Instagram')}<button class="primary full ab-eng-receipt" id="engReceipt">View / Download receipt</button><button class="add ab-eng-done" id="engDone">Done · Back to menu</button></div>`;
    $('#engReceipt').onclick=()=>receipt(p);
    $('#engDone').onclick=closeDrawer;
    e.querySelectorAll('[data-engagement]').forEach(a=>a.addEventListener('click',()=>{
        // Keepalive is best effort; never delay external navigation or require feedback.
        fetch('/api/engagement/click',{method:'POST',credentials:'same-origin',keepalive:true,headers:{'Content-Type':'application/json','X-CSRF-Token':done.csrf,'X-Table':table},body:JSON.stringify({table,paymentId:p.id,channel:a.dataset.engagement})}).catch(()=>{});
    }));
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
$('#close').onclick = closeDrawer;
document.addEventListener('keydown', e=>{ if(e.key==='Escape' && drawer) closeDrawer(); });
$('#drawer').onclick = e => { if (e.target.id === 'drawer') $('#close').click(); };

(async () => {
    busy = true;
    const hadSessionFlag = (() => { try { return sessionStorage.getItem(activeFlagKey) === '1'; } catch { return false; } })();
    try {
        if(table !== 'Takeaway' && /^[1-9]\d{0,2}$/.test(table) && /^[a-f0-9]{48}$/.test(qrKey)){
            try {await api('/api/table/verify','POST',{table,qrKey});qrValid=true;}
            catch(e){qrMessage=e.message;}
        }
        // A legacy bare link can still access an already-authenticated bill, never new orders.
        try {
            if(qrValid || (!qrKey && /^[1-9]\d{0,2}$/.test(table)))acceptBill(await api('/api/bill?table=' + encodeURIComponent(table)));
        } catch (err) {
            if ([401, 410].includes(err.status)) {
                resetSession();
                if (hadSessionFlag) notice(err.message);
            } else {
                notice('Unable to load saved session. Refresh to retry.');
            }
        }
        joinView();
    } finally {
        busy = false;
    }
    await refresh();
})().catch(err => notice(err.message));

setInterval(() => refresh().catch(() => {}), 3000);
document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(true).catch(() => {}); });
window.addEventListener('online', () => refresh(true).catch(() => {}));
window.addEventListener('pageshow', e => { if (e.persisted) refresh(true).catch(() => {}); });
