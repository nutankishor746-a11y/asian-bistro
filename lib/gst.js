'use strict';
// Opt-in, single-rate, intra-state B2C restaurant services only. Prices include tax.
function gstConfig(env) {
    if (!['true','1'].includes(String(env.GST_ENABLED || '').toLowerCase())) return null;
    const gstin = String(env.GSTIN || '').trim().toUpperCase();
    const name = String(env.GST_LEGAL_NAME || '').trim(), address = String(env.GST_ADDRESS || '').trim(), state = String(env.GST_STATE || '').trim(), sac = String(env.GST_SAC || '').trim();
    const rate = Number(env.GST_RATE);
    if (!/^\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]$/.test(gstin) || !name || name.length>160 || !address || address.length>500 || !state || state.length>80 || !/^\d{4,6}$/.test(sac) || ![5,18].includes(rate)) throw Error('GST setup incomplete: configure verified GSTIN, legal name, address, state, SAC and applicable rate (5 or 18).');
    return {gstin,name,address,state,sac,rate};
}
function taxBreakdown(total, rate) {
    const gross = Math.round(total*100), taxable = Math.round(gross * 100 / (100+rate)), tax = gross-taxable, cgst = Math.floor(tax/2);
    return {taxable:taxable/100,cgst:cgst/100,sgst:(tax-cgst)/100,total:gross/100,rate};
}
function fiscalYear(at) {
    const parts = new Intl.DateTimeFormat('en-CA',{timeZone:'Asia/Kolkata',year:'numeric',month:'numeric'}).formatToParts(new Date(at));
    const year=Number(parts.find(x=>x.type==='year').value),month=Number(parts.find(x=>x.type==='month').value);
    return month>=4?year:year-1;
}
function issueInvoice(s,pay) {
    if (!pay.gst || pay.invoice || pay.total>=50000) return;
    const fy = fiscalYear(pay.paidAt), counters = (s.invoiceCounters ??= {}), seq = (counters[fy] || 0)+1;
    if (seq>99999999) {pay.invoiceManualRequired=true;return;}
    counters[fy]=seq;
    pay.invoice={number:`AB${String(fy).slice(-2)}-${String(seq).padStart(6,'0')}`,issuedAt:pay.paidAt,financialYear:fy,supplier:pay.gst,...taxBreakdown(pay.total,pay.gst.rate)};
}
module.exports={gstConfig,taxBreakdown,fiscalYear,issueInvoice};
