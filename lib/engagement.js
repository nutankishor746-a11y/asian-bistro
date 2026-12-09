'use strict';
const {fail,assertAllowedKeys,optionalString}=require('./validate');
function link(raw, channel){
    const value=optionalString(raw,channel+' link',{max:1000});
    if(!value)return '';
    let u;try{u=new URL(value);}catch{fail('Enter a valid HTTPS '+channel+' link');}
    if(u.protocol!=='https:'||u.username||u.password||u.port||u.hash)fail('Enter a valid HTTPS '+channel+' link');
    const host=u.hostname, path=u.pathname;
    if(channel==='instagram'){
        if(!['instagram.com','www.instagram.com'].includes(host)||!/^\/[a-zA-Z0-9_.]{1,30}\/?$/.test(path)||/^\/(?:accounts|explore|reels?|p|stories|direct|about|developer|legal|privacy|challenge)\/?$/i.test(path))fail('Enter an Instagram profile link');
        return 'https://www.instagram.com/'+path.split('/')[1]+'/';
    }
    const review=host==='g.page'&&/^\/r\/[a-zA-Z0-9_-]+\/review\/?$/.test(path);
    const write=['search.google.com','www.google.com','google.com'].includes(host)&&path==='/local/writereview'&&/^[a-zA-Z0-9_-]{1,250}$/.test(u.searchParams.get('placeid')||'');
    const maps=host==='maps.app.goo.gl'&&/^\/[a-zA-Z0-9_-]+\/?$/.test(path);
    if(!review&&!write&&!maps)fail('Use your Google Business Profile review link (g.page/r/.../review or Google Maps review link)');
    if(write)return 'https://search.google.com/local/writereview?placeid='+encodeURIComponent(u.searchParams.get('placeid'));
    return 'https://'+host+path;
}
function settings(b){
    assertAllowedKeys(b,['googleEnabled','instagramEnabled','googleUrl','instagramUrl'],'engagement settings');
    if(typeof b.googleEnabled!=='boolean'||typeof b.instagramEnabled!=='boolean')fail('Invalid engagement toggles');
    return {googleEnabled:b.googleEnabled,instagramEnabled:b.instagramEnabled,googleUrl:link(b.googleUrl,'google'),instagramUrl:link(b.instagramUrl,'instagram')};
}
function get(s){
    try{const {message:legacyMessage,...value}=s.engagement||{googleEnabled:true,instagramEnabled:true,googleUrl:'',instagramUrl:''};return settings(value);}
    catch{return {googleEnabled:false,instagramEnabled:false,googleUrl:'',instagramUrl:''};}
}
function customer(s){const g=get(s);return {googleUrl:g.googleEnabled?g.googleUrl:'',instagramUrl:g.instagramEnabled?g.instagramUrl:''};}
function analytics(s,now=Date.now()){
    const month=t=>new Date(t+19800000).toISOString().slice(0,7);
    const result={month:month(now),paid:0,google:0,instagram:0};
    for(const p of s.payments||[]){if(p.status!=='Paid'||!Number.isFinite(p.paidAt)||Math.abs(p.paidAt)>8e15||month(p.paidAt)!==result.month)continue;result.paid++;if(p.engagementClicks?.google===true)result.google++;if(p.engagementClicks?.instagram===true)result.instagram++;}
    return result;
}
module.exports={settings,get,customer,analytics};
