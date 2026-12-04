'use strict';
const crypto = require('node:crypto');
const {app} = require('@azure/functions');
const {reply,normalizeEmail,allow,hash} = require('./partners');
const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i;
function secret(){ const s=process.env.RECRUITMENT_VERIFICATION_SECRET||''; if(!/^[a-f0-9]{64}$/i.test(s)) throw Error('Missing secret'); return Buffer.from(s,'hex'); }
function mac(s){return crypto.createHmac('sha256',secret()).update(s).digest('hex');}
function equal(a,b){return typeof a==='string'&&typeof b==='string'&&a.length===b.length&&crypto.timingSafeEqual(Buffer.from(a),Buffer.from(b));}
function eligible(email){const domains=(process.env.RECRUITMENT_EMAIL_DOMAINS||'').split(',').map(x=>x.trim().toLowerCase()).filter(Boolean);return /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9.-]+\.[a-z]{2,}$/i.test(email)&&email.length<=254&&domains.includes(email.split('@')[1]);}
function verifyChallenge(challenge,code,email,submissionId){
 if(!/^[0-9]{8}$/.test(code)||!eligible(email))return false;
 const parts=challenge.split('.');if(parts.length!==2||!/^[a-f0-9]{64}$/.test(parts[1]))return false;
 if(!equal(mac('challenge:'+parts[0]),parts[1]))return false;
 let d;try{d=JSON.parse(Buffer.from(parts[0],'base64url').toString('utf8'));}catch{return false;}
 if(d.email!==email||d.submissionId!==submissionId||!Number.isFinite(d.exp)||d.exp<Date.now())return false;
 if(!allow(hash(challenge),'verify',5,600000))return false;
 return equal(mac('code:'+d.nonce+':'+code),d.proof);
}
app.http('verification',{methods:['POST'],authLevel:'anonymous',route:'verification',handler:async(request,context)=>{
 if(process.env.CANDIDATE_INTAKE_ENABLED!=='true')return reply(503,{error:'Candidate submissions are not available yet.'});
 if(!allow('public','send-code',30,600000))return reply(429,{error:'Please try again later.'});
 try{
 const raw=await request.text();if(raw.length>2048)return reply(400,{error:'Invalid verification request.'});
 let d;try{d=JSON.parse(raw);}catch{return reply(400,{error:'Invalid verification request.'});}
 const email=normalizeEmail(d?.email),submissionId=d?.submissionId;
 if (!(process.env.RECRUITMENT_EMAIL_DOMAINS || '').trim()) {
    return reply(503, {
        error: 'Email domain configuration is missing.',
        code: 'EMAIL_DOMAINS_MISSING'
    });
}

if (!eligible(email)) {
    return reply(403, {
        error: 'Work email domain is not authorised.',
        code: 'EMAIL_DOMAIN_REJECTED'
    });
}

if (typeof submissionId !== 'string' || !uuid.test(submissionId)) {
    return reply(400, {
        error: 'Invalid submission reference. Refresh the page.',
        code: 'INVALID_SUBMISSION_ID'
    });
}
 if(!allow(hash(email),'send-code',3,600000))return reply(429,{error:'Too many code requests. Try again in 10 minutes.'});
 const code=String(crypto.randomInt(0,100000000)).padStart(8,'0'),nonce=crypto.randomBytes(24).toString('hex');
 const claims={email,submissionId,nonce,exp:Date.now()+600000,proof:mac('code:'+nonce+':'+code)};
 const encoded=Buffer.from(JSON.stringify(claims)).toString('base64url');
 const challenge=encoded+'.'+mac('challenge:'+encoded);
 const url=new URL((process.env.VERIFICATION_FLOW_URL||'').trim());
 if(url.protocol!=='https:'||url.username||url.password||url.hash||!url.searchParams.get('sig'))throw Error('Invalid flow configuration');
 const result=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email,code}),redirect:'manual',signal:AbortSignal.timeout(25000)});
 if(result.status!==200){context.error('Verification flow status '+result.status);return reply(502,{error:'Verification email could not be confirmed. [VERIFICATION_FLOW_HTTP_'+result.status+']'});}
 return reply(200,{challenge});
 }catch{context.error('Verification service unavailable');return reply(503,{error:'Email verification unavailable. [VERIFICATION_SERVICE_ERROR]'});}
}});
module.exports={verifyChallenge};
