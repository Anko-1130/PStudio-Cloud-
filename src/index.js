const enc = new TextEncoder();
const now = () => Math.floor(Date.now()/1000);
const CLOUD_ASSET_ACCOUNT_LIMIT=180*1024*1024;
const CLOUD_PROJECT_ACCOUNT_LIMIT=20;
const CLOUDFLARE_PBKDF2_MAX_ITERATIONS = 100_000;
const PASSWORD_HASH_ITERATIONS = 100_000;
const bytes = (n=32) => crypto.getRandomValues(new Uint8Array(n));
const hex = b => [...b].map(x=>x.toString(16).padStart(2,'0')).join('');
const b64 = b => btoa(String.fromCharCode(...b)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const hash = async s => hex(new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(s))));
const constantTimeEqual = (a,b) => {if(typeof a!=='string'||typeof b!=='string'||a.length!==b.length)return false;let diff=0;for(let i=0;i<a.length;i++)diff|=a.charCodeAt(i)^b.charCodeAt(i);return diff===0;};
const out = (data,status=200,headers={}) => new Response(JSON.stringify(data),{status,headers:{'content-type':'application/json; charset=utf-8','cache-control':'no-store',...headers}});
const cookie = (v,age) => 'ps_session='+v+'; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age='+age;
const clearCookie = 'ps_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0';
const emailOk = s => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s);
export const isVerificationCode = value => /^[0-9]{8}$/.test(String(value));
function cors(req,env){const origin=req.headers.get('Origin');const allowed=(env.ALLOWED_ORIGINS||'').split(',').map(x=>x.trim());return origin&&allowed.includes(origin)?{'access-control-allow-origin':origin,'access-control-allow-credentials':'true','access-control-allow-headers':'content-type,x-csrf-token','access-control-allow-methods':'GET,POST,PUT,DELETE,OPTIONS','vary':'Origin'}:{ };}
async function body(req,max=65536){const s=await req.text();if(enc.encode(s).length>max)throw Error('PAYLOAD_TOO_LARGE');let value;try{value=JSON.parse(s||'{}');}catch(_){throw Error('INVALID_JSON');}if(!value||typeof value!=='object'||Array.isArray(value))throw Error('INVALID_JSON');return value;}
export async function passHash(password,saltHex){
 if(PASSWORD_HASH_ITERATIONS>CLOUDFLARE_PBKDF2_MAX_ITERATIONS)throw new Error('PASSWORD_HASH_ITERATION_LIMIT');
 const salt=saltHex?Uint8Array.from(saltHex.match(/../g).map(x=>parseInt(x,16))):bytes(16);
 const key=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveBits']);
 const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt,iterations:PASSWORD_HASH_ITERATIONS,hash:'SHA-256'},key,256);
 return {salt:hex(salt),hash:hex(new Uint8Array(bits))};
}
// OAuth-only accounts have no user-selected password. Store an unguessable placeholder instead of hashing a throwaway password.
const oauthPasswordPlaceholder=()=>({salt:hex(bytes(16)),hash:hex(bytes(32))});
async function mail(env,to,code){if(!env.GAS_MAIL_URL||!env.GAS_MAIL_SECRET)throw Error('EMAIL_PROVIDER_NOT_CONFIGURED');const r=await fetch(env.GAS_MAIL_URL,{method:'POST',redirect:'follow',headers:{'content-type':'application/json'},body:JSON.stringify({secret:env.GAS_MAIL_SECRET,to,verificationCode:code})});if(!r.ok)throw Error('EMAIL_DELIVERY_FAILED');const result=await r.json().catch(()=>null);if(!result?.ok)throw Error(result?.error==='DAILY_QUOTA_EXCEEDED'?'EMAIL_QUOTA_EXCEEDED':'EMAIL_DELIVERY_FAILED');}

async function issueVerificationCode(env,userId,email){
 await limit(env,'verification-send:'+email,3,3600);
 let value=0;do{const random=bytes(4);value=((random[0]<<24)|(random[1]<<16)|(random[2]<<8)|random[3])>>>0;}while(value>=4200000000);
 const code=String(value%100000000).padStart(8,'0');const created=now();
 await env.DB.prepare('INSERT INTO email_verification_codes(user_id,code_hash,attempts,expires_at,created_at,last_sent_at) VALUES(?,?,0,?,?,?) ON CONFLICT(user_id) DO UPDATE SET code_hash=excluded.code_hash,attempts=0,expires_at=excluded.expires_at,created_at=excluded.created_at,last_sent_at=excluded.last_sent_at').bind(userId,await hash(code),created+600,created,created).run();
 try{await mail(env,email,code);}catch(error){await env.DB.prepare('DELETE FROM email_verification_codes WHERE user_id=?').bind(userId).run();throw error;}
}
async function limit(env,key,max,seconds){const bucket=Math.floor(now()/seconds),id=key+':'+bucket;await env.DB.prepare('INSERT INTO rate_limits(id,count,expires_at) VALUES(?,1,?) ON CONFLICT(id) DO UPDATE SET count=count+1').bind(id,(bucket+1)*seconds).run();const row=await env.DB.prepare('SELECT count FROM rate_limits WHERE id=?').bind(id).first();if(row.count>max)throw Error('RATE_LIMITED');}
async function userFor(req,env){const raw=(req.headers.get('Cookie')||'').split(';').map(x=>x.trim()).find(x=>x.startsWith('ps_session='))?.slice(11);if(!raw)return null;const row=await env.DB.prepare("SELECT u.id,u.email,u.email_verified,u.plan,s.csrf_token,s.expires_at,(SELECT oi.display_name FROM oauth_identities oi WHERE oi.user_id=u.id ORDER BY oi.updated_at DESC LIMIT 1) AS display_name,(SELECT oi.avatar_url FROM oauth_identities oi WHERE oi.user_id=u.id ORDER BY oi.updated_at DESC LIMIT 1) AS avatar_url FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?").bind(await hash(raw)).first();return row&&row.expires_at>=now()&&row.email_verified?row:null;}
async function session(userId,env){const token=b64(bytes(32)),csrf=b64(bytes(24)),expires=now()+2592000;await env.DB.prepare('INSERT INTO sessions(id,user_id,token_hash,csrf_token,expires_at,created_at) VALUES(?,?,?,?,?,?)').bind(crypto.randomUUID(),userId,await hash(token),csrf,expires,now()).run();return {token,csrf};}

const OAUTH_PROVIDERS = {
 google:{client:'GOOGLE_CLIENT_ID',secret:'GOOGLE_CLIENT_SECRET',authorize:'https://accounts.google.com/o/oauth2/v2/auth',token:'https://oauth2.googleapis.com/token',scope:'openid email profile'},
 github:{client:'GITHUB_CLIENT_ID',secret:'GITHUB_CLIENT_SECRET',authorize:'https://github.com/login/oauth/authorize',token:'https://github.com/login/oauth/access_token',scope:'read:user user:email'},
 discord:{client:'DISCORD_CLIENT_ID',secret:'DISCORD_CLIENT_SECRET',authorize:'https://discord.com/oauth2/authorize',token:'https://discord.com/api/oauth2/token',scope:'identify email'},
 x:{client:'X_CLIENT_ID',secret:'X_CLIENT_SECRET',authorize:'https://twitter.com/i/oauth2/authorize',token:'https://api.x.com/2/oauth2/token',scope:'users.read tweet.read'}
};
const oauthRedirect=provider=>'https://pstudio-engine.abrdns.com/cloud-api/v1/auth/oauth/'+provider+'/callback';
const formBody=o=>new URLSearchParams(o).toString();
async function providerProfile(provider,accessToken){
 const headers={authorization:'Bearer '+accessToken,accept:'application/json'};
 if(provider==='google'){
  const r=await fetch('https://openidconnect.googleapis.com/v1/userinfo',{headers});if(!r.ok)throw Error('OAUTH_PROFILE_FAILED');const d=await r.json();
  return {subject:String(d.sub),email:d.email_verified?String(d.email||'').toLowerCase():'',displayName:d.name||d.given_name||'Google user',avatarUrl:d.picture||''};
 }
 if(provider==='github'){
  headers['user-agent']='PStudio-Cloud';
  const r=await fetch('https://api.github.com/user',{headers});if(!r.ok)throw Error('OAUTH_PROFILE_FAILED');const d=await r.json();
  const er=await fetch('https://api.github.com/user/emails',{headers});let email='';
  if(er.ok){const list=await er.json();const item=list.find(x=>x.primary&&x.verified)||list.find(x=>x.verified);if(item)email=String(item.email||'').toLowerCase();}
  return {subject:String(d.id),email,displayName:d.name||d.login||'GitHub user',avatarUrl:d.avatar_url||''};
 }
 if(provider==='discord'){
  const r=await fetch('https://discord.com/api/users/@me',{headers});if(!r.ok)throw Error('OAUTH_PROFILE_FAILED');const d=await r.json();
  const avatar=d.avatar?'https://cdn.discordapp.com/avatars/'+d.id+'/'+d.avatar+'.png?size=256':'';
  return {subject:String(d.id),email:d.verified?String(d.email||'').toLowerCase():'',displayName:d.global_name||d.username||'Discord user',avatarUrl:avatar};
 }
 if(provider==='x'){
  const r=await fetch('https://api.x.com/2/users/me?user.fields=profile_image_url,name,username',{headers});if(!r.ok)throw Error('OAUTH_PROFILE_FAILED');const d=(await r.json()).data||{};
  return {subject:String(d.id||''),email:'',displayName:d.name||d.username||'X user',avatarUrl:String(d.profile_image_url||'').replace('_normal','_400x400')};
 }
 throw Error('OAUTH_PROVIDER_INVALID');
}
async function oauthStart(provider,url,env){
 const cfg=OAUTH_PROVIDERS[provider];
 const intent=url.searchParams.get('intent')==='register'?'register':'login';
 const returnOrigin=(url.searchParams.get('return_to')||'').trim();
 const registrationEmail=intent==='register'?String(url.searchParams.get('email')||'').trim().toLowerCase():'';
 const allowed=(env.ALLOWED_ORIGINS||'').split(',').map(x=>x.trim());
 const destination=allowed.includes(returnOrigin)?returnOrigin:allowed[0];
 if(!cfg||!env[cfg.client]||!env[cfg.secret])return Response.redirect(destination+'/?pstudio_oauth=not_configured&provider='+encodeURIComponent(provider),302);
 if(intent==='register'&&registrationEmail&&(!emailOk(registrationEmail)||registrationEmail.length>254))return Response.redirect(destination+'/?pstudio_oauth=failed&provider='+encodeURIComponent(provider)+'&intent=register&oauth_error=invalid_email',302);
 await env.DB.prepare('DELETE FROM oauth_states WHERE expires_at<?').bind(now()).run();
 const state=b64(bytes(32)),verifier=b64(bytes(48)),challenge=b64(new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(verifier))));

 await env.DB.prepare('INSERT INTO oauth_states(state_hash,provider,verifier,return_origin,intent,registration_email,expires_at,created_at) VALUES(?,?,?,?,?,?,?,?)').bind(await hash(state),provider,verifier,destination,intent,registrationEmail||null,now()+600,now()).run();
 const q={client_id:env[cfg.client],redirect_uri:oauthRedirect(provider),response_type:'code',scope:cfg.scope,state,code_challenge:challenge,code_challenge_method:'S256'};
 if(provider==='google')q.access_type='online';
 if(provider==='discord')q.prompt='consent';
 return Response.redirect(cfg.authorize+'?'+new URLSearchParams(q).toString(),302);
}
async function oauthCallback(provider,url,env){let stage='OAUTH_STATE_LOOKUP';try{
 const cfg=OAUTH_PROVIDERS[provider],state=url.searchParams.get('state')||'',code=url.searchParams.get('code')||'';
 const row=state?await env.DB.prepare('SELECT provider,verifier,return_origin,intent,registration_email FROM oauth_states WHERE state_hash=? AND expires_at>=?').bind(await hash(state),now()).first():null;
 if(!row||row.provider!==provider||!code){const destination=row?.return_origin||((env.ALLOWED_ORIGINS||'').split(',')[0]||'https://pstudio.onrender.com');const reason=url.searchParams.has('error')?'provider_denied':'invalid_state';return Response.redirect(destination+'/?pstudio_oauth=failed&provider='+encodeURIComponent(provider)+'&intent='+encodeURIComponent(row?.intent||'login')+'&oauth_error='+reason,302);}
 const origin=(env.PUBLIC_API_ORIGIN||url.origin).replace(/\/$/,'');
 const redirect=oauthRedirect(provider);
 stage='OAUTH_TOKEN_EXCHANGE';const tokenResponse=await fetch(cfg.token,{method:'POST',headers:{'content-type':'application/x-www-form-urlencoded',accept:'application/json'},body:formBody({grant_type:'authorization_code',code,redirect_uri:redirect,client_id:env[cfg.client],client_secret:env[cfg.secret],code_verifier:row.verifier})});
 const tokenData=await tokenResponse.json().catch(()=>({}));
 if(!tokenResponse.ok||!tokenData.access_token){
  const providerError=String(tokenData.error||'').toLowerCase();
  const safeReason=({incorrect_client_credentials:'client_credentials_invalid',invalid_client:'client_credentials_invalid',unauthorized_client:'client_credentials_invalid',redirect_uri_mismatch:'redirect_uri_mismatch',bad_verification_code:'authorization_code_invalid',invalid_grant:'authorization_code_invalid'})[providerError]||'provider_rejected';
  throw Error('OAUTH_TOKEN_EXCHANGE_FAILED:'+safeReason);
 }
 stage='OAUTH_PROFILE_LOOKUP';const profile=await providerProfile(provider,tokenData.access_token);if(!profile.subject)throw Error('OAUTH_PROFILE_FAILED');
 stage='OAUTH_IDENTITY_LOOKUP';let identity=await env.DB.prepare('SELECT user_id FROM oauth_identities WHERE provider=? AND subject=?').bind(provider,profile.subject).first();
 let userId=identity?.user_id;
 const destination=row.return_origin||((env.ALLOWED_ORIGINS||'').split(',')[0]||'https://pstudio.onrender.com');
 if(row.intent==='login'){
  if(!userId)throw Error('OAUTH_ACCOUNT_NOT_FOUND');
  const linked=await env.DB.prepare('SELECT email,email_verified FROM users WHERE id=?').bind(userId).first();
  if(!linked)throw Error('OAUTH_ACCOUNT_NOT_FOUND');
  if(String(linked.email||'').endsWith('@oauth.pstudio.invalid'))throw Error('OAUTH_EMAIL_REQUIRED');
  if(!linked.email_verified)throw Error('OAUTH_EMAIL_NOT_VERIFIED');
  await env.DB.prepare('UPDATE oauth_identities SET email=?,display_name=?,avatar_url=?,updated_at=? WHERE provider=? AND subject=?').bind(profile.email||null,profile.displayName||null,profile.avatarUrl||null,now(),provider,profile.subject).run();
 }else{
  const registrationEmail=String(profile.email||row.registration_email||'').trim().toLowerCase();
  if(!registrationEmail){
   const ticket=b64(bytes(32));
   stage='OAUTH_TICKET_WRITE';await env.DB.prepare('INSERT INTO oauth_registration_tickets(ticket_hash,provider,subject,display_name,avatar_url,return_origin,expires_at,created_at) VALUES(?,?,?,?,?,?,?,?)').bind(await hash(ticket),provider,profile.subject,profile.displayName||null,profile.avatarUrl||null,destination,now()+600,now()).run();
   await env.DB.prepare('DELETE FROM oauth_states WHERE state_hash=?').bind(await hash(state)).run();
   return Response.redirect(destination+'/?pstudio_oauth=email_required&provider='+encodeURIComponent(provider)+'&ticket='+encodeURIComponent(ticket),302);
  }
  if(!emailOk(registrationEmail)||registrationEmail.length>254)throw Error('OAUTH_REGISTRATION_EMAIL_REQUIRED');
  const created=now();
  // The users.email UNIQUE constraint is the authoritative duplicate check.
  // Avoid a separate preflight SELECT that can fail independently and race with insertion.
  stage='OAUTH_ACCOUNT_BATCH';
  if(userId){
   const linked=await env.DB.prepare('SELECT email FROM users WHERE id=?').bind(userId).first();
   if(!linked||!String(linked.email||'').endsWith('@oauth.pstudio.invalid'))throw Error('OAUTH_ACCOUNT_EXISTS');
   stage='OAUTH_ACCOUNT_BATCH';await env.DB.batch([
    env.DB.prepare('UPDATE users SET email=?,email_verified=0,updated_at=? WHERE id=?').bind(registrationEmail,created,userId),
    env.DB.prepare('DELETE FROM sessions WHERE user_id=?').bind(userId),
    
    env.DB.prepare('UPDATE oauth_identities SET email=?,display_name=?,avatar_url=?,updated_at=? WHERE provider=? AND subject=?').bind(profile.email||null,profile.displayName||null,profile.avatarUrl||null,created,provider,profile.subject)
   ]);
  }else{
   userId=crypto.randomUUID();
   const p=oauthPasswordPlaceholder();
   stage='OAUTH_ACCOUNT_BATCH';await env.DB.batch([
    env.DB.prepare("INSERT INTO users(id,email,password_hash,password_salt,email_verified,plan,created_at,updated_at) VALUES(?,?,?,?,0,'free',?,?)").bind(userId,registrationEmail,p.hash,p.salt,created,created),
    
    env.DB.prepare('INSERT INTO oauth_identities(id,provider,subject,user_id,email,display_name,avatar_url,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)').bind(crypto.randomUUID(),provider,profile.subject,userId,profile.email||null,profile.displayName||null,profile.avatarUrl||null,created,created)
   ]);
  }
  try{
   stage='OAUTH_EMAIL_SEND';await issueVerificationCode(env,userId,registrationEmail);
  }catch(error){
   if(!identity)try{await env.DB.prepare('DELETE FROM users WHERE id=?').bind(userId).run();}catch(cleanupError){console.error('[PStudio Cloud] OAuth registration rollback failed: '+String(cleanupError?.message||cleanupError));}
   throw error;
  }
  await env.DB.prepare('DELETE FROM oauth_states WHERE state_hash=?').bind(await hash(state)).run();
  return Response.redirect(destination+'/?pstudio_oauth=verification_sent&provider='+encodeURIComponent(provider)+'&intent=register',302);
 }
 stage='OAUTH_LOGIN_CODE_WRITE';const loginCode=b64(bytes(32));
 await env.DB.prepare('DELETE FROM oauth_login_codes WHERE expires_at<?').bind(now()).run();
 await env.DB.prepare('INSERT INTO oauth_login_codes(code_hash,user_id,return_origin,expires_at,created_at) VALUES(?,?,?,?,?)').bind(await hash(loginCode),userId,destination,now()+120,now()).run();
 await env.DB.prepare('DELETE FROM oauth_states WHERE state_hash=?').bind(await hash(state)).run();
 return Response.redirect(destination+'/?pstudio_oauth=exchange&intent='+encodeURIComponent(row.intent||'login')+'#pstudio_oauth_code='+encodeURIComponent(loginCode),302);
}catch(error){const message=String(error?.message||'');console.error('[PStudio Cloud] OAuth callback failed at '+stage+': '+String(error?.name||'Error')+': '+message.slice(0,240));if(/UNIQUE constraint failed:\\s*users\\.email/i.test(message))throw new Error('OAUTH_EMAIL_EXISTS');throw new Error('OAUTH_STAGE:'+stage);}}


export default {async fetch(req,env){const ch=cors(req,env),url=new URL(req.url);if(req.method==='OPTIONS')return new Response(null,{status:204,headers:ch});try{if(url.pathname==='/health')return out({ok:true,service:'PStudio Cloud',time:now()},200,ch);if(!url.pathname.startsWith('/v1/'))return out({error:'NOT_FOUND'},404,ch);const origin=req.headers.get('Origin');if(origin&&!ch['access-control-allow-origin'])return out({error:'ORIGIN_NOT_ALLOWED'},403,ch);
if(url.pathname==='/v1/auth/providers'&&req.method==='GET')return out({providers:Object.keys(OAUTH_PROVIDERS).filter(p=>{const c=OAUTH_PROVIDERS[p];return !!env[c.client]&&!!env[c.secret];})},200,ch);
const oauthMatch=url.pathname.match(/^\/v1\/auth\/oauth\/(google|x|github|discord)(?:\/(callback))?$/);
if(oauthMatch&&req.method==='GET'){const provider=oauthMatch[1];if(oauthMatch[2]){try{return await oauthCallback(provider,url,env);}catch(error){let destination=(env.ALLOWED_ORIGINS||'').split(',')[0]||'https://pstudio.onrender.com';const state=url.searchParams.get('state')||'';let intent='login';if(state){try{const pending=await env.DB.prepare('SELECT return_origin,intent FROM oauth_states WHERE state_hash=? AND expires_at>=?').bind(await hash(state),now()).first();if(pending?.return_origin)destination=pending.return_origin;if(pending?.intent)intent=pending.intent;await env.DB.prepare('DELETE FROM oauth_states WHERE state_hash=?').bind(await hash(state)).run();}catch(_){}}const message=String(error?.message||'');const stageFailure=message.match(/^OAUTH_STAGE:([A-Z_]+)$/);const tokenFailure=message.match(/^OAUTH_TOKEN_EXCHANGE_FAILED(?::([a-z_]+))?$/);const reason=stageFailure?('diagnostic_'+stageFailure[1].toLowerCase()):tokenFailure?(tokenFailure[1]||'provider_rejected'):message==='OAUTH_ACCOUNT_NOT_FOUND'?'account_not_found':message==='OAUTH_ACCOUNT_EXISTS'?'account_exists':message==='OAUTH_EMAIL_EXISTS'?'email_exists':message==='OAUTH_EMAIL_REQUIRED'?'registration_email_required':message==='OAUTH_EMAIL_NOT_VERIFIED'?'email_not_verified':message==='OAUTH_REGISTRATION_EMAIL_REQUIRED'?'registration_email_required':/UNIQUE constraint failed: users\.email/i.test(message)?'email_exists':message.startsWith('EMAIL_')?(message==='EMAIL_QUOTA_EXCEEDED'?'email_quota_exceeded':'email_delivery_failed'):message.includes('OAUTH_PROFILE_FAILED')?'profile_failed':'database_error';return Response.redirect(destination+'/?pstudio_oauth=failed&provider='+encodeURIComponent(provider)+'&intent='+encodeURIComponent(intent)+'&oauth_error='+reason,302);}}return await oauthStart(provider,url,env);}
if(url.pathname==='/v1/auth/oauth/exchange'&&req.method==='POST'){
 const origin=req.headers.get('Origin')||'';
 const allowed=(env.ALLOWED_ORIGINS||'').split(',').map(x=>x.trim()).filter(Boolean);
 if(!origin||!allowed.includes(origin))return out({error:'OAUTH_ORIGIN_INVALID'},403,ch);
 const d=await body(req,4096),code=String(d.code||'');
 if(!/^[A-Za-z0-9_-]{32,100}$/.test(code))return out({error:'OAUTH_CODE_INVALID'},400,ch);
 await limit(env,'oauth-exchange:'+origin,20,60);
 const codeHash=await hash(code);
 const row=await env.DB.prepare('SELECT user_id,return_origin FROM oauth_login_codes WHERE code_hash=? AND expires_at>=?').bind(codeHash,now()).first();
 if(!row||row.return_origin!==origin)return out({error:'OAUTH_CODE_INVALID'},401,ch);
 const account=await env.DB.prepare('SELECT id,email,plan FROM users WHERE id=? AND email_verified=1').bind(row.user_id).first();
 if(!account)return out({error:'OAUTH_ACCOUNT_UNAVAILABLE'},401,ch);
 const consumed=await env.DB.prepare('DELETE FROM oauth_login_codes WHERE code_hash=? AND return_origin=? AND expires_at>=?').bind(codeHash,origin,now()).run();
 if(!consumed.meta?.changes)return out({error:'OAUTH_CODE_INVALID'},401,ch);
 const s=await session(account.id,env);
 return out({ok:true,user:{id:account.id,email:account.email,plan:account.plan},csrfToken:s.csrf},200,{...ch,'set-cookie':cookie(s.token,2592000)});
}
if(url.pathname==='/v1/auth/oauth/complete-registration'&&req.method==='POST'){
 const d=await body(req,4096),ticket=String(d.ticket||''),email=String(d.email||'').trim().toLowerCase();
 if(!/^[A-Za-z0-9_-]{32,100}$/.test(ticket))return out({error:'OAUTH_TICKET_INVALID'},400,ch);
 if(!emailOk(email)||email.length>254)return out({error:'INVALID_EMAIL'},400,ch);
 const origin=req.headers.get('Origin')||'';
 const row=await env.DB.prepare('SELECT provider,subject,display_name,avatar_url,return_origin FROM oauth_registration_tickets WHERE ticket_hash=? AND expires_at>=?').bind(await hash(ticket),now()).first();
 if(!row||row.return_origin!==origin)return out({error:'OAUTH_TICKET_INVALID'},401,ch);
 await limit(env,'oauth-registration:'+email,4,3600);
 if(await env.DB.prepare('SELECT id FROM users WHERE email=?').bind(email).first())return out({error:'ACCOUNT_EXISTS'},409,ch);
 const userId=crypto.randomUUID(),created=now(),p=oauthPasswordPlaceholder();
 await env.DB.batch([
  env.DB.prepare("INSERT INTO users(id,email,password_hash,password_salt,email_verified,plan,created_at,updated_at) VALUES(?,?,?, ?,0,'free',?,?)").bind(userId,email,p.hash,p.salt,created,created),
  
  env.DB.prepare('INSERT INTO oauth_identities(id,provider,subject,user_id,email,display_name,avatar_url,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)').bind(crypto.randomUUID(),row.provider,row.subject,userId,email,row.display_name,row.avatar_url,created,created),
  env.DB.prepare('DELETE FROM oauth_registration_tickets WHERE ticket_hash=?').bind(await hash(ticket))
 ]);
 try{await issueVerificationCode(env,userId,email);}
 catch(error){try{await env.DB.prepare('DELETE FROM users WHERE id=?').bind(userId).run();}catch(cleanupError){console.error('[PStudio Cloud] OAuth completion rollback failed: '+String(cleanupError?.message||cleanupError));}throw error;}
 return out({ok:true,message:'Verification email sent.'},201,ch);
}
if(url.pathname==='/v1/auth/register'&&req.method==='POST'){
 let stage='REGISTER_REQUEST';
 let createdUserId='';
 try{
  const d=await body(req),email=String(d.email||'').trim().toLowerCase(),password=String(d.password||'');
  if(!emailOk(email)||email.length>254)return out({error:'INVALID_EMAIL'},400,ch);
  if(password.length<10||password.length>128)return out({error:'PASSWORD_POLICY'},400,ch);
  stage='REGISTER_RATE_LIMIT';
  await limit(env,'register:'+email,4,3600);
  stage='REGISTER_ACCOUNT_CHECK';
  if(await env.DB.prepare('SELECT id FROM users WHERE email=?').bind(email).first())return out({error:'ACCOUNT_EXISTS'},409,ch);
  stage='REGISTER_PASSWORD_HASH';
  const p=await passHash(password),id=crypto.randomUUID(),created=now();
  createdUserId=id;
  stage='REGISTER_DATABASE_WRITE';
  await env.DB.batch([
   env.DB.prepare("INSERT INTO users(id,email,password_hash,password_salt,email_verified,plan,created_at,updated_at) VALUES(?,?,?, ?,0,'free',?,?)").bind(id,email,p.hash,p.salt,created,created),
   
  ]);
  stage='REGISTER_EMAIL_SEND';
  await issueVerificationCode(env,id,email);
  return out({ok:true,message:'Verification email sent.'},201,ch);
 }catch(e){
  console.error('[PStudio Cloud] registration failed at '+stage+': '+String(e?.message||e));
  if(createdUserId){
   try{await env.DB.prepare('DELETE FROM users WHERE id=?').bind(createdUserId).run();}
   catch(cleanupError){console.error('[PStudio Cloud] registration rollback failed: '+String(cleanupError?.message||cleanupError));}
  }
  if(e?.message==='RATE_LIMITED')return out({error:'RATE_LIMITED'},429,ch);
  if(e?.message==='INVALID_JSON')return out({error:'INVALID_JSON'},400,ch);
  if(e?.message==='PAYLOAD_TOO_LARGE')return out({error:'PAYLOAD_TOO_LARGE'},413,ch);
  if(stage==='REGISTER_DATABASE_WRITE'&&/UNIQUE constraint failed: users\.email/i.test(String(e?.message||'')))return out({error:'ACCOUNT_EXISTS'},409,ch);
  if(String(e?.message||'').startsWith('EMAIL_'))return out({error:e.message},503,ch);
  return out({error:stage},500,ch);
 }
}
if(url.pathname==='/v1/auth/resend-verification'&&req.method==='POST'){const d=await body(req),email=String(d.email||'').trim().toLowerCase();if(!emailOk(email)||email.length>254)return out({error:'INVALID_EMAIL'},400,ch);await limit(env,'resend-verification:'+email,3,3600);const user=await env.DB.prepare('SELECT id,email_verified FROM users WHERE email=?').bind(email).first();if(user&&!user.email_verified)await issueVerificationCode(env,user.id,email);return out({ok:true,message:'If the account needs verification, a new code has been sent.'},200,ch);}
if(url.pathname==='/v1/auth/verify-code'&&req.method==='POST'){const d=await body(req,4096),email=String(d.email||'').trim().toLowerCase(),code=String(d.code||'');if(!emailOk(email)||email.length>254||!isVerificationCode(code))return out({error:'INVALID_OR_EXPIRED_CODE'},400,ch);await limit(env,'verify-code:'+email,10,600);const user=await env.DB.prepare('SELECT id,email,plan,email_verified FROM users WHERE email=?').bind(email).first();if(!user)return out({error:'INVALID_OR_EXPIRED_CODE'},400,ch);if(user.email_verified)return out({error:'ALREADY_VERIFIED'},409,ch);const row=await env.DB.prepare('SELECT code_hash,attempts,expires_at FROM email_verification_codes WHERE user_id=?').bind(user.id).first();if(!row||row.expires_at<now()||row.attempts>=5)return out({error:'INVALID_OR_EXPIRED_CODE'},400,ch);await env.DB.prepare('UPDATE email_verification_codes SET attempts=attempts+1 WHERE user_id=? AND expires_at>=? AND attempts<5').bind(user.id,now()).run();if(!constantTimeEqual(row.code_hash,await hash(code))){const latest=await env.DB.prepare('SELECT attempts FROM email_verification_codes WHERE user_id=?').bind(user.id).first();if(latest?.attempts>=5)await env.DB.prepare('DELETE FROM email_verification_codes WHERE user_id=?').bind(user.id).run();return out({error:'INVALID_OR_EXPIRED_CODE'},400,ch);}const consumed=await env.DB.batch([env.DB.prepare('DELETE FROM email_verification_codes WHERE user_id=? AND code_hash=? AND expires_at>=? AND attempts<=5').bind(user.id,row.code_hash,now()),env.DB.prepare('UPDATE users SET email_verified=1,updated_at=? WHERE id=? AND email_verified=0').bind(now(),user.id),env.DB.prepare('DELETE FROM email_verifications WHERE user_id=?').bind(user.id)]);if(!consumed[0]?.meta?.changes||!consumed[1]?.meta?.changes)return out({error:'INVALID_OR_EXPIRED_CODE'},400,ch);const createdSession=await session(user.id,env);return out({ok:true,user:{id:user.id,email:user.email,plan:user.plan},csrfToken:createdSession.csrf},200,{...ch,'set-cookie':cookie(createdSession.token,2592000)});}
if(url.pathname==='/v1/auth/verify'&&req.method==='GET'){const token=url.searchParams.get('token')||'',row=await env.DB.prepare('SELECT user_id FROM email_verifications WHERE token_hash=? AND expires_at>=?').bind(await hash(token),now()).first();if(!row)return new Response('<!doctype html><html lang="ja"><meta charset="utf-8"><title>PStudio</title><body><h1>確認リンクは無効または期限切れです</h1><p>PStudioに戻り、認証コードを再送してください。</p><a href="https://pstudio-engine.abrdns.com/">PStudioへ戻る</a></body></html>',{status:400,headers:{'content-type':'text/html; charset=utf-8','cache-control':'no-store'}});await env.DB.batch([env.DB.prepare('UPDATE users SET email_verified=1,updated_at=? WHERE id=?').bind(now(),row.user_id),env.DB.prepare('DELETE FROM email_verifications WHERE user_id=?').bind(row.user_id)]);return new Response('<!doctype html><html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>PStudio メール確認</title><body><main><h1>メールアドレスを確認しました</h1><p>以前に送信された確認リンクが有効でした。PStudioに戻ってログインしてください。</p><a href="https://pstudio-engine.abrdns.com/">PStudioに戻る</a></main></body></html>',{status:200,headers:{'content-type':'text/html; charset=utf-8','cache-control':'no-store'}});}
if(url.pathname==='/v1/auth/login'&&req.method==='POST'){const d=await body(req),email=String(d.email||'').trim().toLowerCase(),password=String(d.password||'');await limit(env,'login:'+email,10,900);const u=await env.DB.prepare('SELECT id,email,password_hash,password_salt,email_verified,plan FROM users WHERE email=?').bind(email).first();if(!u)return out({error:'INVALID_CREDENTIALS'},401,ch);if(!u.email_verified)return out({error:'EMAIL_NOT_VERIFIED'},403,ch);const p=await passHash(password,u.password_salt);if(p.hash!==u.password_hash)return out({error:'INVALID_CREDENTIALS'},401,ch);const s=await session(u.id,env);return out({ok:true,user:{id:u.id,email:u.email,plan:u.plan},csrfToken:s.csrf},200,{...ch,'set-cookie':cookie(s.token,2592000)});}
if(url.pathname==='/v1/auth/logout'&&req.method==='POST'){const u=await userFor(req,env);if(u){if(req.headers.get('X-CSRF-Token')!==u.csrf_token)return out({error:'CSRF_VALIDATION_FAILED'},403,ch);const raw=(req.headers.get('Cookie')||'').split(';').map(x=>x.trim()).find(x=>x.startsWith('ps_session='))?.slice(11);await env.DB.prepare('DELETE FROM sessions WHERE token_hash=?').bind(await hash(raw)).run();}return out({ok:true},200,{...ch,'set-cookie':clearCookie});}
const u=await userFor(req,env);if(!u)return out({error:'AUTHENTICATION_REQUIRED'},401,ch);if(['POST','PUT','DELETE'].includes(req.method)&&req.headers.get('X-CSRF-Token')!==u.csrf_token)return out({error:'CSRF_VALIDATION_FAILED'},403,ch);
if(url.pathname==='/v1/auth/me'&&req.method==='GET')return out({user:{id:u.id,email:u.email,plan:u.plan,emailVerified:true,displayName:u.display_name||u.email,avatarUrl:u.avatar_url||''},csrfToken:u.csrf_token},200,ch);
if(url.pathname==='/v1/projects'&&req.method==='GET'){const rows=await env.DB.prepare('SELECT id,name,revision,updated_at,created_at FROM projects WHERE user_id=? ORDER BY updated_at DESC LIMIT 200').bind(u.id).all();return out({projects:rows.results||[]},200,ch);}
if(url.pathname==='/v1/projects'&&req.method==='POST'){await limit(env,'project-create:'+u.id,20,3600);const count=await env.DB.prepare('SELECT COUNT(*) AS total FROM projects WHERE user_id=?').bind(u.id).first();if(Number(count?.total||0)>=CLOUD_PROJECT_ACCOUNT_LIMIT)return out({error:'PROJECT_LIMIT_REACHED',limit:CLOUD_PROJECT_ACCOUNT_LIMIT},409,ch);const d=await body(req,2*1024*1024);if(typeof d.name!=='string'||!d.name.trim()||d.name.length>120||!d.document||typeof d.document!=='object')return out({error:'INVALID_PROJECT'},400,ch);const doc=JSON.stringify(d.document);if(enc.encode(doc).length>1800000)return out({error:'PROJECT_DOCUMENT_TOO_LARGE'},413,ch);const id=crypto.randomUUID(),t=now();await env.DB.prepare('INSERT INTO projects(id,user_id,name,document_json,revision,created_at,updated_at) VALUES(?,?,?,?,1,?,?)').bind(id,u.id,d.name.trim(),doc,t,t).run();return out({id,name:d.name.trim(),revision:1,updatedAt:t},201,ch);}
const pm=url.pathname.match(/^\/v1\/projects\/([0-9a-f-]{36})$/i);if(pm&&req.method==='GET'){const r=await env.DB.prepare('SELECT id,name,document_json,revision,updated_at FROM projects WHERE id=? AND user_id=?').bind(pm[1],u.id).first();return r?out({id:r.id,name:r.name,document:JSON.parse(r.document_json),revision:r.revision,updatedAt:r.updated_at},200,ch):out({error:'PROJECT_NOT_FOUND'},404,ch);}
if(pm&&req.method==='PUT'){const d=await body(req,2*1024*1024),doc=JSON.stringify(d.document);if(!d.document||typeof d.document!=='object'||!Number.isInteger(d.revision))return out({error:'INVALID_UPDATE'},400,ch);if(enc.encode(doc).length>1800000)return out({error:'PROJECT_DOCUMENT_TOO_LARGE'},413,ch);const r=await env.DB.prepare('UPDATE projects SET document_json=?,revision=revision+1,updated_at=? WHERE id=? AND user_id=? AND revision=?').bind(doc,now(),pm[1],u.id,d.revision).run();return r.meta.changes?out({ok:true,revision:d.revision+1},200,ch):out({error:'REVISION_CONFLICT'},409,ch);}
if(pm&&req.method==='DELETE'){await env.DB.prepare('DELETE FROM projects WHERE id=? AND user_id=?').bind(pm[1],u.id).run();return out({ok:true},200,ch);}
const am=url.pathname.match(/^\/v1\/projects\/([0-9a-f-]{36})\/assets\/([a-zA-Z0-9._-]{1,180})(?:\/(\d+))?$/i);if(am){const [,pid,key,indexText]=am,owned=await env.DB.prepare('SELECT id FROM projects WHERE id=? AND user_id=?').bind(pid,u.id).first();if(!owned)return out({error:'PROJECT_NOT_FOUND'},404,ch);const asset=await env.DB.prepare('SELECT id,total_size,content_type,chunk_count,created_at,updated_at FROM cloud_assets WHERE user_id=? AND project_id=? AND asset_key=?').bind(u.id,pid,key).first();if(!indexText&&req.method==='PUT'){await limit(env,'asset-manifest:'+u.id,120,60);const d=await body(req,4096),size=Number(d.size),chunkCount=Number(d.chunkCount),contentType=String(d.contentType||'application/octet-stream').slice(0,160);if(!Number.isSafeInteger(size)||size<1||size>52428800||!Number.isInteger(chunkCount)||chunkCount!==Math.ceil(size/1500000))return out({error:'INVALID_ASSET_MANIFEST'},400,ch);const usage=await env.DB.prepare('SELECT COALESCE(SUM(total_size),0) AS bytes FROM cloud_assets WHERE user_id=?').bind(u.id).first(),used=Number(usage?.bytes||0),replacing=asset?Number(asset.total_size||0):0;if(used-replacing+size>CLOUD_ASSET_ACCOUNT_LIMIT)return out({error:'CLOUD_STORAGE_LIMIT',limit:CLOUD_ASSET_ACCOUNT_LIMIT,used},413,ch);const id=crypto.randomUUID(),t=now();if(asset)await env.DB.batch([env.DB.prepare('DELETE FROM cloud_asset_chunks WHERE asset_id=?').bind(asset.id),env.DB.prepare('UPDATE cloud_assets SET id=?,total_size=?,content_type=?,chunk_count=?,created_at=?,updated_at=? WHERE id=? AND user_id=?').bind(id,size,contentType,chunkCount,t,t,asset.id,u.id)]);else await env.DB.prepare('INSERT INTO cloud_assets(id,user_id,project_id,asset_key,total_size,content_type,chunk_count,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)').bind(id,u.id,pid,key,size,contentType,chunkCount,t,t).run();return out({ok:true,key,size,chunkSize:1500000,chunkCount},201,ch);}if(!indexText&&req.method==='GET'){if(!asset)return out({error:'ASSET_NOT_FOUND'},404,ch);const row=await env.DB.prepare('SELECT COUNT(*) AS uploaded FROM cloud_asset_chunks WHERE asset_id=?').bind(asset.id).first();return out({key,size:asset.total_size,contentType:asset.content_type,chunkSize:1500000,chunkCount:asset.chunk_count,uploadedChunks:row.uploaded,complete:row.uploaded===asset.chunk_count},200,ch);}if(!indexText&&req.method==='DELETE'){if(asset)await env.DB.batch([env.DB.prepare('DELETE FROM cloud_asset_chunks WHERE asset_id=?').bind(asset.id),env.DB.prepare('DELETE FROM cloud_assets WHERE id=? AND user_id=?').bind(asset.id,u.id)]);return out({ok:true},200,ch);}if(indexText&&asset&&['PUT','GET','DELETE'].includes(req.method)){const i=Number(indexText);if(!Number.isInteger(i)||i<0||i>=asset.chunk_count)return out({error:'INVALID_CHUNK_INDEX'},400,ch);if(req.method==='PUT'){const expected=i===asset.chunk_count-1?asset.total_size-i*1500000:1500000,declared=Number(req.headers.get('Content-Length')||0);if(declared!==expected)return out({error:'INVALID_CHUNK_SIZE',expected},400,ch);await limit(env,'asset-chunk:'+u.id,300,60);const data=new Uint8Array(await req.arrayBuffer());if(data.byteLength!==expected)return out({error:'INVALID_CHUNK_SIZE',expected},400,ch);await env.DB.prepare('INSERT INTO cloud_asset_chunks(asset_id,chunk_index,data,updated_at) VALUES(?,?,?,?) ON CONFLICT(asset_id,chunk_index) DO UPDATE SET data=excluded.data,updated_at=excluded.updated_at').bind(asset.id,i,data,now()).run();await env.DB.prepare('UPDATE cloud_assets SET updated_at=? WHERE id=?').bind(now(),asset.id).run();return out({ok:true,index:i,bytes:data.byteLength},201,ch);}if(req.method==='GET'){const row=await env.DB.prepare('SELECT data FROM cloud_asset_chunks WHERE asset_id=? AND chunk_index=?').bind(asset.id,i).first();if(!row)return out({error:'CHUNK_NOT_FOUND'},404,ch);return new Response(row.data,{headers:{...ch,'content-type':'application/octet-stream','cache-control':'private, no-store','content-length':String(row.data.byteLength)}});}await env.DB.prepare('DELETE FROM cloud_asset_chunks WHERE asset_id=? AND chunk_index=?').bind(asset.id,i).run();return out({ok:true,index:i},200,ch);}if(indexText&&req.method==='GET'&&!asset)return out({error:'ASSET_NOT_FOUND'},404,ch);}
return out({error:'NOT_FOUND'},404,ch);}catch(e){const m=String(e?.message||'INTERNAL_ERROR');if(m.includes('CLOUD_STORAGE_LIMIT'))return out({error:'CLOUD_STORAGE_LIMIT'},413,ch);if(m.includes('PROJECT_LIMIT_REACHED'))return out({error:'PROJECT_LIMIT_REACHED'},409,ch);const status=m==='RATE_LIMITED'?429:m==='INVALID_JSON'?400:m==='PAYLOAD_TOO_LARGE'?413:m.startsWith('EMAIL_')?503:500;return out({error:status===500?'INTERNAL_ERROR':m},status,ch);}}};