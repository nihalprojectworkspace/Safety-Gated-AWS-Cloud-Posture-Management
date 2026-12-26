const HTML = __HTML__;
const APP = __APP__;
const LOGIN = `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>CSPM Login</title><style>body{background:#111827;color:#e5e7eb;font:16px system-ui;display:grid;place-items:center;min-height:95vh}form{background:#1f2937;padding:32px;border-radius:12px;width:280px}input,button{box-sizing:border-box;width:100%;padding:12px;margin:8px 0;border-radius:6px;border:1px solid #64748b}button{background:#2563eb;color:white;cursor:pointer}p{color:#94a3b8}</style></head><body><form action="/login" method="post"><h2>CSPM Dashboard</h2><p>Sign in to view audit records.</p><label>Username<input name="username" autocomplete="username" required maxlength="100"></label><label>Password<input name="password" type="password" autocomplete="current-password" required maxlength="256"></label><button>Sign in</button>__ERROR__</form></body></html>`;
const enc = new TextEncoder();
const cookieName = '__Host-cspm';
function b64(bytes) { return btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/=/g,'').replace(/\+/g,'-').replace(/\//g,'_'); }
function unb64(text) { return Uint8Array.from(atob(text.replace(/-/g,'+').replace(/_/g,'/')), c=>c.charCodeAt(0)); }
async function key(secret) { return crypto.subtle.importKey('raw',enc.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign','verify']); }
async function sign(secret,message) { return b64(await crypto.subtle.sign('HMAC',await key(secret),enc.encode(message))); }
async function verify(secret,message,sig) { try { return await crypto.subtle.verify('HMAC',await key(secret),unb64(sig),enc.encode(message)); } catch { return false; } }
async function hash(text) { return [...new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(text)))].map(x=>x.toString(16).padStart(2,'0')).join(''); }
async function passwordMatches(password,verifier) {
 const [scheme,iterations,salt,expected,...extra]=String(verifier).split('$');
 if(scheme!=='pbkdf2_sha256'||iterations!=='100000'||extra.length||unb64(salt).length!==32||unb64(expected).length!==32)throw Error('Invalid verifier');
 const material=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveBits']);
 const derived=await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:unb64(salt),iterations:100000},material,256);
 return equal(b64(derived),expected);
}
function equal(a,b) { if(a.length!==b.length)return false;let x=0;for(let i=0;i<a.length;i++)x|=a.charCodeAt(i)^b.charCodeAt(i);return x===0; }
function response(body,status=200,extra={}) { return new Response(body,{status,headers:{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'same-origin','Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",...extra}}); }
function redirect(path,extra={}) { return response(null,303,{Location:path,...extra}); }
function cookie(value,age) { return `${cookieName}=${value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${age}`; }
async function authenticated(request,env) {
 try {
  const value=(request.headers.get('Cookie')||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(cookieName+'='))?.slice(cookieName.length+1);
  if(!value||value.length>2048)return false;
  const [body,sig,...rest]=value.split('.');
  if(rest.length||!sig||!await verify(env.SESSION_SECRET,body,sig))return false;
  const claims=JSON.parse(new TextDecoder().decode(unb64(body))),now=Math.floor(Date.now()/1000);
  return claims.v===env.AUTH_VERSION&&claims.sub===env.DASHBOARD_USERNAME&&Number.isInteger(claims.exp)&&Number.isInteger(claims.iat)&&claims.exp>now&&claims.iat<=now+30&&claims.exp-claims.iat===3600;
 } catch { return false; }
}
export default {
 async fetch(request,env) {
  const url=new URL(request.url),path=url.pathname;
  if (!env.SESSION_SECRET || env.SESSION_SECRET.length<32 || !env.AUTH_VERSION) return response('Authentication unavailable',503);
  if(path==='/login') {
   if(request.method==='GET')return response(LOGIN.replace('__ERROR__',''));
   if(request.method!=='POST')return response('Method not allowed',405);
   if(request.headers.get('Origin')!==url.origin)return response('Forbidden',403);
   if(!request.headers.get('Content-Type')?.startsWith('application/x-www-form-urlencoded'))return response('Unsupported content type',415);
   try {
    const ip=request.headers.get('CF-Connecting-IP');
    if(!ip) return response('Authentication unavailable',503);
    const target=new URL(env.AWS_API_URL);target.pathname='/login-limit';target.search='?client='+await hash(ip);
    const timestamp=String(Math.floor(Date.now()/1000));
    const signature=await sign(env.API_SIGNING_SECRET,'GET\n'+target.pathname+target.search+'\n'+timestamp);
    const limited=await fetch(target,{redirect:'manual',headers:{'X-CSPM-Timestamp':timestamp,'X-CSPM-Signature':signature},signal:AbortSignal.timeout(10000)});
    if(limited.status===429)return response('Too many attempts',429,{'Retry-After':'60'});
    if(!limited.ok || !(await limited.json()).allowed)return response('Authentication unavailable',503);
   } catch { return response('Authentication unavailable',503); }
   if(Number(request.headers.get('Content-Length')||0)>4096)return response('Request too large',413);
   const reader=request.body?.getReader();let body='',size=0;
   if(reader) { const decoder=new TextDecoder(); while(true) { const chunk=await reader.read(); if(chunk.done)break;size+=chunk.value.byteLength;if(size>4096){await reader.cancel();return response('Request too large',413);}body+=decoder.decode(chunk.value,{stream:true}); }body+=decoder.decode(); }

   const form=new URLSearchParams(body),username=form.get('username')||'',password=form.get('password')||'';
   let valid=false;
   try { valid=await passwordMatches(password,env.PASSWORD_VERIFIER); } catch { return response('Authentication unavailable',503); }
   valid=valid && equal(await hash(username),await hash(env.DASHBOARD_USERNAME)) && password.length<=256 && username.length<=100;
   if(!valid)return response(LOGIN.replace('__ERROR__','<p>Invalid username or password.</p>'),401);
   const now=Math.floor(Date.now()/1000),payload=b64(enc.encode(JSON.stringify({sub:env.DASHBOARD_USERNAME,v:env.AUTH_VERSION,iat:now,exp:now+3600})));
   return redirect('/',{'Set-Cookie':cookie(payload+'.'+await sign(env.SESSION_SECRET,payload),3600)});
  }
  if(path==='/logout') {
   if(request.method!=='POST')return response('Method not allowed',405);
   if(request.headers.get('Origin')!==url.origin)return response('Forbidden',403);
   return redirect('/login',{'Set-Cookie':cookie('',0)});
  }
  if(!await authenticated(request,env))return path==='/api/logs'?response(JSON.stringify({error:'Sign in required'}),401,{'Content-Type':'application/json'}):redirect('/login');
  if(request.method!=='GET'&&request.method!=='HEAD')return response('Method not allowed',405);
  if(path==='/api/logs') {
   if(request.method!=='GET')return response('Method not allowed',405);
   try {
    const timestamp=String(Math.floor(Date.now()/1000));
    const target=new URL(env.AWS_API_URL);
    target.pathname=url.searchParams.has('health')?'/health':url.searchParams.has('observations')?'/observations':url.searchParams.has('id')?'/episode':'/findings';
    for(const key of ['id','cursor'])if(url.searchParams.has(key))target.searchParams.set(key,url.searchParams.get(key));
    target.searchParams.sort();
    const signature=await sign(env.API_SIGNING_SECRET,'GET\n'+target.pathname+target.search+'\n'+timestamp);
    const upstream=await fetch(target.toString(),{method:'GET',redirect:'manual',headers:{'X-CSPM-Timestamp':timestamp,'X-CSPM-Signature':signature},signal:AbortSignal.timeout(35000)});
    if (upstream.status >= 300 && upstream.status < 400) throw new Error('AWS API returned an unexpected redirect');
    return response(upstream.body,upstream.status,{'Content-Type':'application/json; charset=utf-8'});
   } catch (error) {console.error('Dashboard API fetch failed:', error.name, error.message);return response(JSON.stringify({error:'AWS API unavailable'}),502,{'Content-Type':'application/json'});}
  }
  if(!['/','/index.html','/app.js'].includes(path))return response('Not found',404);
  return response(request.method==='HEAD'?null:(path==='/app.js'?APP:HTML),200,{'Content-Type':path==='/app.js'?'text/javascript; charset=utf-8':'text/html; charset=utf-8'});
 }
};
