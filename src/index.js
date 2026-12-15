const SESSION_TTL = 2592000;
const enc = new TextEncoder();
const json = (data, status=200, headers={}) => { const h=new Headers({"content-type":"application/json; charset=utf-8","cache-control":"no-store"}); for (const [k,v] of new Headers(headers)) h.append(k,v); return new Response(JSON.stringify(data),{status,headers:h}); };
const b64u = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/=/g,"").replace(/\+/g,"-").replace(/\//g,"_");
const unb64u = (s) => { const v=s.replace(/-/g,"+").replace(/_/g,"/"); return Uint8Array.from(atob(v+"=".repeat((4-v.length%4)%4)),c=>c.charCodeAt(0)); };
const random = (n=32) => b64u(crypto.getRandomValues(new Uint8Array(n)));
const sha = async (s) => b64u(await crypto.subtle.digest("SHA-256",enc.encode(s)));
const setCookie = (n,v,age) => n+"="+v+"; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age="+age;
const clearCookie = (n) => setCookie(n,"",0);
const getCookie = (r,n) => (r.headers.get("Cookie")||"").split(";").map(x=>x.trim()).find(x=>x.startsWith(n+"="))?.slice(n.length+1);
const userView = (u) => ({id:u.id,email:u.email,name:u.display_name||u.email.split("@")[0],createdAt:u.created_at,googleLinked:!!u.google_sub});

async function hashPassword(password,saltText) {
  const salt=saltText?unb64u(saltText):crypto.getRandomValues(new Uint8Array(16));
  const key=await crypto.subtle.importKey("raw",enc.encode(password),"PBKDF2",false,["deriveBits"]);
  const bits=await crypto.subtle.deriveBits({name:"PBKDF2",salt,iterations:100000,hash:"SHA-256"},key,256);
  return {salt:b64u(salt),hash:b64u(bits)};
}
async function session(db,userId,headers) {
  const token=random(), now=Math.floor(Date.now()/1000);
  await db.prepare("INSERT INTO sessions (token_hash,user_id,expires_at,created_at) VALUES (?,?,?,?)").bind(await sha(token),userId,now+SESSION_TTL,now).run();
  headers.append("set-cookie",setCookie("skylead_session",token,SESSION_TTL));
}
async function me(request,env) {
  const token=getCookie(request,"skylead_session");
  if(!token)return null;
  return await env.DB.prepare("SELECT users.id,users.email,users.display_name,users.created_at,users.google_sub FROM sessions JOIN users ON users.id=sessions.user_id WHERE sessions.token_hash=? AND sessions.expires_at>?")
    .bind(await sha(token),Math.floor(Date.now()/1000)).first();
}
async function limited(request,env,email,kind) {
  const ip=request.headers.get("CF-Connecting-IP")||"unknown", key=await sha(ip+":"+email+":"+kind);
  const now=Math.floor(Date.now()/1000), cutoff=now-600;
  await env.DB.prepare("INSERT INTO auth_rate_limits (rate_key,window_start,attempts) VALUES (?,?,1) ON CONFLICT(rate_key) DO UPDATE SET attempts=CASE WHEN window_start<? THEN 1 ELSE attempts+1 END,window_start=CASE WHEN window_start<? THEN ? ELSE window_start END")
    .bind(key,now,cutoff,cutoff,now).run();
  const row=await env.DB.prepare("SELECT attempts FROM auth_rate_limits WHERE rate_key=?").bind(key).first();
  return (row?.attempts||0)<=8;
}
async function googleClaims(token,clientId,nonce) {
  const p=token.split(".");
  if(p.length!==3)throw new Error("Bad token");
  const h=JSON.parse(new TextDecoder().decode(unb64u(p[0])));
  const c=JSON.parse(new TextDecoder().decode(unb64u(p[1])));
  if(h.alg!=="RS256"||!h.kid)throw new Error("Bad algorithm");
  const response=await fetch("https://www.googleapis.com/oauth2/v3/certs");
  if(!response.ok)throw new Error("Google keys unavailable");
  const keys=await response.json(), jwk=keys.keys.find(k=>k.kid===h.kid);
  if(!jwk)throw new Error("Unknown Google key");
  const key=await crypto.subtle.importKey("jwk",jwk,{name:"RSASSA-PKCS1-v1_5",hash:"SHA-256"},false,["verify"]);
  const valid=await crypto.subtle.verify("RSASSA-PKCS1-v1_5",key,unb64u(p[2]),enc.encode(p[0]+"."+p[1]));
  const now=Math.floor(Date.now()/1000);
  if(!valid||!["accounts.google.com","https://accounts.google.com"].includes(c.iss)||c.aud!==clientId||c.exp<now||c.iat>now+60||c.nonce!==nonce||c.email_verified!==true||!c.email)throw new Error("Google token verification failed");
  return c;
}

export default {
 async fetch(request,env) {
  const url=new URL(request.url), path=url.pathname;
  if(!path.startsWith("/api/"))return env.ASSETS.fetch(request);
  try {
   if(path==="/api/health"&&request.method==="GET")return json({ok:true,service:"SkyLead auth API"});
   if(request.method==="POST"&&request.headers.get("Origin")!==url.origin)return json({error:"Invalid request origin"},403);
   if(path==="/api/auth/me"&&request.method==="GET"){const u=await me(request,env);return json({authenticated:!!u,user:u?userView(u):null});}
   if(path==="/api/auth/register"&&request.method==="POST"){
    const b=await request.json(),email=String(b.email||"").trim().toLowerCase(),password=String(b.password||""),name=String(b.name||"").trim().slice(0,80);
    if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||email.length>254)return json({error:"Enter a valid email address."},400);
    if(password.length<10||password.length>128)return json({error:"Use a password between 10 and 128 characters."},400);
    if(!await limited(request,env,email,"register"))return json({error:"Too many attempts. Wait ten minutes."},429);
    if(await env.DB.prepare("SELECT id FROM users WHERE email=?").bind(email).first())return json({error:"An account with this email already exists. Please sign in."},409);
    const ph=await hashPassword(password),id=crypto.randomUUID(),now=Math.floor(Date.now()/1000);
    await env.DB.prepare("INSERT INTO users (id,email,password_hash,password_salt,display_name,created_at) VALUES (?,?,?,?,?,?)").bind(id,email,ph.hash,ph.salt,name||null,now).run();
    const headers=new Headers();await session(env.DB,id,headers);
    return json({authenticated:true,user:{id,email,name:name||email.split("@")[0],createdAt:now}},201,headers);
   }
   if(path==="/api/auth/login"&&request.method==="POST"){
    const b=await request.json(),email=String(b.email||"").trim().toLowerCase(),password=String(b.password||"");
    if(!await limited(request,env,email||"missing","login"))return json({error:"Too many attempts. Wait ten minutes."},429);
    const u=await env.DB.prepare("SELECT * FROM users WHERE email=?").bind(email).first();
    if(!u||!u.password_hash||!u.password_salt)return json({error:"Email or password is incorrect."},401);
    const ph=await hashPassword(password,u.password_salt);
    if(ph.hash!==u.password_hash)return json({error:"Email or password is incorrect."},401);
    const headers=new Headers();await session(env.DB,u.id,headers);
    return json({authenticated:true,user:userView(u)},200,headers);
   }
   if(path==="/api/auth/logout"&&request.method==="POST"){
    const token=getCookie(request,"skylead_session");
    if(token)await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha(token)).run();
    return json({ok:true},200,{"set-cookie":clearCookie("skylead_session")});
   }
   if(path==="/api/auth/google/link"&&request.method==="GET"){
    const current=await me(request,env);
    if(!current)return json({error:"Please sign in before linking Google."},401);
    if(current.google_sub)return json({error:"A Google account is already linked."},409);
    if(!env.GOOGLE_CLIENT_ID)return json({error:"Google sign-in is not configured yet."},503);
    const state=random(24),nonce=random(24),verifier=random(32),challenge=b64u(await crypto.subtle.digest("SHA-256",enc.encode(verifier)));
    const callback=new URL("/api/auth/google/callback",url.origin).href;
    const google=new URL("https://accounts.google.com/o/oauth2/v2/auth");
    google.search=new URLSearchParams({client_id:env.GOOGLE_CLIENT_ID,redirect_uri:callback,response_type:"code",scope:"openid email profile",state,nonce,code_challenge:challenge,code_challenge_method:"S256",prompt:"select_account"});
    const headers=new Headers({location:google.href});
    headers.append("set-cookie",setCookie("skylead_oauth_state",state,600));
    headers.append("set-cookie",setCookie("skylead_oauth_nonce",nonce,600));
    headers.append("set-cookie",setCookie("skylead_oauth_verifier",verifier,600));
    headers.append("set-cookie",setCookie("skylead_oauth_intent","link",600));
    return new Response(null,{status:302,headers});
   }
   if(path==="/api/auth/google"&&request.method==="GET"){
    if(!env.GOOGLE_CLIENT_ID)return json({error:"Google sign-in is not configured yet."},503);
    const state=random(24),nonce=random(24),verifier=random(32),challenge=b64u(await crypto.subtle.digest("SHA-256",enc.encode(verifier)));
    const callback=new URL("/api/auth/google/callback",url.origin).href;
    const google=new URL("https://accounts.google.com/o/oauth2/v2/auth");
    google.search=new URLSearchParams({client_id:env.GOOGLE_CLIENT_ID,redirect_uri:callback,response_type:"code",scope:"openid email profile",state,nonce,code_challenge:challenge,code_challenge_method:"S256"});
    const headers=new Headers({location:google.href});
    headers.append("set-cookie",setCookie("skylead_oauth_state",state,600));
    headers.append("set-cookie",setCookie("skylead_oauth_nonce",nonce,600));
    headers.append("set-cookie",setCookie("skylead_oauth_verifier",verifier,600));
    headers.append("set-cookie",setCookie("skylead_oauth_intent","login",600));
    return new Response(null,{status:302,headers});
   }
   if(path==="/api/auth/google/callback"&&request.method==="GET"){
    const state=url.searchParams.get("state"),code=url.searchParams.get("code"),saved=getCookie(request,"skylead_oauth_state"),nonce=getCookie(request,"skylead_oauth_nonce"),verifier=getCookie(request,"skylead_oauth_verifier");
    if(!state||state!==saved||!nonce||!verifier||!code)return json({error:"Google sign-in expired. Try again."},400);
    const callback=new URL("/api/auth/google/callback",url.origin).href;
    const tokenRes=await fetch("https://oauth2.googleapis.com/token",{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded"},body:new URLSearchParams({code,client_id:env.GOOGLE_CLIENT_ID,client_secret:env.GOOGLE_CLIENT_SECRET,redirect_uri:callback,grant_type:"authorization_code",code_verifier:verifier})});
    if(!tokenRes.ok)return json({error:"Google sign-in could not be completed."},401);
    const tokens=await tokenRes.json(),claims=await googleClaims(tokens.id_token,env.GOOGLE_CLIENT_ID,nonce);
    if(getCookie(request,"skylead_oauth_intent")==="link"){
     const current=await me(request,env);
     if(!current)return json({error:"Your SkyLead session expired. Sign in and try linking again."},401);
     const owner=await env.DB.prepare("SELECT id FROM users WHERE google_sub=?").bind(claims.sub).first();
     if(owner&&owner.id!==current.id)return json({error:"That Google account is already linked to another SkyLead account."},409);
     if(current.google_sub&&current.google_sub!==claims.sub)return json({error:"A different Google account is already linked."},409);
     await env.DB.prepare("UPDATE users SET google_sub=? WHERE id=?").bind(claims.sub,current.id).run();
     const headers=new Headers({location:"/?google_linked=1"});
     for(const n of ["skylead_oauth_state","skylead_oauth_nonce","skylead_oauth_verifier","skylead_oauth_intent"])headers.append("set-cookie",clearCookie(n));
     return new Response(null,{status:302,headers});
    }
    const email=String(claims.email).toLowerCase(),now=Math.floor(Date.now()/1000);
    let u=await env.DB.prepare("SELECT * FROM users WHERE email=?").bind(email).first();
    if(u&&u.google_sub&&u.google_sub!==claims.sub)return json({error:"This email is linked to another Google account."},409);
    if(!u){const id=crypto.randomUUID();await env.DB.prepare("INSERT INTO users (id,email,google_sub,display_name,created_at) VALUES (?,?,?,?,?)").bind(id,email,claims.sub,claims.name||null,now).run();u={id,email,display_name:claims.name||null,created_at:now};}
    else if(!u.google_sub)await env.DB.prepare("UPDATE users SET google_sub=?,display_name=COALESCE(display_name,?) WHERE id=?").bind(claims.sub,claims.name||null,u.id).run();
    const headers=new Headers({location:"/"});await session(env.DB,u.id,headers);
    for(const n of ["skylead_oauth_state","skylead_oauth_nonce","skylead_oauth_verifier","skylead_oauth_intent"])headers.append("set-cookie",clearCookie(n));
    return new Response(null,{status:302,headers});
   }
   return json({error:"Not found"},404);
  } catch(e) { console.error("SkyLead auth failure:", e?.stack || e); return json({error:"The authentication service encountered an error."},500); }
 }
};