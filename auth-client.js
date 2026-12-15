(function () {
  const gate=document.getElementById("authGate");
  if(!gate)return;
  const form=document.getElementById("authForm");
  const title=document.getElementById("authTitle");
  const submit=document.getElementById("authSubmit");
  const switcher=document.getElementById("authSwitch");
  const message=document.getElementById("authMessage");
  const nameField=document.getElementById("authNameField");
  const nameInput=document.getElementById("authName");
  const emailInput=document.getElementById("authEmail");
  const passwordInput=document.getElementById("authPassword");
  const topActions=document.querySelector(".top-actions");
  let mode="login",accountUser=null;
  function setMode(next){
    mode=next;
    const registering=mode==="register";
    title.textContent=registering?"Create your account":"Welcome back";
    submit.textContent=registering?"Create account":"Sign in";
    switcher.textContent=registering?"Already have an account? Sign in":"New here? Create an account";
    nameField.hidden=!registering;
    nameInput.required=registering;
    passwordInput.autocomplete=registering?"new-password":"current-password";
    message.textContent="";
  }
  function buildAccountUI(){
    if(!topActions||document.getElementById("skyAccountButton"))return;
    const style=document.createElement("style");
    style.textContent=`
      #skyAccountButton{padding:9px 13px;border:1px solid #40516a;border-radius:11px;background:#172234;color:#edf3fb;font-weight:750;font-size:13px}
      #skyAccountButton:hover{border-color:#86b6ff}
      #skyAccountOverlay{position:fixed;inset:0;z-index:9000;display:none;place-items:center;padding:18px;background:#05080edb;backdrop-filter:blur(12px)}
      #skyAccountOverlay.open{display:grid}
      .sky-account-card{width:min(100%,430px);padding:25px;border:1px solid #344154;border-radius:20px;background:#111a27;color:#edf3fb;box-shadow:0 24px 80px #000a}
      @media(prefers-reduced-motion:no-preference){#skyAccountOverlay.open{animation:skyAccountFade .22s ease both}#skyAccountOverlay.open .sky-account-card{animation:skyAccountRise .34s cubic-bezier(.2,.8,.2,1) both}#skyAccountButton{transition:transform .18s,border-color .18s,box-shadow .18s}#skyAccountButton:hover{transform:translateY(-2px);box-shadow:0 7px 22px #0005}}
      @keyframes skyAccountFade{from{opacity:0}to{opacity:1}}
      @keyframes skyAccountRise{from{opacity:0;transform:translateY(15px) scale(.98)}to{opacity:1;transform:translateY(0) scale(1)}}
      @media(prefers-reduced-motion:reduce){#skyAccountOverlay.open,#skyAccountOverlay.open .sky-account-card,#skyAccountButton{animation:none!important;transition:none!important}}
      .sky-account-head{display:flex;justify-content:space-between;align-items:center;gap:12px}
      .sky-account-card h2{margin:0;font-size:23px}
      .sky-account-close{padding:6px 10px}
      .sky-account-label{margin:22px 0 4px;color:#91a0b4;font-size:11px;font-weight:800;letter-spacing:.12em;text-transform:uppercase}
      .sky-account-value{overflow-wrap:anywhere;font-size:15px}
      .sky-account-note{color:#91a0b4;font-size:12px;margin-top:18px}
      #skyLogoutButton{width:100%;margin-top:22px;background:#3a1d25;border-color:#793847;color:#ffdce1}
      #skyGoogleLinkButton{width:100%;margin-top:12px;border:1px solid #40516a;border-radius:10px;padding:11px;background:#172234;color:#edf3fb;font-weight:700}#skyGoogleLinkButton:disabled{opacity:.7}
      @media(max-width:520px){.top-actions{gap:7px;flex-wrap:wrap;justify-content:flex-end}#skyAccountButton{padding:8px 10px}}
    `;
    document.head.append(style);
    const button=document.createElement("button");
    button.id="skyAccountButton";button.type="button";button.textContent="My account";
    button.addEventListener("click",openAccount);
    const overlay=document.createElement("div");
    overlay.id="skyAccountOverlay";
    overlay.innerHTML='<section class="sky-account-card" role="dialog" aria-modal="true" aria-labelledby="skyAccountTitle"><div class="sky-account-head"><h2 id="skyAccountTitle">Your account</h2><button class="sky-account-close" id="skyAccountClose" type="button" aria-label="Close">✕</button></div><div class="sky-account-label">Name</div><div class="sky-account-value" id="skyAccountName"></div><div class="sky-account-label">Email address</div><div class="sky-account-value" id="skyAccountEmail"></div><div class="sky-account-label">Member since</div><div class="sky-account-value" id="skyAccountCreated"></div><div class="sky-account-label">Google account</div><div class="sky-account-value" id="skyGoogleStatus"></div><button id="skyGoogleLinkButton" type="button">Link Google account</button><p class="sky-account-note">Your SkyLead practice account.</p><button id="skyLogoutButton" type="button">Sign out</button></section>';
    document.body.append(overlay);
    topActions.insertBefore(button,topActions.firstChild);
    document.getElementById("skyAccountClose").addEventListener("click",closeAccount);
    overlay.addEventListener("click",event=>{if(event.target===overlay)closeAccount();});
    document.getElementById("skyLogoutButton").addEventListener("click",logout);
    document.getElementById("skyGoogleLinkButton").addEventListener("click",()=>{location.href="/api/auth/google/link";});
  }
  function openAccount(){
    if(!accountUser)return;
    document.getElementById("skyAccountName").textContent=accountUser.name||"SkyLead member";
    document.getElementById("skyAccountEmail").textContent=accountUser.email||"";
    const date=accountUser.createdAt?new Date(Number(accountUser.createdAt)*1000):null;
    document.getElementById("skyAccountCreated").textContent=date&&!Number.isNaN(date.getTime())?date.toLocaleDateString(undefined,{year:"numeric",month:"long",day:"numeric"}):"";
    document.getElementById("skyGoogleStatus").textContent=accountUser.googleLinked?"A Google account is linked.":"No Google account linked.";
    const linkButton=document.getElementById("skyGoogleLinkButton");linkButton.hidden=!!accountUser.googleLinked;
    document.getElementById("skyAccountOverlay").classList.add("open");
  }
  function closeAccount(){document.getElementById("skyAccountOverlay")?.classList.remove("open");}
  function showAuthenticatedUser(user){
    accountUser=user;window.skyLeadUser=user;
    gate.hidden=true;gate.classList.remove("auth-checking");document.body.classList.remove("auth-locked");
    buildAccountUI();
    document.dispatchEvent(new CustomEvent("skylead:authenticated",{detail:user}));
  }
  async function api(path,body){
    const response=await fetch("/api/auth/"+path,{method:"POST",credentials:"same-origin",headers:{"content-type":"application/json"},body:JSON.stringify(body)});
    const data=await response.json().catch(()=>({}));
    if(!response.ok)throw new Error(data.error||"Unable to sign in.");
    return data;
  }
  async function checkSession(){
    try{
      const response=await fetch("/api/auth/me",{credentials:"same-origin",cache:"no-store"});
      if(!response.ok)throw new Error("Authentication service unavailable");
      const data=await response.json();
      if(data.authenticated&&data.user){showAuthenticatedUser(data.user);if(new URLSearchParams(location.search).has("google_linked")){openAccount();history.replaceState(null,"",location.pathname+location.hash);}}
      else{
        accountUser=null;
        document.getElementById("skyAccountButton")?.remove();
        gate.hidden=false;gate.classList.remove("auth-checking");document.body.classList.add("auth-locked");
      }
    }catch(error){
      gate.hidden=false;gate.classList.remove("auth-checking");document.body.classList.add("auth-locked");
      message.textContent="The sign-in service is unavailable. Please refresh and try again.";
    }
  }
  async function logout(){
    const button=document.getElementById("skyLogoutButton");
    button.disabled=true;button.textContent="Signing out…";
    try{
      await api("logout",{});
      closeAccount();accountUser=null;window.skyLeadUser=null;
      document.getElementById("skyAccountButton")?.remove();
      gate.hidden=false;document.body.classList.add("auth-locked");
      setMode("login");message.textContent="You have been signed out.";
    }catch(error){button.disabled=false;button.textContent="Sign out";alert("Could not sign out. Please try again.");}
  }
  form.addEventListener("submit",async function(event){
    event.preventDefault();submit.disabled=true;message.textContent="Please wait…";
    try{
      const data=await api(mode,{name:nameInput.value.trim(),email:emailInput.value.trim(),password:passwordInput.value});
      if(!data.user)throw new Error("Account response was incomplete. Please try again.");
      showAuthenticatedUser(data.user);
    }catch(error){message.textContent=error.message;}
    finally{submit.disabled=false;}
  });
  switcher.addEventListener("click",()=>setMode(mode==="login"?"register":"login"));
  document.getElementById("googleSignIn").addEventListener("click",()=>{location.href="/api/auth/google";});
  setMode("login");
  checkSession();
})();