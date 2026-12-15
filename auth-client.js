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
  let mode="login";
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
  async function api(path,body){
    const response=await fetch("/api/auth/"+path,{method:"POST",credentials:"same-origin",headers:{"content-type":"application/json"},body:JSON.stringify(body)});
    const data=await response.json().catch(()=>({}));
    if(!response.ok)throw new Error(data.diagnostic?(data.error+" ("+data.diagnostic+")"):(data.error||"Unable to sign in."));
    return data;
  }
  async function checkSession(){
    try{
      const response=await fetch("/api/auth/me",{credentials:"same-origin",cache:"no-store"});
      if(!response.ok)throw new Error("Authentication service unavailable");
      const data=await response.json();
      if(data.authenticated&&data.user){
        gate.hidden=true;
        document.body.classList.remove("auth-locked");
        window.skyLeadUser=data.user;
        document.dispatchEvent(new CustomEvent("skylead:authenticated",{detail:data.user}));
      }else{
        gate.hidden=false;
        document.body.classList.add("auth-locked");
      }
    }catch(error){
      gate.hidden=false;
      document.body.classList.add("auth-locked");
      message.textContent="The sign-in service is not connected yet. Backend deployment is required before practice can begin.";
    }
  }
  form.addEventListener("submit",async function(event){
    event.preventDefault();
    submit.disabled=true;
    message.textContent="Please wait…";
    try{
      const data=await api(mode,{name:nameInput.value.trim(),email:emailInput.value.trim(),password:passwordInput.value});
      window.skyLeadUser=data.user;
      gate.hidden=true;
      document.body.classList.remove("auth-locked");
      document.dispatchEvent(new CustomEvent("skylead:authenticated",{detail:data.user}));
    }catch(error){message.textContent=error.message;}
    finally{submit.disabled=false;}
  });
  switcher.addEventListener("click",()=>setMode(mode==="login"?"register":"login"));
  document.getElementById("googleSignIn").addEventListener("click",()=>{location.href="/api/auth/google";});
  setMode("login");
  checkSession();
})();