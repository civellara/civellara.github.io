const test=require("node:test");
const assert=require("node:assert/strict");
const fs=require("node:fs");
const path=require("node:path");
const {spawnSync}=require("node:child_process");
const root=path.resolve(__dirname,"..");
const read=name=>fs.readFileSync(path.join(root,name),"utf8");
function moduleSource(html){
  const match=html.match(/<script type="module">([\s\S]*?)<\/script>/i);
  assert.ok(match,"Firebase module script must exist");
  return match[1];
}
test("login and registration Firebase projects stay aligned",()=>{
  const login=read("login.html"),register=read("register.html");
  for(const key of ["apiKey","authDomain","projectId","messagingSenderId","appId"]){
    const extract=source=>source.match(new RegExp(key+"\\s*:\\s*[\"']([^\"']+)[\"']"))?.[1];
    assert.ok(extract(login),key+" in login");
    assert.equal(extract(register),extract(login),key+" must match");
  }
});
test("registration validates profile photo only after defining its error message element",()=>{
  const source=moduleSource(read("register.html"));
  const validation=source.indexOf("if (profilePhotoUrl &&");
  const declaration=source.indexOf("const errorMsg = document.getElementById('error-msg')");
  assert.ok(declaration>=0&&validation>declaration);
});
test("registration persists the account and distinguishes post-creation failures",()=>{
  const source=moduleSource(read("register.html"));
  assert.ok(source.includes("await setPersistence(auth, browserLocalPersistence)"));
  assert.ok(source.includes("let createdUser = null"));
  assert.ok(source.includes("createdUser = user"));
  assert.ok(source.includes("if (createdUser)"));
  assert.ok(source.includes("Do not register again"));
});
test("login does not sign out a user for unrelated downstream failures",()=>{
  const source=moduleSource(read("login.html"));
  const submitHandler=source.slice(source.indexOf("document.getElementById('login-form').addEventListener"));
  const catchStart=submitHandler.indexOf("} catch (error) {");
  const catchEnd=submitHandler.indexOf("\n            }\n        });",catchStart);
  assert.ok(catchStart>=0&&catchEnd>catchStart,"login submit catch block must exist");
  const catchBlock=submitHandler.slice(catchStart,catchEnd);
  assert.ok(!catchBlock.includes("signOut(auth)"),"unrelated downstream failures must not sign the user out");
  assert.ok(source.includes("await setPersistence(auth, browserLocalPersistence)"));
});
test("Firebase login and registration module scripts parse",()=>{
  for(const name of ["login.html","register.html"]){
    const temp=path.join(require("node:os").tmpdir(),"civellara-"+name+".mjs");
    fs.writeFileSync(temp,moduleSource(read(name)));
    const result=spawnSync(process.execPath,["--check",temp],{encoding:"utf8"});
    fs.unlinkSync(temp);
    assert.equal(result.status,0,name+": "+result.stderr);
  }
});

test("registration keeps the new Firebase session active for email verification",()=>{
  const source=moduleSource(read("register.html"));
  assert.ok(source.includes("await sendEmailVerification(user, { url: window.location.origin + \"/verify-email.html\", handleCodeInApp: false })"));
  assert.ok(source.includes("window.location.href = \"./verify-email.html?sent=1\""));
  assert.ok(!source.includes("signOut(auth)"),"registration must not sign out before the verification page checks the current user");
  const verify=read("verify-email.js");
  assert.ok(verify.includes("onAuthStateChanged(auth"));
  assert.ok(verify.includes("await auth.currentUser.reload()"));
  assert.ok(verify.includes("auth.currentUser.emailVerified"));
});

test("registration searches HTML language options using an array conversion",()=>{
  const source=moduleSource(read("register.html"));
  assert.ok(source.includes("Array.from(languageSelect.options).find(option => option.value.toLowerCase() === browserMatch)"));
  assert.ok(!source.includes("languageSelect.options.find("),"HTMLOptionsCollection does not implement Array.find");
});


test("verification page uses the same Firebase SDK and explicit Civellara continue URL",()=>{
  const verify=read("verify-email.js");
  assert.ok(verify.includes("/firebasejs/13.5.1/firebase-app.js"));
  assert.ok(verify.includes("/firebasejs/13.5.1/firebase-auth.js"));
  assert.ok(verify.includes("sendEmailVerification(auth.currentUser,{url:window.location.origin+'/verify-email.html',handleCodeInApp:false})"));
});


test("unverified login resend uses the approved Civellara verification return URL",()=>{
  const source=moduleSource(read("login.html"));
  assert.ok(source.includes('sendEmailVerification(credential.user, { url: window.location.origin + "/verify-email.html", handleCodeInApp: false })'));
});
