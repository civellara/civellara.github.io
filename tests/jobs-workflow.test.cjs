const test=require('node:test');const assert=require('node:assert/strict');const fs=require('node:fs');const path=require('node:path');
const root=path.join(__dirname,'..');
const jobsApi=fs.readFileSync(path.join(root,'workers','civellara-jobs-api','worker.js'),'utf8');
const jobsUi=fs.readFileSync(path.join(root,'jobs.js'),'utf8');
const jobsPage=fs.readFileSync(path.join(root,'jobs.html'),'utf8');
const login=fs.readFileSync(path.join(root,'login.html'),'utf8');
const verify=fs.readFileSync(path.join(root,'verify-email.js'),'utf8');
const register=fs.readFileSync(path.join(root,'register.html'),'utf8');
const dashboard=fs.readFileSync(path.join(root,'dashboard.html'),'utf8');
const home=fs.readFileSync(path.join(root,'index.html'),'utf8');
const admin=fs.readFileSync(path.join(root,'admin.html'),'utf8');

test('employer registration metadata is persisted before email verification',()=>{
 assert.ok(register.includes('accountType: accountType'));
 assert.ok(register.includes('accountType==="employer" ? { employerProfile: { status: "profile_incomplete"'));
 assert.ok(register.includes('./verify-email.html?sent=1'));
});
test('email verification routes employers and freelancers into Jobs & Talent',()=>{
 assert.ok(verify.includes("type==='employer'?'./jobs.html?view=employer'"));
 assert.ok(verify.includes("type==='freelancer'?'./jobs.html?view=profile'"));
 assert.ok(verify.includes('getDoc(doc(db,\'users\',auth.currentUser.uid))'));
});
test('login routes employer accounts to employer workspace and freelancers to profile',()=>{
 assert.ok(login.includes('accountType==="employer"?"./jobs.html?view=employer"'));
 assert.ok(login.includes('accountType==="freelancer"?"./jobs.html?view=profile"'));
});
test('employer workspace can be opened directly after login and initializes employer profile',()=>{
 assert.ok(jobsUi.includes("new URLSearchParams(location.search).get('view')==='employer'"));
 assert.ok(jobsUi.includes("$('profileType').value='employer'"));
 assert.ok(jobsUi.includes('loadEmployerCompanies()'));
 assert.ok(jobsPage.includes('id="employerView"'));
 assert.ok(jobsPage.includes('Open Company Workspace to register a company'));
});
test('employer must be an active member of a verified company before profile or job creation',()=>{
 assert.ok(jobsApi.includes("m.company_status!=='verified'"));
 assert.ok(jobsApi.includes("Only an active member of a verified Civellara company can create an employer profile."));
 assert.ok(jobsApi.includes("Only active managers of a verified Civellara company can review applicants."));
 assert.ok(jobsApi.includes("Choose a verified company that you actively manage."));
});
test('job submissions remain private until administrator approval',()=>{
 assert.ok(jobsApi.includes("'pending_review'"));
 assert.ok(jobsApi.includes("j.status='published' AND c.status='verified'"));
 assert.ok(jobsApi.includes("status==='published'?'Your vacancy"));
 assert.ok(jobsApi.includes("['published','rejected'].includes(status)"));
});
test('job applications require freelancer profile and cannot be made to own company vacancies',()=>{
 assert.ok(jobsApi.includes("profile_type='freelancer'"));
 assert.ok(jobsApi.includes('Company members cannot apply to their own company vacancy.'));
 assert.ok(jobsApi.includes('UNIQUE(job_id,applicant_uid)'));
});
test('job moderation queue is linked from the Admin Control Centre',()=>{
 assert.ok(admin.includes('id="admin-job-review"'));
 assert.ok(admin.includes('./jobs.html?view=employer#jobModerationPanel'));
 assert.ok(jobsUi.includes('/api/jobs/admin/pending'));
});
test('Jobs & Talent is discoverable from dashboard and public homepage',()=>{
 assert.ok(dashboard.includes('href="./jobs.html" class="nav-item"'));
 assert.ok(home.includes('href="./jobs.html">Jobs &amp; Talent</a>'));
});
test('deployed Jobs API source is maintained in the repository and authenticates Firebase ID tokens',()=>{
 assert.ok(jobsApi.includes("Civellara Jobs & Talent"));
 assert.ok(jobsApi.includes('securetoken@system.gserviceaccount.com'));
 assert.ok(jobsApi.includes("c.email_verified!==true"));
 assert.ok(jobsApi.includes("if(!await isAdmin(u,DB))return json({error:'Administrator access required.'},403,headers)"));
});
