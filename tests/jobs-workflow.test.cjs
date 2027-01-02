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

test('employer onboarding is separate from personal, company and freelancer registration',()=>{
 assert.ok(!register.includes('value="employer"'));
 assert.ok(!register.includes('accountType==="employer"'));
 assert.ok(register.includes('data-account-type="individual"'));
 assert.ok(register.includes('data-account-type="company"'));
 assert.ok(register.includes('data-account-type="freelancer"'));
 assert.ok(jobsPage.includes('You may apply as an individual'));
 assert.ok(jobsPage.includes('Civellara will use your contact details to verify your employer profile'));
});
test('employer access is available from Jobs & Talent without an employer registration account type',()=>{
 assert.ok(jobsPage.includes('For employers'));
 assert.ok(jobsPage.includes('Employer verification and job approval are separate decisions'));
 assert.ok(dashboard.includes('jobs.html'));
});
test('individual employer workspace does not require a company',()=>{
 assert.ok(jobsPage.includes('You may apply as an individual'));
 assert.ok(jobsPage.includes('Employer verification and job approval are separate decisions'));
 assert.ok(jobsPage.includes('id="employerJobStatus"'));
 assert.ok(jobsUi.includes("showEmployerStatus('not_submitted')"));
 assert.ok(!jobsPage.includes('id="employerCompany"'));
 assert.ok(!jobsPage.includes('id="jobCompany"'));
 assert.ok(jobsUi.includes("organization_name:$('organization').value.trim()"));
});
test('employer verification is a distinct server-controlled status',()=>{
 assert.ok(jobsApi.includes("verification_status TEXT NOT NULL DEFAULT 'pending_review'"));
 assert.ok(jobsApi.includes("existing.verification_status==='verified'?'verified':'pending_review'"));
 assert.ok(jobsApi.includes("verification_status!=='verified'"));
 assert.ok(jobsApi.includes("Your employer account must first be verified by Civellara."));
 assert.ok(jobsApi.includes("/api/jobs/admin/employers/"));
});
test('only verified employers can submit individual jobs and each job starts pending review',()=>{
 assert.ok(jobsApi.includes("company_id,posted_by_uid,title,description"));
 assert.ok(jobsApi.includes("'individual:'+u.uid"));
 assert.ok(jobsApi.includes("VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,'pending_review'"));
 assert.ok(jobsApi.includes("Job opportunity submitted. Its status is Pending Review"));
});
test('public jobs include approved individual-employer posts, verified legacy guest posts and verified-company posts',()=>{
 assert.ok(jobsApi.includes("j.company_id LIKE 'guest:%' AND g.verification_status='verified'"));
 assert.ok(jobsApi.includes("job.verification_status!=='verified'"));
 assert.ok(jobsApi.includes('Verify the employer before approving the job.'));
});
test('employers can see only their own jobs and manage their applications',()=>{
 assert.ok(jobsApi.includes("WHERE j.posted_by_uid=? ORDER BY j.created_at DESC LIMIT 100"));
 assert.ok(jobsApi.includes("job.posted_by_uid===u.uid&&p?.verification_status==='verified'"));
 assert.ok(jobsApi.includes("a.posted_by_uid===u.uid&&p?.verification_status==='verified'"));
});
test('any signed-in account can apply without a freelancer profile and self or duplicate applications are blocked',()=>{
 assert.ok(!jobsApi.includes("profile_type='freelancer'"));
 assert.ok(!jobsApi.includes("Create and save your freelancer / job-seeker profile before applying."));
 assert.ok(jobsApi.includes("You cannot apply to your own vacancy."));
 assert.ok(jobsApi.includes('UNIQUE(job_id,applicant_uid)'));
 assert.ok(jobsApi.includes('LEFT JOIN job_profiles p ON p.user_uid=a.applicant_uid'));
});
test('admin queue reviews employer verification and job approval separately',()=>{
 assert.ok(jobsApi.includes("verification_status='pending_review' ORDER BY updated_at ASC"));
 assert.ok(jobsApi.includes("status==='verified'?'Employer account verified."));
 assert.ok(jobsApi.includes("['published','rejected'].includes(status)"));
 assert.ok(jobsUi.includes('Employer verification requests'));
 assert.ok(jobsUi.includes('Job opportunities awaiting review'));
 assert.ok(jobsUi.includes('data-employer-review'));
 assert.ok(admin.includes('./jobs.html?view=employer#jobModerationPanel'));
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

test('employer and job drafts survive sign-in and are restored before submission',()=>{
 assert.ok(jobsUi.includes("civellara_professional_profile_draft_'+user.uid"));
 assert.ok(jobsUi.includes("Your private profile draft for this account has been restored"));
 assert.ok(jobsUi.includes('function restoreJobDraft()'));
 assert.ok(jobsUi.includes("civellara_job_submission_draft_'+user.uid"));
 assert.ok(jobsUi.includes("localStorage.removeItem('civellara_job_submission_draft_'+user.uid)"));
});

test('signed-in employer actions wait for Firebase to resolve the persisted session',()=>{
 assert.ok(jobsUi.includes('const authReady=new Promise(resolve=>{resolveAuthReady=resolve})'));
 assert.ok(jobsUi.includes('firebasejs/13.5.1/firebase-auth.js'));
 assert.ok(jobsPage.includes('id="jobsLoginLink"'));
 assert.ok(jobsPage.includes('id="jobsSignedInLabel"'));
 assert.ok(jobsPage.includes('id="jobsSignOut"'));
 assert.ok(jobsUi.includes('function updateJobsAuthControl(u)'));
 assert.ok(jobsUi.includes('updateJobsAuthControl(u);'));
 assert.ok(jobsUi.includes('await auth.authStateReady()'));
 assert.ok(!jobsUi.includes('getIdToken(true)'));
 assert.ok(jobsUi.includes('async function publishJob(){try{await authReady;if(!user)'));
 assert.ok(jobsUi.includes('async function saveProfile(){try{await authReady;if(!user)'));
 assert.ok(jobsUi.includes('onAuthStateChanged(auth,async u=>{user=u;updateJobsAuthControl(u);finishAuthReady();'));
 assert.ok(jobsUi.includes('const activeUser=auth.currentUser||user'));
 assert.ok(jobsUi.includes('await activeUser.getIdToken()'));
 assert.ok(jobsUi.includes('onAuthStateChanged(auth,async u=>{user=u;updateJobsAuthControl(u);finishAuthReady();'));
 assert.ok(jobsUi.includes("Civellara could not read your saved sign-in session:"));
});

test('job posts and applications are isolated to signed-in account identities',()=>{
 assert.ok(jobsApi.includes("Guest job workspaces are disabled."));
 assert.ok(jobsApi.includes("Sign in before applying so your application is linked to your own account."));
 assert.ok(jobsApi.includes("WHERE j.posted_by_uid=? ORDER BY j.created_at DESC LIMIT 100"));
 assert.ok(jobsApi.includes("WHERE a.applicant_uid=? ORDER BY a.created_at DESC LIMIT 100"));
 assert.ok(jobsApi.includes("j.company_id LIKE 'guest:%' AND g.verification_status='verified'"));
 assert.ok(jobsUi.includes("Civellara cannot find an active account session in this browser."));
 assert.ok(jobsUi.includes("civellara_job_submission_draft_'+user.uid"));
 assert.ok(!jobsUi.includes("civellara_apply_test_guest_id"));
});
