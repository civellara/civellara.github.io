const test=require('node:test');const assert=require('node:assert/strict');const fs=require('node:fs');const path=require('node:path');
const worker=fs.readFileSync(path.join(__dirname,'..','worker.js'),'utf8');
const hub=fs.readFileSync(path.join(__dirname,'..','market-hub.js'),'utf8');
const hubHtml=fs.readFileSync(path.join(__dirname,'..','market-hub.html'),'utf8');
const review=fs.readFileSync(path.join(__dirname,'..','market-review.js'),'utf8');
const shopMarketplace=fs.readFileSync(path.join(__dirname,'..','shop-marketplace.html'),'utf8');
const shopsWorker=fs.readFileSync(path.join(__dirname,'..','shops-worker.js'),'utf8');
const shopDashboard=fs.readFileSync(path.join(__dirname,'..','shop-dashboard.js'),'utf8');
const shopsPage=fs.readFileSync(path.join(__dirname,'..','shops.html'),'utf8');
test('four allowed marketplace categories are enforced',()=>{for(const c of ['property','website','company','opportunity'])assert.ok(worker.includes("'"+c+"'"));assert.ok(worker.includes("category IN ('property','website','company','opportunity')"));});
test('new submissions are private and require review',()=>{assert.ok(worker.includes('status,verification_level,risk_score,risk_flags_json'));assert.ok(worker.includes('pending_review'));assert.ok(worker.includes("status='verified'"));});
test('public serializer strips contact and evidence keys',()=>{assert.ok(worker.includes('email|phone|whatsapp|contact|password|token|secret|credential|private.?document|identity.?number|evidence|registration|authority|proof|document'));});
test('review routes require existing admin or owner authorization',()=>{assert.ok(worker.includes("url.pathname==='/api/admin/marketplace/reviews'"));assert.ok(worker.includes("if(!await isAdmin(user,env))return json({error:'Administrator access required.'},403,headers)"));});
test('review actions are explicit and audited',()=>{for(const a of ['verify','request_information','reject','suspend','restore_review'])assert.ok(worker.includes(a));assert.ok(worker.includes('marketplace_review_events'));assert.ok(review.includes('Recent review audit trail'));});
test('frontend provides four category forms and private evidence submission',()=>{for(const c of ['property','website','company','opportunity'])assert.ok(hub.includes(c));assert.ok(hub.includes("visibility:'private'"));assert.ok(hub.includes('awaiting review'));});
test('admin page sends review actions to protected endpoint',()=>{assert.ok(review.includes('/api/admin/marketplace/assets/'));assert.ok(review.includes('data-action="verify"'));});
test('legacy property inventory is included but clearly marked unreviewed',()=>{assert.ok(worker.includes("verification_level:'legacy_not_reviewed'"));assert.ok(worker.includes('searchProperties(env,url.searchParams,limit,null,request.url,true)'));assert.ok(hub.includes('Legacy property listing'));});
test('buyer enquiries require authentication and protect seller contact details',()=>{assert.ok(worker.includes("url.pathname.endsWith('/enquiries')&&request.method==='POST'"));assert.ok(worker.includes('You cannot enquire about your own listing.'));assert.ok(worker.includes('marketplace_enquiries'));assert.ok(hub.includes('Express interest'));});
test('seller can resubmit only their own listing after information is requested',()=>{assert.ok(worker.includes("row.status!=='more_information_required'"));assert.ok(worker.includes('seller_uid=?'));assert.ok(hub.includes('Edit and resubmit'));});
test('admin can resolve reported listings through protected route',()=>{assert.ok(worker.includes("/api/admin/marketplace/reports/"));assert.ok(review.includes('data-resolve='));});

test('property listings support photo galleries and video tours while keeping ownership evidence private',()=>{assert.ok(worker.includes('photos_url'));assert.ok(worker.includes('video_tour_url'));assert.ok(worker.includes('ownership_evidence_url'));assert.ok(worker.includes('Do not include passwords'));assert.ok(hub.includes('Property photo gallery URL'));});

test('public marketplace JavaScript parses and category cards are wired to filter results',()=>{
 const vm=require('node:vm');
 assert.doesNotThrow(()=>{try{new vm.Script(hub,{filename:'market-hub.js'})}catch(error){console.error(error.stack);throw error}});
 for(const c of ['all','property','website','company','shop'])assert.ok(hubHtml.includes('data-category="'+c+'"'),c+' category card');
 assert.ok(hub.includes("document.querySelectorAll('[data-category]').forEach"));
 assert.ok(hub.includes("selected=b.dataset.category"));
 assert.ok(hub.includes("loadPublic()"));
});

test('public discovery feed combines only approved marketplace assets and active shop products',()=>{assert.ok(worker.includes("p.status='active' AND s.status='active'"));assert.ok(worker.includes("a.status='verified'"));assert.ok(worker.includes("source_type:'shop_product'"));assert.ok(worker.includes("category==='shop'"));assert.ok(hub.includes("a.source_type==='shop_product'"));assert.ok(hub.includes('shop-marketplace.html?q='));assert.ok(hubHtml.includes('Search properties, products, shops, companies or locations'));});


test('published property photos are served through the public image route',()=>{assert.ok(worker.includes('publicRow.cover_image=new URL("/api/property-images/"'));assert.ok(worker.includes('SELECT i.r2_key,i.mime_type,i.image_data FROM property_images'));assert.ok(worker.includes('data:([^;,]+);base64'));assert.ok(hub.includes('a.cover_image'));});

test('public marketplace authentication loads independently of browsing',()=>{
 assert.ok(hub.includes('async function initAuth()'));
 assert.ok(hub.includes('initAuth();renderFields();loadPublic()'));
});

test('shop product purchase starts an inquiry, never an immediate Paystack checkout',()=>{
 assert.ok(shopMarketplace.includes('data-inquire='));
 assert.ok(shopMarketplace.includes('Buy / Inquire'));
 assert.ok(shopMarketplace.includes('name="variant"'));
 assert.ok(shopMarketplace.includes('name="quantity"'));
 assert.ok(shopMarketplace.includes('name="needed_by"'));
 assert.ok(shopMarketplace.includes('name="delivery_location"'));
 assert.ok(shopMarketplace.includes('/api/shop-product-inquiries'));
 assert.ok(!shopMarketplace.includes('/api/payments/checkout'));
 assert.ok(shopsWorker.includes('shop_product_inquiries'));
 assert.ok(shopsWorker.includes('New product inquiry'));
 assert.ok(shopsWorker.includes("p.status='active' AND s.status='active'"));
});

test('shop buyers submit inquiries and never enter Paystack checkout',()=>{
 for(const field of ['buyer_name','buyer_email','buyer_phone','variant','quantity','needed_by','delivery_location','message'])assert.ok(shopMarketplace.includes('name="'+field+'"')||shopMarketplace.includes(field));
 assert.ok(shopMarketplace.includes('/api/shop-product-inquiries'));
 assert.ok(shopMarketplace.includes('data-inquire='));
 assert.ok(!shopMarketplace.includes('/api/payments/checkout'));
 assert.ok(shopsWorker.includes('shop_product_inquiries'));
 assert.ok(shopsWorker.includes('New product inquiry'));
 assert.ok(shopsWorker.includes('buyer_uid'));
 assert.ok(shopsWorker.includes('SELECT i.*,p.title AS product_title'));
 assert.ok(shopDashboard.includes('loadInquiries()'));
 assert.ok(shopDashboard.includes('renderInquiries'));
});

test('shop manager API routes exist and enforce owner scope',()=>{
 assert.ok(shopsWorker.includes('/manage'));
 assert.ok(shopsWorker.includes('SELECT * FROM shop_products WHERE shop_id=?'));
 assert.ok(shopsWorker.includes('productEdit'));
 assert.ok(shopsWorker.includes("status='archived'"));
 assert.ok(shopsWorker.includes('await owner(env,user.uid,productEdit[1])'));
});
test('shop manager profile and product actions match the API',()=>{
 for(const path of ['/api/shops/mine','/manage','/api/shop-product-inquiries'])assert.ok(shopDashboard.includes(path));
 assert.ok(shopDashboard.includes('method:"PATCH"'));
 assert.ok(shopDashboard.includes('method:"DELETE"'));
 assert.ok(shopsWorker.includes('website_url=?'));
 assert.ok(shopsWorker.includes('banner_url=?'));
});

test('shop manager no longer calls the removed claim endpoint',()=>{
 assert.ok(!shopDashboard.includes('/api/shops/claim'));
 assert.ok(shopDashboard.includes('await loadInquiries()'));
});

test('all public shop product purchase buttons create inquiries, not Paystack checkouts',()=>{
 assert.ok(shopsPage.includes('data-inquire='));
 assert.ok(shopsPage.includes('Buy / Inquire'));
 assert.ok(shopsPage.includes('shopInquiryForm'));
 assert.ok(shopsPage.includes('/api/shop-product-inquiries'));
 assert.ok(!shopsPage.includes('/api/payments/checkout'));
 assert.ok(!shopMarketplace.includes('PAYMENT_API'));
 assert.ok(!shopsPage.includes('PAYMENT_API'));
});
test('shop applications persist the seller contact email',()=>{
 assert.ok(shopsPage.includes('email,country,currency'));
 assert.ok(shopsWorker.includes('applicant_email,status,created_at,updated_at'));
 assert.ok(shopsWorker.includes('applicantEmail,ts,ts'));
});

test('shop manager API endpoints are live routes and reject unauthenticated access',async()=>{
 const worker=new Function(shopsWorker.replace('export default','return'))();
 const cases=[
  ['/api/shop-product-inquiries','GET'],
  ['/api/shops/11111111-1111-4111-8111-111111111111/manage','GET'],
  ['/api/shops/11111111-1111-4111-8111-111111111111/products/22222222-2222-4222-8222-222222222222','PATCH'],
  ['/api/shops/11111111-1111-4111-8111-111111111111/products/22222222-2222-4222-8222-222222222222','DELETE']
 ];
 for(const [path,method] of cases){
  const response=await worker.fetch(new Request('https://worker.test'+path,{method}),{}, {});
  assert.equal(response.status,401,path+' should be a recognized protected route');
  const payload=await response.json();
  assert.notEqual(payload.error,'Route not found.',path);
 }
});
test('public buyer inquiry route validates input before database writes',async()=>{
 const worker=new Function(shopsWorker.replace('export default','return'))();
 const response=await worker.fetch(new Request('https://worker.test/api/shop-product-inquiries',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({})}),{}, {});
 assert.equal(response.status,400);
 assert.match((await response.json()).error,/name and a valid email/i);
});

test('CRM aggregates legacy property leads, marketplace enquiries and shop product inquiries',()=>{
 assert.ok(worker.includes('/api/crm/enquiries'));
 assert.ok(worker.includes('FROM leads l LEFT JOIN properties p'));
 assert.ok(worker.includes('FROM marketplace_enquiries e LEFT JOIN marketplace_assets a'));
 assert.ok(worker.includes('FROM shop_product_inquiries i JOIN shops s'));
 assert.ok(worker.includes('details_json'));
 assert.ok(worker.includes('can_update:admin||x.seller_uid===user.uid'));
});
test('CRM page uses the unified enquiry API and updates the matching enquiry source',()=>{
 const page=fs.readFileSync(path.join(__dirname,'..','script.js'),'utf8');
 const crm=page.slice(page.indexOf('async function loadLeads(){'),page.indexOf('async function loadAdmin(){'));
 assert.ok(crm.includes('/api/crm/enquiries'));
 assert.ok(page.includes('/api/crm/enquiries/'));
 assert.ok(crm.includes('delivery_location'));
 assert.ok(crm.includes('buyer_email?'));
});
test('CRM status changes are authorized and restricted to valid stages',()=>{
 assert.ok(worker.includes('url.pathname.startsWith("/api/crm/enquiries/")&&request.method==="PATCH"'));
 assert.ok(worker.includes('["new","contacted","viewing","closed","lost"].includes(status)'));
 assert.ok(worker.includes('Only the listing or shop owner can update this enquiry.'));
});

test('company workspace separates representative login from official company email',()=>{
 const company=fs.readFileSync(path.join(__dirname,'..','company.html'),'utf8');
 assert.ok(company.includes('id="cEmail" type="email"'));
 assert.ok(company.includes("email:q('cEmail').value.trim()"));
 assert.ok(worker.includes('Enter a valid official company contact email address.'));
 assert.ok(!worker.includes('Use the verified email address on your Civellara account as the company contact email.'));
});
test('company listing association endpoint exists and backend enforces approved membership',()=>{
 assert.ok(worker.includes("/api/company/memberships"));
 assert.ok(hub.includes("/api/company/memberships"));
 assert.ok(worker.includes("requestedCompanyId?await companyMembership(env,user.uid,requestedCompanyId):null"));
 assert.ok(worker.includes("company.company_status!=='verified'"));
 assert.ok(hub.includes("company_id:$(\"listingCompany\")?.value||null"));
});
test('company-associated marketplace listings remain private until the company itself is approved',()=>{
 assert.ok(worker.includes("a.status='verified' AND (a.company_id IS NULL OR c.status='verified')"));
 assert.ok(worker.includes("row.company_id&&row.company_status!=='verified'"));
});
test('company members can update marketplace enquiries in the CRM',()=>{
 assert.ok(worker.includes('a.company_id,COALESCE(a.title,p.title'));
 assert.ok(worker.includes('x.company_id&&cids.includes(x.company_id)'));
 assert.ok(worker.includes('JOIN company_members m ON m.company_id=a.company_id WHERE e.id=? AND m.user_uid=?'));
});

test('registration account selector keeps readable neighbouring choices visible',()=>{
 const register=fs.readFileSync(path.join(__dirname,'..','register.html'),'utf8');
 assert.ok(register.includes('#accountTypeRail .account-type-option'));
 assert.ok(register.includes('flex-flow:row nowrap!important'));
 assert.ok(register.includes('overflow-x:auto!important'));
 assert.ok(register.includes('flex:0 0 auto!important'));
 assert.ok(register.includes('style.color=active?\'white\':\'var(--text-main)\''));
 assert.ok(register.includes("button.scrollIntoView({behavior:'smooth',block:'nearest',inline:'center'})"));
 for(const type of ['individual','company','freelancer']) assert.ok(register.includes('data-account-type="'+type+'"'));
 assert.ok(!register.includes('data-account-type="employer"'));
});

test('company registration collects organisation details separately from representative login',()=>{
 const register=fs.readFileSync(path.join(__dirname,'..','register.html'),'utf8');
 const workspace=fs.readFileSync(path.join(__dirname,'..','company.html'),'utf8');
 for(const id of ['companyLegalName','companyOfficialEmail','companyRegistrationNumber','companyCategory','companyWebsite','companyPhone','companyAddress','companyDescription'])assert.ok(register.includes('id="'+id+'"'));
 assert.ok(register.includes('Authorised representative & login'));
 assert.ok(register.includes('pendingCompanyProfile'));
 assert.ok(register.includes('officialEmail: document.getElementById(\'companyOfficialEmail\').value.trim().toLowerCase()'));
 assert.ok(workspace.includes('profile?.pendingCompanyProfile||{}'));
 assert.ok(workspace.includes("['cName','name','legalName']"));
 assert.ok(workspace.includes("['cEmail','email','officialEmail']"));
 assert.ok(workspace.includes('maxlength="140"'));
 assert.ok(workspace.includes('maxlength="254"'));
 assert.ok(workspace.includes('maxlength="2000" minlength="30"'));
 assert.ok(workspace.includes('Company website must start with https://.'));
 assert.ok(register.includes('maxlength="140"'));
 assert.ok(register.includes('maxlength="254"'));
 assert.ok(register.includes('maxlength="2000" minlength="30"'));
 assert.ok(register.includes('Company website must start with https://.'));
 assert.ok(register.includes('const companyDetails = accountType === "company"'));
 assert.ok(worker.includes('Company name, country, category, phone, address and a description of at least 30 characters are required.'));
 assert.ok(worker.includes('exceeds the maximum of'));
});

test('property moderation persists authorised status changes and records an audit event',()=>{
 const page=fs.readFileSync(path.join(__dirname,'..','script.js'),'utf8'),admin=fs.readFileSync(path.join(__dirname,'..','admin.html'),'utf8');
 assert.ok(worker.includes('CREATE TABLE IF NOT EXISTS property_moderation_events'));
 assert.ok(worker.includes('UPDATE properties SET status=?,updated_at=? WHERE id=? AND status=?'));
 assert.ok(worker.includes('INSERT INTO property_moderation_events'));
 assert.ok(worker.includes('notification_sent:notificationSent'));
 assert.ok(worker.includes("p.status = 'published'"));
 assert.ok(page.includes('data-save-property'));
 assert.ok(admin.includes('Recent moderation activity'));
 assert.ok(page.includes("api('/api/admin/properties/'+encodeURIComponent(id)"));
});
