const DEFAULT_MODEL = "gemini-3.5-flash-lite";
function json(data,status=200,headers={}){return new Response(JSON.stringify(data),{status,headers:Object.assign({"Content-Type":"application/json; charset=utf-8","Cache-Control":"private, no-store, max-age=0","Pragma":"no-cache","Vary":"Authorization"},headers)});}
function clean(v,n=500){return typeof v==="string"?v.trim().slice(0,n):"";}
function cleanExternalSnippet(value){
 let text=typeof value==="string"?value:"";
 text=text.replace(/<!--[\s\S]*?-->/g," ").replace(/<[^>]*>/g," ").replace(/&nbsp;|&#160;/gi," ").replace(/&amp;/gi,"&").replace(/&quot;/gi,'"').replace(/&#39;|&apos;/gi,"'").replace(/&lt;/gi,"<").replace(/&gt;/gi,">");
 const junk=[/property images coming soon/gi,/loading (?:development )?carousel/gi,/see more of this development/gi,/highlight/gi,/premium/gi,/just added/gi,/back to market/gi,/new home/gi,/outside space/gi,/extended warranties/gi,/\b\d+\s*\/\s*\d+\b/g,/\b\d+\s+results?\b/gi,/\[\.\.\.\]/g];
 for(const re of junk)text=text.replace(re," ");
 text=text.replace(/\s+/g," ").trim();
 if(!text||text.length<45||/^(?:houses?|homes?|properties?)\s+for\s+(?:sale|rent)\b/i.test(text))return "The source did not provide a clean property description. Open the original listing to review its details.";
 return text.slice(0,650);
}
function money(v){const n=Number(v);return Number.isFinite(n)&&n>0?n:null;}
function cors(origin,allowed){return origin&&allowed.includes(origin)?{"Access-Control-Allow-Origin":origin,"Access-Control-Allow-Methods":"GET, POST, PUT, PATCH, DELETE, OPTIONS","Access-Control-Allow-Headers":"Content-Type, Authorization","Access-Control-Max-Age":"86400","Vary":"Origin"}:{};}
let firebaseCerts=null,firebaseCertExpires=0;
function b64urlBytes(value){const s=value.replace(/-/g,"+").replace(/_/g,"/");const padded=s+"=".repeat((4-s.length%4)%4);const raw=atob(padded);return Uint8Array.from(raw,c=>c.charCodeAt(0));}
function derNode(bytes,pos){const tag=bytes[pos++];let length=bytes[pos++];if(length&128){const count=length&127;length=0;for(let i=0;i<count;i++)length=(length<<8)|bytes[pos++];}const start=pos;return {tag,start,next:start+length};}
function certificateSpki(pem){const b64=pem.replace(/-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s/g,"");const raw=atob(b64);const der=Uint8Array.from(raw,c=>c.charCodeAt(0));const root=derNode(der,0),tbs=derNode(der,root.start);let pos=tbs.start;let node=derNode(der,pos);if(node.tag===0xa0)pos=node.next;for(let i=0;i<5;i++)pos=derNode(der,pos).next;const spki=derNode(der,pos);return der.slice(pos,spki.next);}
async function currentUser(request,env,requireVerified=true){
 const token=(request.headers.get("Authorization")||"").replace(/^Bearer\s+/i,"").trim();if(!token)return null;
 try{
  const parts=token.split(".");if(parts.length!==3)return null;
  const header=JSON.parse(new TextDecoder().decode(b64urlBytes(parts[0]))),claims=JSON.parse(new TextDecoder().decode(b64urlBytes(parts[1])));
  const now=Math.floor(Date.now()/1000);if(header.alg!=="RS256"||!header.kid||claims.aud!=="agentcopilot-98817"||claims.iss!=="https://securetoken.google.com/agentcopilot-98817"||!claims.sub||claims.sub.length>128||!claims.exp||claims.exp<=now||claims.iat>now+60||!claims.auth_time||(requireVerified&&claims.email_verified!==true))return null;
  if(!firebaseCerts||firebaseCertExpires<Date.now()){const r=await fetch("https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com");if(!r.ok)return null;firebaseCerts=await r.json();firebaseCertExpires=Date.now()+50*60*1000;}
  const pem=firebaseCerts[header.kid];if(!pem)return null;const spki=certificateSpki(pem);const key=await crypto.subtle.importKey("spki",spki,{name:"RSASSA-PKCS1-v1_5",hash:"SHA-256"},false,["verify"]);
  const signature=b64urlBytes(parts[2]),message=new TextEncoder().encode(parts[0]+"."+parts[1]);const valid=await crypto.subtle.verify("RSASSA-PKCS1-v1_5",key,signature,message);return valid?{uid:claims.sub,email:claims.email||"",token}:null;
 }catch(e){console.error("Firebase token verification failed",e);return null;}
}

async function userRole(user,env){
 const url="https://firestore.googleapis.com/v1/projects/agentcopilot-98817/databases/(default)/documents/users/"+encodeURIComponent(user.uid);
 try{
  const r=await fetch(url,{headers:{Authorization:"Bearer "+user.token}});
  if(r.ok){
   const d=await r.json(),role=String(d.fields?.role?.stringValue||"user").toLowerCase();
   // Never grant platform-owner authority from a profile field alone.
   // The owner role is bound to the verified Firebase identity.
   if(role==="owner"){const ownerEmail=String(env.OWNER_EMAIL||"").trim().toLowerCase();return ownerEmail&&String(user.email||"").trim().toLowerCase()===ownerEmail?"owner":"user";}
   return role==="admin"?"admin":"user";
  }
 }catch{}
 return "user";
}
const schemaReadyByDb = new WeakMap();
async function ensureSchemaOnce(env,key,initializer){
 let ready=schemaReadyByDb.get(env.DB);
 if(!ready){ready=new Map();schemaReadyByDb.set(env.DB,ready);}
 if(!ready.has(key)){
  const pending=Promise.resolve().then(initializer);
  ready.set(key,pending);
  pending.catch(()=>{if(ready.get(key)===pending)ready.delete(key);});
 }
 return ready.get(key);
}
function publicCacheKey(request){return new Request(request.url,{method:"GET",headers:request.headers});}
async function readPublicCache(key){try{return await caches.default.match(key);}catch{return null;}}
function writePublicCache(ctx,key,response){try{ctx?.waitUntil?.(caches.default.put(key,response.clone()).catch(()=>{}));}catch{}}

async function adminAccessTable(env){await env.DB.prepare("CREATE TABLE IF NOT EXISTS admin_access_overrides (user_uid TEXT PRIMARY KEY,status TEXT NOT NULL CHECK(status IN ('active','paused')),updated_at TEXT NOT NULL,updated_by TEXT NOT NULL)").run();}
async function isAdmin(user,env){const role=await userRole(user,env);if(role==="owner")return true;if(role!=="admin")return false;await ensureSchemaOnce(env,"adminAccessTable",()=>adminAccessTable(env));const row=await env.DB.prepare("SELECT status FROM admin_access_overrides WHERE user_uid=?").bind(user.uid).first();return !row||row.status!=="paused";}
async function notify(env,userUid,type,title,message,link=""){await env.DB.prepare("INSERT INTO notifications (id,user_uid,type,title,message,link,created_at) VALUES (?,?,?,?,?,?,?)").bind(crypto.randomUUID(),userUid,type,title,message,link,new Date().toISOString()).run();await env.DB.prepare("DELETE FROM notifications WHERE user_uid=? AND id NOT IN (SELECT id FROM notifications WHERE user_uid=? ORDER BY created_at DESC,id DESC LIMIT 5)").bind(userUid,userUid).run();}
async function notifyAdmins(env,type,title,message,link="./admin.html"){await env.DB.prepare("CREATE TABLE IF NOT EXISTS admin_notifications (id TEXT PRIMARY KEY,type TEXT NOT NULL,title TEXT NOT NULL,message TEXT NOT NULL,link TEXT NOT NULL DEFAULT '',created_at TEXT NOT NULL)").run();await env.DB.prepare("INSERT INTO admin_notifications(id,type,title,message,link,created_at) VALUES(?,?,?,?,?,?)").bind("platform-"+crypto.randomUUID(),type,title,message,link,new Date().toISOString()).run();}


async function ensureMarketplaceTables(env){
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS marketplace_assets (id TEXT PRIMARY KEY,seller_uid TEXT NOT NULL,category TEXT NOT NULL CHECK(category IN ('property','website','company','opportunity')),title TEXT NOT NULL,description TEXT NOT NULL,price REAL,currency TEXT NOT NULL DEFAULT 'USD',details_json TEXT NOT NULL DEFAULT '{}',evidence_json TEXT NOT NULL DEFAULT '[]',status TEXT NOT NULL DEFAULT 'pending_review' CHECK(status IN ('pending_review','more_information_required','verified','rejected','suspended','withdrawn')),verification_level TEXT NOT NULL DEFAULT 'not_reviewed',risk_score INTEGER NOT NULL DEFAULT 0,risk_flags_json TEXT NOT NULL DEFAULT '[]',created_at TEXT NOT NULL,updated_at TEXT NOT NULL,reviewed_at TEXT,reviewed_by TEXT)").run();
 await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_marketplace_public ON marketplace_assets(category,status,created_at)").run();
 await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_marketplace_status_created ON marketplace_assets(status,created_at DESC)").run();
 await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_marketplace_seller ON marketplace_assets(seller_uid,created_at)").run();
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS marketplace_review_events (id TEXT PRIMARY KEY,asset_id TEXT NOT NULL,actor_uid TEXT NOT NULL,action TEXT NOT NULL,note TEXT NOT NULL DEFAULT '',created_at TEXT NOT NULL)").run();
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS marketplace_reports (id TEXT PRIMARY KEY,asset_id TEXT NOT NULL,reporter_uid TEXT NOT NULL,reason TEXT NOT NULL,details TEXT NOT NULL DEFAULT '',status TEXT NOT NULL DEFAULT 'open',created_at TEXT NOT NULL)").run();
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS marketplace_enquiries (id TEXT PRIMARY KEY,asset_id TEXT NOT NULL,buyer_uid TEXT NOT NULL,seller_uid TEXT NOT NULL,message TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'new',created_at TEXT NOT NULL)").run(); await ensureSchemaOnce(env,"ensureCompanyTables",()=>ensureCompanyTables(env));
 await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_marketplace_company ON marketplace_assets(company_id,created_at)").run();
}
function safeMarketplaceAsset(row,includePrivate=false){
 if(!row)return null;let details={};try{details=JSON.parse(row.details_json||'{}')}catch{}
 let evidence=[];try{evidence=JSON.parse(row.evidence_json||'[]')}catch{}
 if(!includePrivate){for(const k of Object.keys(details))if(/email|phone|whatsapp|contact|password|token|secret|credential|private.?document|identity.?number|evidence|registration|authority|proof|document/i.test(k))delete details[k];evidence=evidence.filter(x=>x&&typeof x==='object'&&!/private|identity|confidential/i.test(String(x.visibility||''))).map(x=>({type:x.type||'supporting',label:x.label||'Supporting material',url:x.public_url||x.url||''}));}
 return {id:row.id,category:row.category,title:row.title,description:row.description,price:row.price,currency:row.currency,details,evidence,company_logo_url:row.company_logo_url||'',company_website:row.company_website||'',company_name:row.company_name||'',status:row.status,verification_level:row.verification_level,risk_score:includePrivate?row.risk_score:undefined,risk_flags:includePrivate?(()=>{try{return JSON.parse(row.risk_flags_json||'[]')}catch{return []}})():undefined,created_at:row.created_at,updated_at:row.updated_at,...(includePrivate?{seller_uid:row.seller_uid,reviewed_at:row.reviewed_at,reviewed_by:row.reviewed_by,review_note:row.review_note||''}:{})};
}
function validateMarketplaceSubmission(b){
 const category=clean(b.category,24).toLowerCase(),title=redactContactText(clean(b.title,140)),description=redactContactText(clean(b.description,5000)),currency=clean(b.currency||'USD',3).toUpperCase(),price=b.price===''||b.price===null||b.price===undefined?null:money(b.price);
 if(!['property','website','company','opportunity'].includes(category))return {error:'Choose Property, Website, Company or Opportunity.'};
 if(/(?:password|passphrase|secret|api[\s_-]*key|access[\s_-]*token|private[\s_-]*key)\s*[:=]/i.test(title+' '+description+' '+JSON.stringify(b.details||{})))return {error:'Do not include passwords, API keys, tokens or private credentials in a listing.'};
 if(!title||!description||description.length<30)return {error:'Add a clear title and a description of at least 30 characters.'};
 if(!/^[A-Z]{3}$/.test(currency)||price!==null&&(!Number.isFinite(price)||price<0))return {error:'Enter a valid price and three-letter currency.'};
 const raw=b.details&&typeof b.details==='object'&&!Array.isArray(b.details)?b.details:{};
 const allowed={property:['location','property_type','purpose','bedrooms','bathrooms','size_sqm','country','photos_url','video_tour_url','ownership_evidence_url'],website:['live_url','video_demo_url','screenshots_url','monthly_traffic','monthly_revenue','monthly_costs','tech_stack','domain_hosting','source_code_included','social_accounts_included'],company:['country','industry','business_overview','annual_revenue','operating_costs','employees','registration_evidence','authority_evidence'],opportunity:['opportunity_type','proposal','funding_amount','expected_return','risks','country','industry']}[category];
 const d={};for(const k of allowed){const value=raw[k];if(value!==undefined&&value!==null&&typeof value!=='object')d[k]=typeof value==='number'?value:redactContactText(clean(value,1200));}
 const required=category==='property'?['location','property_type','purpose']:category==='website'?['live_url','tech_stack']:category==='company'?['country','industry','business_overview']:['opportunity_type','proposal'];
 for(const k of required)if(!clean(d[k],1200))return {error:'Missing required '+required.map(x=>x.replaceAll('_',' ')).join(', ')+'.'};
 if(category==='property'&&!['sale','rent'].includes(String(d.purpose).toLowerCase()))return {error:'Property purpose must be sale or rent.'};
 if(category==='opportunity'&&!['investment','partnership','funding','acquisition','project','joint venture'].includes(String(d.opportunity_type).toLowerCase()))return {error:'Choose a valid opportunity type.'};
 for(const k of ['live_url','video_demo_url','screenshots_url','photos_url','video_tour_url','ownership_evidence_url','registration_evidence','authority_evidence'])if(d[k]){try{const u=new URL(d[k]);if(!['http:','https:'].includes(u.protocol))throw 0;}catch{return {error:k.replaceAll('_',' ')+' must be a valid http/https URL.'};}}
 const evidence=Array.isArray(b.evidence)?b.evidence.slice(0,12).map(x=>({type:clean(x?.type,40),label:redactContactText(clean(x?.label,100)),url:clean(x?.url,1000),visibility:'private'})):[];
 for(const e of evidence)if(e.url){try{const u=new URL(e.url);if(!['http:','https:'].includes(u.protocol))throw 0;}catch{return {error:'Evidence links must use valid http/https URLs.'};}}
 const flags=[];if(category==='property'&&!evidence.length)flags.push('No supporting ownership evidence supplied');if(category==='website'&&!d.video_demo_url)flags.push('No video demonstration supplied');if(category==='company'&&!d.registration_evidence)flags.push('No registration evidence link supplied');if(category==='opportunity'&&!evidence.length)flags.push('No supporting proposal material supplied');if(price===0)flags.push('Asking amount is zero');
 return {value:{category,title,description,currency,price,details:d,evidence,risk_flags:flags,risk_score:Math.min(100,flags.length*15)}};
}

const INTELLIGENCE_VERSION="1.0.0";
function intelligenceFieldType(key){
 const k=String(key||"").toLowerCase();
 if(/(?:phone|mobile|whatsapp|email|telephone|contact)/.test(k))return "contact";
 if(/(?:price|amount|budget|currency|fee|cost)/.test(k))return "price";
 if(/(?:location|address|city|state|country|region|postcode|postal)/.test(k))return "location";
 if(/(?:url|source|domain|link)/.test(k))return "source";
 if(/(?:availability|verified|checked|status)/.test(k))return "availability";
 if(/(?:image|photo|cover|gallery)/.test(k))return "media";
 if(/(?:bedroom|bathroom|size|sqm|condition|feature|purpose|property|title|description|type)/.test(k))return "property_detail";
 if(/(?:seller_name|buyer_name|name|uid|id)$/.test(k))return "identity";
 return "other";
}
function redactContactText(value){
 if(typeof value!=="string")return value;
 return value
  .replace(/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi,"[contact protected]")
  // Protect phone numbers even when digits are grouped with spaces, brackets, dots or hyphens.
  .replace(/(?<![\w])\+?(?:[\s().-]*\d){10,15}(?![\w])/g,match=>{
   const digits=match.replace(/\D/g,"");
   return digits.length>=10&&digits.length<=15?"[contact protected]":match;
  });
}
function intelligenceProcessRecord(record){
 if(!record||typeof record!=="object"||Array.isArray(record))return record;
 const cleanRecord={},fieldTypes={};let protectedCount=0;
 for(const [key,raw] of Object.entries(record)){
  const type=intelligenceFieldType(key);fieldTypes[key]=type;
  if(type==="contact"){if(raw)protectedCount++;continue;}
  if(typeof raw==="string"&&type!=="source"&&type!=="media")cleanRecord[key]=redactContactText(raw);
  else if(Array.isArray(raw))cleanRecord[key]=(type==="media"||type==="source")?raw:raw.map(v=>typeof v==="string"?redactContactText(v):v);
  else cleanRecord[key]=raw;
 }
 cleanRecord.intelligence={engine:"Civellara Intelligence Engine",version:INTELLIGENCE_VERSION,processed:true,field_types:fieldTypes,protected_contact_fields:protectedCount};
 return cleanRecord;
}

function filters(params){
 const c=["p.status = 'published'"],v=[];const add=(sql,val)=>{c.push(sql);v.push(val);};
 const purpose=clean(params.get("purpose"),10).toLowerCase();if(purpose==="sale"||purpose==="rent")add("p.purpose = ?",purpose);
 const q=clean(params.get("q"),100);if(q){c.push("(lower(p.title) LIKE ? OR lower(p.description) LIKE ? OR lower(p.location) LIKE ? OR lower(p.city) LIKE ? OR lower(p.state) LIKE ?)");for(let i=0;i<5;i++)v.push("%"+q.toLowerCase()+"%");}
 const type=clean(params.get("property_type"),80);if(type)add("lower(p.property_type) LIKE ?","%"+type.toLowerCase()+"%");
 const city=clean(params.get("city"),100);if(city){c.push("(lower(p.city) LIKE ? OR lower(p.location) LIKE ?)");v.push("%"+city.toLowerCase()+"%","%"+city.toLowerCase()+"%");}
 const state=clean(params.get("state"),100);if(state)add("lower(p.state) LIKE ?","%"+state.toLowerCase()+"%");
 const country=clean(params.get("country"),100);if(country)add("lower(p.country) LIKE ?","%"+country.toLowerCase()+"%");
 const currency=clean(params.get("currency"),3).toUpperCase();if(currency)add("p.currency = ?",currency);
 const min=money(params.get("min_price"));if(min&&currency)add("p.price >= ?",String(min));
 const max=money(params.get("max_price"));if(max&&currency)add("p.price <= ?",String(max));
 const beds=Number(params.get("bedrooms"));if(Number.isInteger(beds)&&beds>0)add("p.bedrooms >= ?",String(beds));
 return {where:c.join(" AND "),values:v};
}
async function propertyAnalyticsTable(env){await env.DB.prepare("CREATE TABLE IF NOT EXISTS property_analytics (property_id TEXT NOT NULL,visitor_hash TEXT NOT NULL,event_type TEXT NOT NULL CHECK(event_type IN ('view','click')),first_seen_at TEXT NOT NULL,PRIMARY KEY(property_id,visitor_hash,event_type))").run();}
async function hashVisitor(value){const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(value));return Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');}
async function searchProperties(env,params,limit=24,viewerUid=null,baseUrl="https://agentcopilot-html.miaj66355.workers.dev",includeImages=true){
 const f=filters(params);const imageFields=includeImages?",(SELECT i.id FROM property_images i WHERE i.property_id=p.id ORDER BY i.sort_order LIMIT 1) AS cover_image_id,(SELECT i.r2_key FROM property_images i WHERE i.property_id=p.id ORDER BY i.sort_order LIMIT 1) AS cover_image_r2_key,(SELECT COUNT(*) FROM property_images i WHERE i.property_id=p.id) AS image_count":"";
 const sql="SELECT p.*"+imageFields+" FROM properties p WHERE "+f.where+" ORDER BY p.created_at DESC LIMIT ?";
 const r=await env.DB.prepare(sql).bind(...f.values,Math.min(Math.max(limit,1),40)).all();
 return (r.results||[]).map(row=>{const {seller_phone,seller_email,seller_uid,seller_authority_confirmed,contact_consent,...publicRow}=row;if(includeImages&&publicRow.cover_image_id)publicRow.cover_image=new URL("/api/property-images/"+encodeURIComponent(publicRow.cover_image_id),baseUrl).toString();if(includeImages){delete publicRow.cover_image_r2_key;delete publicRow.cover_image_id;}return {...intelligenceProcessRecord(publicRow),is_own_listing:!!viewerUid&&seller_uid===viewerUid};});
}
async function aiSearch(env,text){
 const model=env.GEMINI_MODEL||DEFAULT_MODEL;
 const prompt="Convert this buyer property request into JSON only with keys purpose (sale|rent|null), country, city, state (or province/region), property_type, min_price, max_price, currency (ISO 4217 code such as USD, GBP, EUR, NGN, CAD, AUD, AED), bedrooms, features (array). Use null when unspecified. Interpret budgets in the currency stated or reasonably indicated by the location; never assume naira for other countries. Do not invent. Request: "+redactContactText(text);
 const r=await fetch("https://generativelanguage.googleapis.com/v1beta/models/"+encodeURIComponent(model)+":generateContent",{method:"POST",headers:{"Content-Type":"application/json","x-goog-api-key":env.GEMINI_API_KEY},body:JSON.stringify({contents:[{role:"user",parts:[{text:prompt}]}],generationConfig:{temperature:.1,responseMimeType:"application/json",maxOutputTokens:300}})});
 const p=await r.json();if(!r.ok)throw new Error("AI search is temporarily unavailable.");const raw=(p.candidates?.[0]?.content?.parts||[]).map(x=>x.text||"").join("").trim();const criteria=JSON.parse(raw);const params=new URLSearchParams();
 ["purpose","country","city","state","property_type","min_price","max_price","currency","bedrooms"].forEach(k=>{if(criteria[k]!==null&&criteria[k]!==undefined&&criteria[k]!=="")params.set(k,String(criteria[k]));});
 return {criteria,params};
}
function filterExtractedPropertyImages(images,pageUrl){
 const blocked=/(?:logo|icon|avatar|favicon|banner|header|footer|sprite|badge|floor.?plan|map|brochure|watermark|placeholder|no.?image|agent|agency|brand|social|share|cover|thumbnail)/i;
 const base=new URL(pageUrl);
 const out=[];
 for(const value of Array.isArray(images)?images:[]){
  if(typeof value!=="string")continue;
  try{
   const u=new URL(value,base.href),path=u.pathname.toLowerCase();
   if(u.protocol!=="https:"||blocked.test(path)||out.includes(u.href))continue;
   if(!/\.(?:jpe?g|png|webp|avif)(?:$)/i.test(path)&&!/(?:image|photo|gallery|media|property|listing|upload|cdn)/i.test(path))continue;
   out.push(u.href);
  }catch{}
  if(out.length>=6)break;
 }
 return redactContactText(out);
}
async function tavilyListingImages(env,items){
 const pending=items.filter(x=>!x.image_urls?.length&&x.url).slice(0,8);
 if(!pending.length||!env.TAVILY_API_KEY)return;
 try{
  const response=await fetch("https://api.tavily.com/extract",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({api_key:env.TAVILY_API_KEY,urls:pending.map(x=>x.url),extract_depth:"basic",include_images:true,include_usage:true}),signal:AbortSignal.timeout(30000)});
  if(!response.ok){console.warn("Tavily image extraction unavailable",response.status);return;}
  const payload=await response.json();
  for(const extracted of Array.isArray(payload.results)?payload.results:[]){
   const item=pending.find(x=>x.url===extracted.url);if(!item)continue;
   const images=filterExtractedPropertyImages(extracted.images,item.url);
   if(images.length){item.image_urls=images;item.image_url=images[0];item.image_attribution="Images extracted from the original property listing page by Tavily; confirm against source listing.";}
  }
  console.log("Tavily property image extraction",JSON.stringify({attempted:pending.length,withImages:pending.filter(x=>x.image_urls?.length).length,usage:payload.usage||null}));
 }catch(error){console.warn("Tavily property image extraction failed",error);}
}
async function listingPageImages(pageUrl){
 try{
  const page=new URL(pageUrl);if(page.protocol!=="https:")return [];
  const response=await fetch(page.href,{headers:{"Accept":"text/html,application/xhtml+xml","User-Agent":"Mozilla/5.0 (compatible; AgentCoPilotPropertyBot/1.0)"},redirect:"follow",signal:AbortSignal.timeout(7000)});
  const type=response.headers.get("content-type")||"";if(!response.ok||!type.toLowerCase().includes("html"))return [];
  const html=(await response.text()).slice(0,1500000),propertyImages=[];
  const blocked=/(?:logo|icon|avatar|favicon|banner|header|footer|sprite|badge|floor.?plan|map|brochure|watermark|placeholder|no.?image|agent|agency|brand|social|share|cover|thumbnail)/i;
  const add=(value)=>{if(typeof value!=="string")return;let u=value.trim().replace(/&amp;/gi,"&").replace(/&#38;/gi,"&");if(!u)return;try{const parsed=new URL(u,page.href),path=parsed.pathname.toLowerCase();if(parsed.protocol!=="https:"||blocked.test(path)||propertyImages.includes(parsed.href))return;propertyImages.push(parsed.href);}catch{}};
  const residentialTypes=["house","apartment","singlefamilyresidence","residence","realestatelisting","realestateproperty"];
  const visit=(node,depth=0)=>{
   if(!node||depth>14)return;
   if(Array.isArray(node)){node.slice(0,120).forEach(x=>visit(x,depth+1));return;}
   if(typeof node!=="object")return;
   const types=(Array.isArray(node["@type"])?node["@type"]:[node["@type"]]).filter(Boolean).map(x=>String(x).toLowerCase());
   if(types.some(t=>residentialTypes.includes(t))){
    const imgs=Array.isArray(node.image)?node.image:[node.image];
    for(const im of imgs){if(typeof im==="string")add(im);else if(im&&typeof im==="object")add(im.contentUrl||im.url||im.thumbnailUrl);}
   }
   for(const [key,value] of Object.entries(node))if(key!=="logo"&&key!=="image")visit(value,depth+1);
  };
  for(const block of html.matchAll(/<script[^>]*application\/ld\+json[^>]*>([\s\S]*?)<\/script>/gi)){
   try{const root=JSON.parse(block[1].replace(/^\s*<!--|-->\s*$/g,""));visit(root);}catch{}
  }
  // Deliberately do not use og:image or twitter:image: those usually represent the agency's banner or social preview, not the house.
  return propertyImages.slice(0,6);
 }catch(error){console.warn("Could not verify property-specific image metadata",pageUrl,error);return [];}
}
function isLikelyResidentialListing(item){
 const title=String(item.title||'').toLowerCase();
 const snippet=String(item.content||item.raw_content||'').toLowerCase().replace(/<[^>]*>/g,' ');
 let host='',path='';try{const u=new URL(item.url);host=u.hostname.toLowerCase().replace(/^www\./,'');path=u.pathname.toLowerCase();}catch{return false;}
 const text=title+' '+snippet.slice(0,5000)+' '+path;
 const rejectHost=/(^|\.)(mapquest|tripadvisor|yelp|booking\.com|hotels\.com|expedia|agoda|trivago|opentable|zomato|foursquare)\./i;
 if(rejectHost.test(host))return false;
 const reject= /\b(hotel|hotels|motel|hostel|guesthouse|guest house|resort|restaurant|cafe|coffee shop|bar|directions|mapquest|tripadvisor|booking\.com|hotel booking|check availability|room rates|accommodation provider|car rental|gas station|grocery|shopping)\b/i;
 const residential=/\b(house|houses|home|homes|apartment|apartments|flat|flats|condo|condominium|townhouse|bungalow|villa|duplex|penthouse|residential property|real estate|property)\b/i.test(text);
 const transaction=/\b(for sale|for rent|to rent|to buy|buying|renting|sale price|asking price|property listing|residential listing|estate agent|real estate agent|property portal|properties for sale|properties to rent|houses for sale|flats to rent)\b/i.test(text);
 const numericDetail=/\b\d+\s*(?:bed(?:room)?s?|bath(?:room)?s?)\b|(?:£|\$|€|₦)\s?\d|\b(?:USD|GBP|EUR|NGN)\s?\d/i.test(text);
 if(reject.test(title+' '+path))return false;
 if(!residential)return false;
 if(!transaction&&!numericDetail)return false;
 if(/\b(availability|directions|photos image \d+|terms of use|privacy policy|do not sell|advertisement)\b/i.test(title+' '+snippet.slice(0,700))&&!transaction)return false;
 return true;
}
async function externalPropertySearch(env,query,criteria){
 if(!env.TAVILY_API_KEY)throw new Error("Global property search is not configured yet.");
 const location=[criteria.city,criteria.state,criteria.country].filter(Boolean).join(", ");
 const intent=criteria.purpose==="rent"?"residential property homes apartments flats houses for rent estate agent listing":"residential property homes apartments flats houses for sale estate agent listing";
 const searchQuery=[query,intent,location,"individual residential property listing price bedrooms estate agency property portal"].filter(Boolean).join(" ").slice(0,900);
 const response=await fetch("https://api.tavily.com/search",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({api_key:env.TAVILY_API_KEY,query:searchQuery,topic:"general",search_depth:"advanced",max_results:15,include_answer:false,include_raw_content:false,exclude_domains:["mapquest.com","tripadvisor.com","yelp.com","booking.com","hotels.com","expedia.com","agoda.com","trivago.com","opentable.com","zomato.com"]})});
 const payload=await response.json().catch(()=>({}));
 if(!response.ok)throw new Error(response.status===401||response.status===403?"The global search key was rejected. Check the Tavily secret in Cloudflare.":"The global property search provider is temporarily unavailable.");
 const candidates=(Array.isArray(payload.results)?payload.results:[]).filter(x=>x&&typeof x.url==="string"&&/^https:\/\//i.test(x.url)&&typeof x.title==="string"&&isLikelyResidentialListing(x));
 const results=candidates.slice(0,8).map(x=>{
  const snippet=cleanExternalSnippet(x.content||"");let source="";try{source=new URL(x.url).hostname.replace(/^www\./,"");}catch{}
  return intelligenceProcessRecord({title:clean(x.title,220),url:x.url,snippet,source,image_urls:[],image_url:null,image_attribution:null,score:Number(x.score)||0,listing_status:"External residential result — verify availability and details with the original advertiser"});
 });
 await Promise.all(results.map(async item=>{const images=await listingPageImages(item.url);item.image_urls=images;item.image_url=images[0]||null;item.image_attribution=images.length?"Property-specific structured data from the original listing page":"unavailable";}));
 await tavilyListingImages(env,results);
 const max=Number(criteria.max_price),currency=String(criteria.currency||"").toUpperCase();
 const symbol=currency==="GBP"?"£":currency==="USD"?"\\$":currency==="EUR"?"€":currency==="NGN"?"₦":null;
 for(const item of results){item.budget_status="not_verified";item.criteria_currency=currency||null;if(!Number.isFinite(max)||max<=0||!symbol)continue;const text=item.title+" "+item.snippet;const matches=[...text.matchAll(new RegExp(symbol+"\\s*([0-9][0-9,]*(?:\\.[0-9]+)?)","g"))].map(m=>Number(m[1].replace(/,/g,""))).filter(Number.isFinite);if(matches.length===1){item.listing_price=matches[0];item.budget_status=matches[0]>max?"over_budget":"within_budget";}}
 return results;
}
async function listingCopy(env,prompt){
 const instruction="You are Civellara's real-estate listing writer. Use only seller-supplied facts. Never invent or infer features, condition, security, size, amenities, price, legal status or neighborhood claims. If input is not genuine property information, ask for valid details. Write concise, accurate copy only.";
 const safePrompt=redactContactText(prompt);
 const model=env.GEMINI_MODEL||DEFAULT_MODEL;
 const r=await fetch("https://generativelanguage.googleapis.com/v1beta/models/"+encodeURIComponent(model)+":generateContent",{method:"POST",headers:{"Content-Type":"application/json","x-goog-api-key":env.GEMINI_API_KEY},body:JSON.stringify({systemInstruction:{parts:[{text:instruction}]},contents:[{role:"user",parts:[{text:safePrompt}]}],generationConfig:{temperature:.25,topP:.8,maxOutputTokens:700}})});
 const p=await r.json();if(!r.ok)throw new Error(r.status===429?"The AI service is temporarily busy. Please try again shortly.":"The AI service could not complete this request.");const out=(p.candidates?.[0]?.content?.parts||[]).map(x=>x.text||"").join("").trim();if(!out)throw new Error("The AI returned an empty response.");return redactContactText(out);
}
async function agentAccessTable(env){await env.DB.prepare("CREATE TABLE IF NOT EXISTS agent_subscriptions (user_uid TEXT PRIMARY KEY,status TEXT NOT NULL,started_at TEXT NOT NULL,expires_at TEXT NOT NULL,last_reference TEXT NOT NULL,updated_at TEXT NOT NULL)").run();}
async function hasAgentAccess(env,uid){await ensureSchemaOnce(env,"agentAccessTable",()=>agentAccessTable(env));const row=await env.DB.prepare("SELECT expires_at,status FROM agent_subscriptions WHERE user_uid=?").bind(uid).first();return !!row&&row.status==='active'&&Date.parse(row.expires_at)>Date.now();}
async function recheckExternalListings(env, limit=20){
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS external_listing_verification (id TEXT PRIMARY KEY,url TEXT NOT NULL,title TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'unchecked',last_checked_at TEXT,next_check_at TEXT,check_count INTEGER NOT NULL DEFAULT 0,updated_at TEXT NOT NULL)").run();
 const now=new Date().toISOString();
 const due=await env.DB.prepare("SELECT id,url,title,check_count FROM external_listing_verification WHERE next_check_at IS NULL OR next_check_at<=? ORDER BY COALESCE(next_check_at,'') LIMIT ?").bind(now,limit).all();
 let checked=0;
 for(const item of (due.results||[])){
  let status='uncertain',delay=6*60*60*1000;
  try{
   const response=await fetch(item.url,{method:'GET',redirect:'follow',headers:{'User-Agent':'AgentCoPilot-ListingCheck/1.0 (+availability status check)','Range':'bytes=0-18000'},signal:AbortSignal.timeout(12000)});
   const finalUrl=response.url||item.url;
   if(response.status===404||response.status===410){status='removed';delay=7*24*60*60*1000;}
   else if(response.status===401||response.status===403||response.status===429||response.status>=500){status='uncertain';delay=24*60*60*1000;}
   else if(response.ok){
    const body=(await response.text()).slice(0,22000).toLowerCase();
    if(/\b(sold|rented|let agreed|property has been let|no longer available|listing withdrawn|property withdrawn|listing removed)\b/.test(body)){status='unavailable';delay=7*24*60*60*1000;}
    else {status='source_page_live_unconfirmed';delay=24*60*60*1000;}
   }else {status='uncertain';delay=24*60*60*1000;}
   if(finalUrl!==item.url)await env.DB.prepare("UPDATE external_listing_verification SET url=? WHERE id=?").bind(finalUrl,item.id).run();
  }catch(error){status='uncertain';delay=24*60*60*1000;}
  const checkedAt=new Date().toISOString(),nextAt=new Date(Date.now()+delay).toISOString();
  await env.DB.prepare("UPDATE external_listing_verification SET status=?,last_checked_at=?,next_check_at=?,check_count=check_count+1,updated_at=? WHERE id=?").bind(status,checkedAt,nextAt,checkedAt,item.id).run();checked++;
 }
 return {checked};
}
let paymentFxCache = new Map();
let paymentFxSchemaReady = false;

function paymentCryptoKey(env){
 const raw=String(env.PAYMENT_ENCRYPTION_KEY||"");if(!raw)throw new Error("Payment encryption is not configured on this deployment.");
 let bytes;try{const clean=raw.replace(/-/g,"+").replace(/_/g,"/");const bin=atob(clean+"=".repeat((4-clean.length%4)%4));bytes=Uint8Array.from(bin,c=>c.charCodeAt(0));}catch{throw new Error("Payment encryption key is invalid. Configure a base64-encoded 32-byte key.");}
 if(bytes.length!==32)throw new Error("Payment encryption key must decode to exactly 32 bytes.");return crypto.subtle.importKey("raw",bytes,{name:"AES-GCM"},false,["encrypt","decrypt"]);
}

async function encryptPaymentSecret(value,env){const iv=crypto.getRandomValues(new Uint8Array(12)),key=await paymentCryptoKey(env),cipher=await crypto.subtle.encrypt({name:"AES-GCM",iv},key,new TextEncoder().encode(value));return btoa(String.fromCharCode(...iv,...new Uint8Array(cipher)));}

async function decryptPaymentSecret(value,env){const raw=Uint8Array.from(atob(value),c=>c.charCodeAt(0)),iv=raw.slice(0,12),cipher=raw.slice(12),key=await paymentCryptoKey(env),plain=await crypto.subtle.decrypt({name:"AES-GCM",iv},key,cipher);return new TextDecoder().decode(plain);}

function currencyDigits(currency){return ["JPY","KRW","XAF","XOF","UGX","RWF","BIF","GNF","KMF","VND"].includes(currency)?0:["BHD","KWD","OMR","JOD","TND"].includes(currency)?3:2;}

function amountMinor(amount,currency){return Math.round(Number(amount)*Math.pow(10,currencyDigits(currency)));}

function safeEqual(a,b){if(typeof a!=="string"||typeof b!=="string"||a.length!==b.length)return false;let diff=0;for(let i=0;i<a.length;i++)diff|=a.charCodeAt(i)^b.charCodeAt(i);return diff===0;}

async function hmacHex(secret,message,hash="SHA-512"){const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(secret),{name:"HMAC",hash},false,["sign"]);const sig=await crypto.subtle.sign("HMAC",key,new TextEncoder().encode(message));return [...new Uint8Array(sig)].map(x=>x.toString(16).padStart(2,"0")).join("");}

async function paymentTables(env){
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS payment_settings (id INTEGER PRIMARY KEY CHECK(id=1), provider TEXT NOT NULL, mode TEXT NOT NULL, public_key TEXT NOT NULL, secret_cipher TEXT NOT NULL, webhook_cipher TEXT NOT NULL, updated_by TEXT NOT NULL, updated_at TEXT NOT NULL)").run();
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS payment_pricing (id INTEGER PRIMARY KEY CHECK(id=1), currency TEXT NOT NULL, viewing_fee_mode TEXT NOT NULL, viewing_fee_amount REAL NOT NULL DEFAULT 0, deposit_mode TEXT NOT NULL, deposit_amount REAL NOT NULL DEFAULT 0, updated_by TEXT NOT NULL, updated_at TEXT NOT NULL)").run();
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS agent_subscriptions (user_uid TEXT PRIMARY KEY,status TEXT NOT NULL,started_at TEXT NOT NULL,expires_at TEXT NOT NULL,last_reference TEXT NOT NULL,updated_at TEXT NOT NULL)").run();
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS bookings (id TEXT PRIMARY KEY, property_id TEXT NOT NULL, buyer_uid TEXT NOT NULL, seller_uid TEXT NOT NULL, booking_type TEXT NOT NULL, requested_for TEXT, payment_reference TEXT, status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)").run();
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS payment_transactions (id TEXT PRIMARY KEY, reference TEXT NOT NULL UNIQUE, provider TEXT NOT NULL, mode TEXT NOT NULL, payment_type TEXT NOT NULL, booking_id TEXT NOT NULL, property_id TEXT NOT NULL, buyer_uid TEXT NOT NULL, seller_uid TEXT NOT NULL, amount REAL NOT NULL, amount_minor INTEGER NOT NULL, currency TEXT NOT NULL, base_amount REAL, base_currency TEXT, fx_rate REAL, fx_rate_date TEXT, secret_cipher TEXT NOT NULL, webhook_cipher TEXT NOT NULL, provider_transaction_id TEXT, status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, verified_at TEXT)").run();
 if(!paymentFxSchemaReady){
  const info=await env.DB.prepare("PRAGMA table_info(payment_transactions)").all();
  const columns=new Set((info.results||[]).map(column=>column.name));
  for(const [name,type] of [["base_amount","REAL"],["base_currency","TEXT"],["fx_rate","REAL"],["fx_rate_date","TEXT"]]){
   if(!columns.has(name)){
    try{await env.DB.prepare("ALTER TABLE payment_transactions ADD COLUMN "+name+" "+type).run();}
    catch(error){if(!String(error?.message||error).toLowerCase().includes("duplicate column"))throw error;}
   }
  }
  paymentFxSchemaReady=true;
 }
}

async function paymentPricingTable(env){
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS payment_pricing (id INTEGER PRIMARY KEY CHECK(id=1), currency TEXT NOT NULL, viewing_fee_mode TEXT NOT NULL, viewing_fee_amount REAL NOT NULL DEFAULT 0, deposit_mode TEXT NOT NULL, deposit_amount REAL NOT NULL DEFAULT 0, agent_access_monthly_amount REAL NOT NULL DEFAULT 0, updated_by TEXT NOT NULL, updated_at TEXT NOT NULL)").run();
 try{await env.DB.prepare("ALTER TABLE payment_pricing ADD COLUMN agent_access_monthly_amount REAL NOT NULL DEFAULT 0").run();}catch(e){if(!String(e?.message||e).toLowerCase().includes("duplicate column"))throw e;}
}

async function paymentExchangeRate(fromCurrency,toCurrency){
 const from=String(fromCurrency||"").toUpperCase(),to=String(toCurrency||"").toUpperCase();
 if(!/^[A-Z]{3}$/.test(from)||!/^[A-Z]{3}$/.test(to))throw new Error("The listing or fee currency is invalid.");
 if(from===to)return {rate:1,date:new Date().toISOString().slice(0,10),source:"same_currency"};
 const cacheKey=from+":"+to,cached=paymentFxCache.get(cacheKey);
 if(cached&&Date.now()-cached.fetchedAt<6*60*60*1000)return cached.value;
 const url="https://api.frankfurter.dev/v2/rates?base="+encodeURIComponent(from)+"&quotes="+encodeURIComponent(to);
 const response=await fetch(url,{headers:{Accept:"application/json"},signal:AbortSignal.timeout(8000)});
 if(!response.ok)throw new Error("The exchange-rate service is temporarily unavailable. Please try again shortly.");
 const rows=await response.json().catch(()=>[]),row=Array.isArray(rows)?rows.find(item=>String(item.base).toUpperCase()===from&&String(item.quote).toUpperCase()===to):null;
 let rate=Number(row?.rate),date=String(row?.date||""),source="Frankfurter reference rates";
 if(!Number.isFinite(rate)||rate<=0||!/^\d{4}-\d{2}-\d{2}$/.test(date)){
  const fallback=await fetch("https://open.er-api.com/v6/latest/"+encodeURIComponent(from),{headers:{Accept:"application/json"},signal:AbortSignal.timeout(8000)});
  const data=await fallback.json().catch(()=>({}));rate=Number(data?.rates?.[to]);date=String(data?.time_last_update_utc||"").slice(0,16);source="ExchangeRate-API reference rates";
  if(!fallback.ok||data?.result!=="success"||!Number.isFinite(rate)||rate<=0)throw new Error("A current exchange rate for "+from+" to "+to+" is unavailable. Please try again later.");
 }
 if(source==="Frankfurter reference rates"){const ageDays=(Date.now()-Date.parse(date+"T23:59:59Z"))/86400000;if(!Number.isFinite(ageDays)||ageDays>3||ageDays< -1)throw new Error("The latest exchange rate is too old to use safely. Please try again later.");}
 const value={rate,date,source};paymentFxCache.set(cacheKey,{value,fetchedAt:Date.now()});return value;
}

async function markPaymentSuccessful(env,tx,providerTransactionId){
 const now=new Date().toISOString();const changed=await env.DB.prepare("UPDATE payment_transactions SET status='success',provider_transaction_id=COALESCE(?,provider_transaction_id),updated_at=?,verified_at=? WHERE reference=? AND status!='success'").bind(providerTransactionId||null,now,now,tx.reference).run();
 if(!(changed.meta?.changes>0))return false;
 if(tx.payment_type==="shop_order"){
  await ensureSchemaOnce(env,"ensureShopPaymentTables",()=>ensureShopPaymentTables(env));
  await env.DB.prepare("UPDATE shop_orders SET payment_status='paid',order_status='processing',updated_at=? WHERE id=? AND payment_status='pending'").bind(now,tx.booking_id).run();
  const groups=await env.DB.prepare("SELECT i.shop_id,i.seller_uid,s.currency,SUM(i.line_total_minor) AS gross_minor,SUM(i.commission_minor) AS commission_minor FROM shop_order_items i JOIN shops s ON s.id=i.shop_id WHERE i.order_id=? GROUP BY i.shop_id,i.seller_uid,s.currency").bind(tx.booking_id).all();
  let stockIssue=false;
  const lines=await env.DB.prepare("SELECT product_id,quantity FROM shop_order_items WHERE order_id=?").bind(tx.booking_id).all();
  for(const line of lines.results||[]){const stock=await env.DB.prepare("UPDATE shop_products SET inventory_qty=inventory_qty-?,updated_at=? WHERE id=? AND inventory_qty>=?").bind(line.quantity,now,line.product_id,line.quantity).run();if(!(stock.meta?.changes>0))stockIssue=true;}
  for(const group of groups.results||[]){const gross=Number(group.gross_minor)||0,commission=Number(group.commission_minor)||0;await env.DB.prepare("INSERT OR IGNORE INTO shop_commission_ledger (id,order_id,shop_id,seller_uid,currency,gross_minor,commission_minor,seller_net_minor,status,created_at) VALUES (?,?,?,?,?,?,?,?,'earned',?)").bind(crypto.randomUUID(),tx.booking_id,group.shop_id,group.seller_uid,group.currency,gross,commission,gross-commission,now).run();}
  if(stockIssue)await env.DB.prepare("UPDATE shop_orders SET order_status='disputed',updated_at=? WHERE id=?").bind(now,tx.booking_id);
  try{await notify(env,tx.buyer_uid,"shop_order_paid","Shop order confirmed","Your Civellara Shops order has been paid and recorded.","./shops.html");}catch(e){console.error("Shop order notification failed",e);}
  return true;
 }
 await env.DB.prepare("UPDATE bookings SET status='paid',updated_at=? WHERE id=? AND status='awaiting_payment'").bind(now,tx.booking_id).run();
 if(tx.payment_type==="agent_subscription"){await env.DB.prepare("CREATE TABLE IF NOT EXISTS agent_subscriptions (user_uid TEXT PRIMARY KEY,status TEXT NOT NULL,started_at TEXT NOT NULL,expires_at TEXT NOT NULL,last_reference TEXT NOT NULL,updated_at TEXT NOT NULL)").run();const prior=await env.DB.prepare("SELECT expires_at FROM agent_subscriptions WHERE user_uid=? AND status='active'").bind(tx.buyer_uid).first();const base=prior&&Date.parse(prior.expires_at)>Date.now()?Date.parse(prior.expires_at):Date.now();const started=new Date().toISOString(),expires=new Date(base+30*86400000).toISOString();await env.DB.prepare("INSERT INTO agent_subscriptions (user_uid,status,started_at,expires_at,last_reference,updated_at) VALUES (?,'active',?,?,?,?) ON CONFLICT(user_uid) DO UPDATE SET status='active',started_at=excluded.started_at,expires_at=excluded.expires_at,last_reference=excluded.last_reference,updated_at=excluded.updated_at").bind(tx.buyer_uid,started,expires,tx.reference,now).run();}
 const p=await env.DB.prepare("SELECT title FROM properties WHERE id=?").bind(tx.property_id).first();const title=p?.title||"your property booking";
 try{await notify(env,tx.buyer_uid,"payment_success","Payment confirmed","Your payment for "+title+" was confirmed.","./leads.html");}catch(e){console.error("Buyer payment notification failed",e);}
 try{await notify(env,tx.seller_uid,"booking_payment","Customer payment received","A customer payment was confirmed for "+title+". Contact the customer to coordinate next steps.","./leads.html");}catch(e){console.error("Seller payment notification failed",e);}
 return true;
}

async function verifyPaymentRecord(env,tx,providerTransactionId){
 const secret=await decryptPaymentSecret(tx.secret_cipher,env);let data=null;
 if(tx.provider==="paystack"){
  const response=await fetch("https://api.paystack.co/transaction/verify/"+encodeURIComponent(tx.reference),{headers:{Authorization:"Bearer "+secret}});const payload=await response.json().catch(()=>({}));if(!response.ok||payload.status!==true)throw new Error("Paystack could not verify this transaction.");data=payload.data;
  if(data?.status!=="success"||data.reference!==tx.reference||Number(data.amount)!==Number(tx.amount_minor)||String(data.currency).toUpperCase()!==tx.currency||String(data.domain).toLowerCase()!==(tx.mode==="test"?"test":"live"))throw new Error("Paystack verification did not match the expected amount, currency, reference, environment, or status.");
 }else{
  if(!providerTransactionId)throw new Error("Flutterwave transaction ID is required for verification.");
  const response=await fetch("https://api.flutterwave.com/v3/transactions/"+encodeURIComponent(providerTransactionId)+"/verify",{headers:{Authorization:"Bearer "+secret}});const payload=await response.json().catch(()=>({}));if(!response.ok||payload.status!=="success")throw new Error("Flutterwave could not verify this transaction.");data=payload.data;
  if(data?.status!=="successful"||data.tx_ref!==tx.reference||amountMinor(data.amount,tx.currency)!==Number(tx.amount_minor)||String(data.currency).toUpperCase()!==tx.currency)throw new Error("Flutterwave verification did not match the expected amount, currency, reference, or status.");
 }
 await markPaymentSuccessful(env,tx,String(data.id||providerTransactionId||""));return {success:true,status:"success",reference:tx.reference,amount:tx.amount,currency:tx.currency,payment_type:tx.payment_type};
}

async function ensureShopPaymentTables(env){
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS shop_orders (id TEXT PRIMARY KEY,buyer_uid TEXT NOT NULL,currency TEXT NOT NULL,subtotal_minor INTEGER NOT NULL,commission_minor INTEGER NOT NULL DEFAULT 0,total_minor INTEGER NOT NULL,payment_provider TEXT NOT NULL DEFAULT 'manual',payment_reference TEXT UNIQUE,payment_status TEXT NOT NULL DEFAULT 'pending',order_status TEXT NOT NULL DEFAULT 'pending',delivery_address_json TEXT NOT NULL DEFAULT '{}',created_at TEXT NOT NULL,updated_at TEXT NOT NULL)").run();
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS shop_order_items (id TEXT PRIMARY KEY,order_id TEXT NOT NULL,shop_id TEXT NOT NULL,product_id TEXT NOT NULL,seller_uid TEXT NOT NULL,title_snapshot TEXT NOT NULL,quantity INTEGER NOT NULL,unit_price_minor INTEGER NOT NULL,line_total_minor INTEGER NOT NULL,commission_minor INTEGER NOT NULL)").run();
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS shop_commission_ledger (id TEXT PRIMARY KEY,order_id TEXT NOT NULL,shop_id TEXT NOT NULL,seller_uid TEXT NOT NULL,currency TEXT NOT NULL,gross_minor INTEGER NOT NULL,commission_minor INTEGER NOT NULL,seller_net_minor INTEGER NOT NULL,status TEXT NOT NULL DEFAULT 'pending',created_at TEXT NOT NULL,UNIQUE(order_id,shop_id))").run();
}
async function createShopOrderCheckout(env,user,b,headers){
 await ensureSchemaOnce(env,"paymentTables",()=>paymentTables(env));await ensureSchemaOnce(env,"ensureShopPaymentTables",()=>ensureShopPaymentTables(env));
 const raw=Array.isArray(b.items)?b.items:[],items=[];
 if(!raw.length||raw.length>30)return json({error:"Add between 1 and 30 products to your order."},400,headers);
 let currency="",subtotalMinor=0,commissionMinor=0;
 for(const entry of raw){
  const productId=clean(entry?.product_id,80),quantity=Number(entry?.quantity);
  if(!productId||!Number.isSafeInteger(quantity)||quantity<1||quantity>50)return json({error:"Each product needs a valid product ID and quantity (1–50)."},400,headers);
  const row=await env.DB.prepare("SELECT p.id,p.shop_id,p.title,p.price_minor,p.currency,p.inventory_qty,p.status,s.owner_uid,s.status AS shop_status,s.commission_bps FROM shop_products p JOIN shops s ON s.id=p.shop_id WHERE p.id=?").bind(productId).first();
  if(!row||row.status!=="active"||row.shop_status!=="active")return json({error:"A product in your order is no longer available."},409,headers);
  if(row.owner_uid===user.uid)return json({error:"You cannot purchase products from your own shop."},400,headers);
  if(row.inventory_qty<quantity)return json({error:"Not enough stock is available for "+row.title+"."},409,headers);
  const itemCurrency=String(row.currency||"").toUpperCase();
  if(!/^[A-Z]{3}$/.test(itemCurrency))return json({error:"A product has an invalid currency."},409,headers);
  if(currency&&currency!==itemCurrency)return json({error:"Checkout currently requires all products in one order to use the same currency."},400,headers);
  currency=itemCurrency;
  const lineTotal=Number(row.price_minor)*quantity;
  if(!Number.isSafeInteger(lineTotal)||lineTotal<=0)return json({error:"A product price must be greater than zero."},409,headers);
  const commission=Math.round(lineTotal*Math.max(0,Math.min(3000,Number(row.commission_bps)||0))/10000);
  subtotalMinor+=lineTotal;commissionMinor+=commission;
  items.push({...row,quantity,line_total_minor:lineTotal,commission_minor:commission});
 }
 if(!Number.isSafeInteger(subtotalMinor)||subtotalMinor<=0)return json({error:"The order total is invalid."},400,headers);
 const settings=await env.DB.prepare("SELECT provider,mode,public_key,secret_cipher,webhook_cipher FROM payment_settings WHERE id=1").first();
 if(!settings)return json({error:"The owner has not connected a payment provider."},409,headers);
 if(!env.PAYMENT_ENCRYPTION_KEY)return json({error:"Secure payment credential storage is not configured."},503,headers);
 const baseAmount=subtotalMinor/100,baseCurrency=currency,chargeCurrency=settings.provider==="paystack"?(currency==="USD"?"USD":"NGN"):currency;
 let amount=baseAmount,fxRate=1,fxRateDate=new Date().toISOString().slice(0,10),fxSource="same_currency";
 if(baseCurrency!==chargeCurrency){const fx=await paymentExchangeRate(baseCurrency,chargeCurrency);fxRate=fx.rate;fxRateDate=fx.date;fxSource=fx.source;amount=Math.round(baseAmount*fxRate*100)/100;}
 const minor=amountMinor(amount,chargeCurrency);
 if(!Number.isSafeInteger(minor)||minor<=0)return json({error:"The calculated order total is invalid."},400,headers);
 const orderId=crypto.randomUUID(),reference="CIV-SHOP-"+crypto.randomUUID().replace(/-/g,"").toUpperCase(),now=new Date().toISOString();
 await env.DB.prepare("INSERT INTO shop_orders (id,buyer_uid,currency,subtotal_minor,commission_minor,total_minor,payment_provider,payment_reference,payment_status,order_status,delivery_address_json,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,'pending','pending',?,?,?)").bind(orderId,user.uid,currency,subtotalMinor,commissionMinor,subtotalMinor,settings.provider,reference,JSON.stringify(b.delivery_address&&typeof b.delivery_address==="object"?b.delivery_address:{}),now,now).run();
 for(const item of items)await env.DB.prepare("INSERT INTO shop_order_items (id,order_id,shop_id,product_id,seller_uid,title_snapshot,quantity,unit_price_minor,line_total_minor,commission_minor) VALUES (?,?,?,?,?,?,?,?,?,?)").bind(crypto.randomUUID(),orderId,item.shop_id,item.id,item.owner_uid,item.title,item.quantity,item.price_minor,item.line_total_minor,item.commission_minor).run();
 await env.DB.prepare("INSERT INTO payment_transactions (id,reference,provider,mode,payment_type,booking_id,property_id,buyer_uid,seller_uid,amount,amount_minor,currency,base_amount,base_currency,fx_rate,fx_rate_date,secret_cipher,webhook_cipher,provider_transaction_id,status,created_at,updated_at,verified_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL,'pending',?,?,NULL)").bind(crypto.randomUUID(),reference,settings.provider,settings.mode,"shop_order",orderId,"SHOP_ORDER",user.uid,user.uid,amount,minor,chargeCurrency,baseAmount,baseCurrency,fxRate,fxRateDate,settings.secret_cipher,settings.webhook_cipher,now,now).run();
 try{
  const secret=await decryptPaymentSecret(settings.secret_cipher,env),returnUrl=env.PAYMENT_RETURN_URL||"https://civellara.github.io/payment-result.html";
  let checkoutUrl="";
  if(settings.provider==="paystack"){
   const response=await fetch("https://api.paystack.co/transaction/initialize",{method:"POST",headers:{Authorization:"Bearer "+secret,"Content-Type":"application/json"},body:JSON.stringify({email:user.email,amount:String(minor),currency:chargeCurrency,reference,callback_url:returnUrl,metadata:{order_id:orderId,payment_type:"shop_order"}})});
   const payload=await response.json().catch(()=>({}));
   if(!response.ok||payload.status!==true||!payload.data?.authorization_url)throw new Error("Paystack could not create a shop checkout session.");
   checkoutUrl=payload.data.authorization_url;
  }else{
   const response=await fetch("https://api.flutterwave.com/v3/payments",{method:"POST",headers:{Authorization:"Bearer "+secret,"Content-Type":"application/json"},body:JSON.stringify({tx_ref:reference,amount,currency:chargeCurrency,redirect_url:returnUrl,customer:{email:user.email},meta:{order_id:orderId,payment_type:"shop_order"},customizations:{title:"Civellara Shops",description:"Product order"}})});
   const payload=await response.json().catch(()=>({}));
   if(!response.ok||payload.status!=="success"||!payload.data?.link)throw new Error("Flutterwave could not create a shop checkout session.");
   checkoutUrl=payload.data.link;
  }
  return json({success:true,checkout_url:checkoutUrl,reference,order_id:orderId,amount,currency:chargeCurrency,base_amount:baseAmount,base_currency:baseCurrency,fx_rate:fxRate,fx_rate_date:fxRateDate,fx_source:fxSource,payment_type:"shop_order"},200,headers);
 }catch(error){
  const failedAt=new Date().toISOString();
  await env.DB.prepare("UPDATE payment_transactions SET status='checkout_failed',updated_at=? WHERE reference=? AND status='pending'").bind(failedAt,reference).run();
  await env.DB.prepare("UPDATE shop_orders SET payment_status='failed',order_status='cancelled',updated_at=? WHERE id=? AND payment_status='pending'").bind(failedAt,orderId).run();
  throw error;
 }
}

async function createPaymentCheckout(env,user,b,headers){
 await ensureSchemaOnce(env,"paymentTables",()=>paymentTables(env));const propertyId=clean(b.property_id,80),paymentType=clean(b.payment_type,30).toLowerCase();if(paymentType==="shop_order")return await createShopOrderCheckout(env,user,b,headers);if(paymentType==="agent_subscription"){await ensureSchemaOnce(env,"paymentPricingTable",()=>paymentPricingTable(env));const price=await env.DB.prepare("SELECT currency,agent_access_monthly_amount FROM payment_pricing WHERE id=1").first(),settings=await env.DB.prepare("SELECT provider,mode,public_key,secret_cipher,webhook_cipher FROM payment_settings WHERE id=1").first();const baseAmount=Number(price?.agent_access_monthly_amount||0),baseCurrency=String(price?.currency||"NGN").toUpperCase();if(!Number.isFinite(baseAmount)||baseAmount<=0)return json({error:"Owner has not configured the monthly Agent Access fee."},409,headers);if(!settings||!env.PAYMENT_ENCRYPTION_KEY)return json({error:"Secure payment provider setup is required."},409,headers);const currency=settings.provider==="paystack"?"NGN":baseCurrency;let amount=baseAmount,rate=1,rateDate=new Date().toISOString().slice(0,10);if(baseCurrency!==currency){const fx=await paymentExchangeRate(baseCurrency,currency);amount=baseAmount*fx.rate;rate=fx.rate;rateDate=fx.date;}const minor=amountMinor(amount,currency);if(!Number.isSafeInteger(minor)||minor<=0)return json({error:"Monthly subscription amount is invalid."},400,headers);const bookingId=crypto.randomUUID(),reference="ACP-"+crypto.randomUUID().replace(/-/g,"").toUpperCase(),now=new Date().toISOString();await env.DB.prepare("INSERT INTO bookings (id,property_id,buyer_uid,seller_uid,booking_type,requested_for,payment_reference,status,created_at,updated_at) VALUES (?, 'AGENT_ACCESS',?,?, 'agent_subscription','30-day Agent Access',?,'awaiting_payment',?,?)").bind(bookingId,user.uid,user.uid,reference,now,now).run();await env.DB.prepare("INSERT INTO payment_transactions (id,reference,provider,mode,payment_type,booking_id,property_id,buyer_uid,seller_uid,amount,amount_minor,currency,base_amount,base_currency,fx_rate,fx_rate_date,secret_cipher,webhook_cipher,provider_transaction_id,status,created_at,updated_at,verified_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL,'pending',?,?,NULL)").bind(crypto.randomUUID(),reference,settings.provider,settings.mode,paymentType,bookingId,"AGENT_ACCESS",user.uid,user.uid,amount,minor,currency,baseAmount,baseCurrency,rate,rateDate,settings.secret_cipher,settings.webhook_cipher,now,now).run();const secret=await decryptPaymentSecret(settings.secret_cipher,env),returnUrl=env.PAYMENT_RETURN_URL||"https://civellara.github.io/payment-result.html";let checkoutUrl="";if(settings.provider==="paystack"){const resp=await fetch("https://api.paystack.co/transaction/initialize",{method:"POST",headers:{Authorization:"Bearer "+secret,"Content-Type":"application/json"},body:JSON.stringify({email:user.email,amount:String(minor),currency,reference,callback_url:returnUrl,metadata:{booking_id:bookingId,payment_type:paymentType,subscription_days:30}})}),d=await resp.json().catch(()=>({}));if(!resp.ok||d.status!==true||!d.data?.authorization_url)throw new Error("Paystack checkout failed: "+clean(d.message||d.errors?.[0]?.message||("HTTP "+resp.status),220));checkoutUrl=d.data.authorization_url;}else{const resp=await fetch("https://api.flutterwave.com/v3/payments",{method:"POST",headers:{Authorization:"Bearer "+secret,"Content-Type":"application/json"},body:JSON.stringify({tx_ref:reference,amount,currency,redirect_url:returnUrl,customer:{email:user.email},meta:{booking_id:bookingId,payment_type:paymentType,subscription_days:30},customizations:{title:"Civellara Agent Access",description:"30-day property scouting and agent contacts"}})}),d=await resp.json().catch(()=>({}));if(!resp.ok||d.status!=="success"||!d.data?.link)throw new Error("Flutterwave failed to create subscription checkout.");checkoutUrl=d.data.link;}return json({success:true,checkout_url:checkoutUrl,amount,currency,base_amount:baseAmount,base_currency:baseCurrency,fx_rate:rate,fx_rate_date:rateDate,payment_type:paymentType,subscription_days:30},200,headers);}if(!propertyId||!["viewing_fee","booking_deposit"].includes(paymentType))return json({error:"Choose a valid property and payment type."},400,headers);
  const propertyDb=env.PROPERTY_DB||env.DB;
 let property=await propertyDb.prepare("SELECT id,seller_uid,title,price,currency,status FROM properties WHERE id=? AND status='published'").bind(propertyId).first();
 if(!property){
  const marketplace="https://agentcopilot-html.miaj66355.workers.dev";
  try{
   const liveResponse=await fetch(marketplace+"/api/properties/"+encodeURIComponent(propertyId),{headers:{Accept:"application/json"}});
   const liveData=await liveResponse.json().catch(()=>({}));
   if(liveResponse.ok&&liveData.property&&String(liveData.property.status||"").toLowerCase()==="published"&&String(liveData.property.id)===propertyId)property=liveData.property;
  }catch(error){console.error("Direct marketplace property lookup failed",error);}
  if(!property){
   try{
    const listResponse=await fetch(marketplace+"/api/properties?limit=40",{headers:{Accept:"application/json"}});
    const listData=await listResponse.json().catch(()=>({}));
    const match=Array.isArray(listData.properties)?listData.properties.find(item=>String(item.id)===propertyId&&String(item.status||"").toLowerCase()==="published"):null;
    if(listResponse.ok&&match)property=match;
   }catch(error){console.error("Marketplace listing-feed fallback failed",error);}
  }
 }
 if(!property)return json({error:"This Civellara listing could not be verified as currently published. Refresh the marketplace and try again."},404,headers);if(property.seller_uid===user.uid)return json({error:"You cannot pay to view or reserve your own listing."},400,headers);
 const pricing=await env.DB.prepare("SELECT * FROM payment_pricing WHERE id=1").first();if(!pricing)return json({error:"The owner has not configured viewing fees and booking deposits."},409,headers);
 const settings=await env.DB.prepare("SELECT provider,mode,public_key,secret_cipher,webhook_cipher FROM payment_settings WHERE id=1").first();
 const propertyCurrency=String(property.currency||pricing.currency).toUpperCase();if(!/^[A-Z]{3}$/.test(propertyCurrency))return json({error:"This listing has an invalid payment currency. Please contact support."},409,headers);
 const chargeCurrency=settings?.provider==="paystack"?(propertyCurrency==="USD"?"USD":"NGN"):propertyCurrency;
 let baseAmount=0,baseCurrency=String(pricing.currency||"USD").toUpperCase(),fxRate=1,fxRateDate=new Date().toISOString().slice(0,10),fxSource="same_currency";
 if(paymentType==="viewing_fee"){if(pricing.viewing_fee_mode==="fixed")baseAmount=Number(pricing.viewing_fee_amount);}
 else if(pricing.deposit_mode==="fixed")baseAmount=Number(pricing.deposit_amount);
 else if(pricing.deposit_mode==="percentage"){baseAmount=Number(property.price)*Number(pricing.deposit_amount)/100;baseCurrency=propertyCurrency;}
 if(!Number.isFinite(baseAmount)||baseAmount<0)return json({error:"The configured payment amount is invalid."},409,headers);
 if(baseAmount>0&&baseCurrency!==chargeCurrency){const fx=await paymentExchangeRate(baseCurrency,chargeCurrency);fxRate=fx.rate;fxRateDate=fx.date;fxSource=fx.source;}
 const digits=currencyDigits(chargeCurrency),factor=Math.pow(10,digits);let amount=Math.round(baseAmount*fxRate*factor)/factor;
 if(!Number.isFinite(amount))return json({error:"The converted payment amount is invalid."},400,headers);
 const bookingId=crypto.randomUUID(),now=new Date().toISOString(),requestedFor=clean(b.requested_for,100);
 if(amount<=0){await env.DB.prepare("INSERT INTO bookings (id,property_id,buyer_uid,seller_uid,booking_type,requested_for,payment_reference,status,created_at,updated_at) VALUES (?,?,?,?,?,?,NULL,'requested',?,?)").bind(bookingId,property.id,user.uid,property.seller_uid,paymentType,requestedFor,now,now).run();try{await notify(env,property.seller_uid,"viewing_request","New property request","A customer requested "+(paymentType==="viewing_fee"?"a viewing":"a booking")+" for "+property.title,"./leads.html");}catch(e){}return json({success:true,free:true,booking_id:bookingId,message:"Your request was sent. The seller will contact you to confirm the details."},201,headers);}
 if(!settings)return json({error:"The owner has not connected a payment provider."},409,headers);if(!env.PAYMENT_ENCRYPTION_KEY)return json({error:"Secure payment credential storage is not configured."},503,headers);
 const reference="ACP-"+crypto.randomUUID().replace(/-/g,"").toUpperCase(),minor=amountMinor(amount,chargeCurrency);if(!Number.isSafeInteger(minor)||minor<=0)return json({error:"The calculated payment amount is invalid."},400,headers);
 await env.DB.prepare("INSERT INTO bookings (id,property_id,buyer_uid,seller_uid,booking_type,requested_for,payment_reference,status,created_at,updated_at) VALUES (?,?,?,?,?,?,?,'awaiting_payment',?,?)").bind(bookingId,property.id,user.uid,property.seller_uid,paymentType,requestedFor,reference,now,now).run();
 await env.DB.prepare("INSERT INTO payment_transactions (id,reference,provider,mode,payment_type,booking_id,property_id,buyer_uid,seller_uid,amount,amount_minor,currency,base_amount,base_currency,fx_rate,fx_rate_date,secret_cipher,webhook_cipher,provider_transaction_id,status,created_at,updated_at,verified_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL,'pending',?,?,NULL)").bind(crypto.randomUUID(),reference,settings.provider,settings.mode,paymentType,bookingId,property.id,user.uid,property.seller_uid,amount,minor,chargeCurrency,baseAmount,baseCurrency,fxRate,fxRateDate,settings.secret_cipher,settings.webhook_cipher,now,now).run();
 const returnUrl=env.PAYMENT_RETURN_URL||"https://civellara.github.io/payment-result.html";let checkoutUrl="";
 try{
 const secret=await decryptPaymentSecret(settings.secret_cipher,env);
 if(settings.provider==="paystack"){
  const response=await fetch("https://api.paystack.co/transaction/initialize",{method:"POST",headers:{Authorization:"Bearer "+secret,"Content-Type":"application/json"},body:JSON.stringify({email:user.email,amount:String(minor),currency:chargeCurrency,reference,callback_url:returnUrl,metadata:{booking_id:bookingId,property_id:property.id,payment_type:paymentType}})});const payload=await response.json().catch(()=>({}));if(!response.ok||payload.status!==true||!payload.data?.authorization_url)throw new Error("Paystack could not create a checkout session.");checkoutUrl=payload.data.authorization_url;
 }else{
  const response=await fetch("https://api.flutterwave.com/v3/payments",{method:"POST",headers:{Authorization:"Bearer "+secret,"Content-Type":"application/json"},body:JSON.stringify({tx_ref:reference,amount,currency:chargeCurrency,redirect_url:returnUrl,customer:{email:user.email},meta:{booking_id:bookingId,property_id:property.id,payment_type:paymentType},customizations:{title:"Civellara property payment",description:paymentType==="viewing_fee"?"Property viewing fee":"Property booking deposit"}})});const payload=await response.json().catch(()=>({}));if(!response.ok||payload.status!=="success"||!payload.data?.link)throw new Error("Flutterwave could not create a checkout session.");checkoutUrl=payload.data.link;
 }
 }catch(error){const failedAt=new Date().toISOString();await env.DB.prepare("UPDATE payment_transactions SET status='checkout_failed',updated_at=? WHERE reference=? AND status='pending'").bind(failedAt,reference).run();await env.DB.prepare("UPDATE bookings SET status='checkout_failed',updated_at=? WHERE id=? AND status='awaiting_payment'").bind(failedAt,bookingId).run();throw error;}
 return json({success:true,checkout_url:checkoutUrl,reference,amount,currency:chargeCurrency,base_amount:baseAmount,base_currency:baseCurrency,fx_rate:fxRate,fx_rate_date:fxRateDate,fx_source:fxSource,payment_type:paymentType},200,headers);
}

async function ensureCompanyTables(env){
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS companies (id TEXT PRIMARY KEY,owner_uid TEXT NOT NULL,name TEXT NOT NULL,registration_number TEXT NOT NULL DEFAULT '',country TEXT NOT NULL,category TEXT NOT NULL,email TEXT NOT NULL,website TEXT NOT NULL DEFAULT '',phone TEXT NOT NULL DEFAULT '',address TEXT NOT NULL DEFAULT '',description TEXT NOT NULL DEFAULT '',status TEXT NOT NULL DEFAULT 'pending_review',created_at TEXT NOT NULL,updated_at TEXT NOT NULL)").run();
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS company_members (company_id TEXT NOT NULL,user_uid TEXT NOT NULL,email TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('owner','company_admin','agent')),status TEXT NOT NULL DEFAULT 'active',joined_at TEXT NOT NULL,PRIMARY KEY(company_id,user_uid))").run();
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS company_invites (id TEXT PRIMARY KEY,company_id TEXT NOT NULL,email TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('company_admin','agent')),token_hash TEXT NOT NULL UNIQUE,expires_at TEXT NOT NULL,created_at TEXT NOT NULL,invited_by TEXT NOT NULL,used_at TEXT)").run();
 try{await env.DB.prepare("ALTER TABLE companies ADD COLUMN logo_url TEXT NOT NULL DEFAULT ''").run()}catch{}
 try{await env.DB.prepare("ALTER TABLE marketplace_assets ADD COLUMN company_id TEXT").run()}catch{}
 try{await env.DB.prepare("ALTER TABLE marketplace_enquiries ADD COLUMN company_id TEXT").run()}catch{}
 await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_company_members_user ON company_members(user_uid,status)").run();
}
async function companyMembership(env,uid,companyId){
 if(companyId)return await env.DB.prepare("SELECT m.*,c.name AS company_name,c.status AS company_status,c.owner_uid FROM company_members m JOIN companies c ON c.id=m.company_id WHERE m.company_id=? AND m.user_uid=? AND m.status='active'").bind(companyId,uid).first();
 return await env.DB.prepare("SELECT m.*,c.name AS company_name,c.status AS company_status,c.owner_uid FROM company_members m JOIN companies c ON c.id=m.company_id WHERE m.user_uid=? AND m.status='active' ORDER BY m.joined_at LIMIT 1").bind(uid).first();
}
function randomHex(bytes=32){const a=crypto.getRandomValues(new Uint8Array(bytes));return Array.from(a,x=>x.toString(16).padStart(2,'0')).join('')}
async function sha256hex(value){const d=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(value));return Array.from(new Uint8Array(d),x=>x.toString(16).padStart(2,'0')).join('')}



function emailBase64Url(bytes){let binary="";for(const b of bytes)binary+=String.fromCharCode(b);return btoa(binary).replaceAll("=","").replaceAll("+","-").replaceAll("/","_");}
function emailFromBase64Url(value){const s=value.replaceAll("-","+").replaceAll("_","/");const raw=atob(s+"=".repeat((4-s.length%4)%4));return Uint8Array.from(raw,c=>c.charCodeAt(0));}
async function emailSignature(value,secret){const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(secret),{name:"HMAC",hash:"SHA-256"},false,["sign"]);return new Uint8Array(await crypto.subtle.sign("HMAC",key,new TextEncoder().encode(value)));}
async function makeUnsubscribeToken(email,env){const payload=emailBase64Url(new TextEncoder().encode(JSON.stringify({email,iat:Date.now()})));const sig=emailBase64Url(await emailSignature(payload,env.EMAIL_UNSUBSCRIBE_SECRET));return payload+"."+sig;}
async function verifyUnsubscribeToken(token,env){try{if(!env.EMAIL_UNSUBSCRIBE_SECRET)return null;const [payload,sig]=String(token||"").split(".");if(!payload||!sig)return null;const supplied=emailFromBase64Url(sig);const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(env.EMAIL_UNSUBSCRIBE_SECRET),{name:"HMAC",hash:"SHA-256"},false,["verify"]);if(!await crypto.subtle.verify("HMAC",key,supplied,new TextEncoder().encode(payload)))return null;const data=JSON.parse(new TextDecoder().decode(emailFromBase64Url(payload)));if(!data.email||!Number.isFinite(data.iat)||Date.now()-data.iat>365*24*60*60*1000||data.iat>Date.now()+60000)return null;return String(data.email).toLowerCase();}catch{return null;}}
function emailHtmlEscape(value){return String(value||"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
async function emailSendingReady(env){if(env.EMAIL_SENDING_ENABLED!=="true"||!env.RESEND_API_KEY||!env.EMAIL_FROM||!env.EMAIL_UNSUBSCRIBE_SECRET)return {ready:false,reason:"Add the Resend API key, authenticated sender address, unsubscribe secret and enable sending after verification."};try{const address=String(env.EMAIL_FROM).replace(/^[^<]*<|>$/g,"").trim();const domain=address.split("@").pop().toLowerCase();if(!domain||!address.includes("@"))return {ready:false,reason:"EMAIL_FROM must be a valid address on your authenticated sending domain."};const response=await fetch("https://api.resend.com/domains",{headers:{Authorization:"Bearer "+env.RESEND_API_KEY}});if(!response.ok)return {ready:false,reason:"The email provider could not verify the sender domain."};const data=await response.json();const match=(data.data||[]).find(d=>String(d.name||"").toLowerCase()===domain);if(!match||String(match.status||"").toLowerCase()!=="verified")return {ready:false,reason:"The sender domain is not verified at Resend. Verify its DNS records before enabling sending."};return {ready:true,domain};}catch{return {ready:false,reason:"Email provider readiness check failed."};}}
async function translateCampaignForLanguage(env,campaign,target){const language=String(target||"en");const names={"en":"English","zh-CN":"Simplified Chinese","hi":"Hindi","fr":"French","es":"Spanish","ar":"Arabic","pt":"Portuguese","de":"German","sw":"Swahili"};if(!names[language]||language==="en")return {subject:campaign.subject,body:campaign.body};const original=JSON.stringify({subject:campaign.subject,body:campaign.body}),cacheKey=await sha256hex("en|"+language+"|"+original);const cached=await env.DB.prepare("SELECT translated_text FROM translation_cache WHERE cache_key=?").bind(cacheKey).first();if(cached){try{return JSON.parse(cached.translated_text);}catch{}}if(!env.GEMINI_API_KEY)throw new Error("Campaign translation is not configured for "+language+".");const prompt="Translate this email campaign JSON into "+names[language]+". Return valid JSON only with exactly subject and body string fields. Preserve URLs, product names, company names, numbers and factual claims. Do not add claims or change meaning. JSON: "+original;const response=await fetch("https://generativelanguage.googleapis.com/v1beta/models/"+encodeURIComponent(env.GEMINI_MODEL||DEFAULT_MODEL)+":generateContent",{method:"POST",headers:{"Content-Type":"application/json","x-goog-api-key":env.GEMINI_API_KEY},body:JSON.stringify({contents:[{role:"user",parts:[{text:prompt}]}],generationConfig:{temperature:0.1,maxOutputTokens:1800,responseMimeType:"application/json"}})});const data=await response.json().catch(()=>({}));if(!response.ok)throw new Error("Campaign translation failed for "+language+".");const raw=(data.candidates?.[0]?.content?.parts||[]).map(p=>p.text||"").join("").trim();let translated;try{translated=JSON.parse(raw);}catch{throw new Error("Campaign translation returned invalid content for "+language+".");}if(typeof translated.subject!=="string"||typeof translated.body!=="string")throw new Error("Campaign translation was incomplete for "+language+".");await env.DB.prepare("INSERT OR REPLACE INTO translation_cache (cache_key,source_language,target_language,original_text,translated_text,created_at) VALUES (?,?,?,?,?,?)").bind(cacheKey,"en",language,original,JSON.stringify(translated),new Date().toISOString()).run();return translated;}
async function sendResendMessage(env,email,campaign,targetLanguage){const token=await makeUnsubscribeToken(email,env);const unsubscribe="https://civellara.github.io/email-unsubscribe.html?token="+encodeURIComponent(token),unsubscribeApi="https://agentcopilot-html.miaj66355.workers.dev/api/email/unsubscribe?token="+encodeURIComponent(token);const localized=await translateCampaignForLanguage(env,campaign,targetLanguage||campaign.language||"en");const subject=localized.subject,text=String(localized.body||"");const html='<div style="font-family:Arial,sans-serif;line-height:1.6;white-space:normal">'+emailHtmlEscape(text).split(String.fromCharCode(10)).join("<br>")+'</div><hr><p style="font-size:12px;color:#666">You are receiving this because you opted in to relevant Civellara email updates. <a href="'+unsubscribe+'">Unsubscribe</a>.</p>';const payload={from:env.EMAIL_FROM,to:[email],subject,html,text:text+String.fromCharCode(10,10)+"Unsubscribe: "+unsubscribe,headers:{"List-Unsubscribe":"<"+unsubscribeApi+">","List-Unsubscribe-Post":"List-Unsubscribe=One-Click"}};if(env.EMAIL_REPLY_TO)payload.reply_to=env.EMAIL_REPLY_TO;const response=await fetch("https://api.resend.com/emails",{method:"POST",headers:{"Authorization":"Bearer "+env.RESEND_API_KEY,"Content-Type":"application/json"},body:JSON.stringify(payload)});const data=await response.json().catch(()=>({}));if(!response.ok)throw new Error(clean(data.message||data.error||"Email provider rejected the message.",400));return data.id||"";}
async function processEmailCampaignBatch(env,campaignId,limit=25){const ready=await emailSendingReady(env);if(!ready.ready)return;const campaign=await env.DB.prepare("SELECT * FROM email_campaigns WHERE id=?").bind(campaignId).first();if(!campaign||!["queued","sending"].includes(campaign.status))return;if(campaign.audience==="prospects"&&!(await emailRegistryComplete(env)))return;const items=await env.DB.prepare("SELECT r.email,c.preferred_language FROM email_campaign_recipients r LEFT JOIN email_contacts c ON c.email=r.email WHERE r.campaign_id=? AND r.status='pending' ORDER BY r.updated_at LIMIT ?").bind(campaignId,Math.min(limit,50)).all();for(const item of items.results||[]){const email=String(item.email).toLowerCase();try{const suppressed=await env.DB.prepare("SELECT email FROM email_suppressions WHERE email=?").bind(email).first();const contact=await env.DB.prepare("SELECT is_registered,marketing_consent FROM email_contacts WHERE email=?").bind(email).first();const allowed=contact&&contact.marketing_consent===1&&(campaign.audience==="registered_users"?contact.is_registered===1:contact.is_registered===0);if(suppressed||!allowed){await env.DB.prepare("UPDATE email_campaign_recipients SET status='suppressed',last_error=?,updated_at=? WHERE campaign_id=? AND email=?").bind(suppressed?"Suppressed address":"Audience eligibility changed",new Date().toISOString(),campaignId,email).run();continue;}const id=await sendResendMessage(env,email,campaign,item.preferred_language||'en');await env.DB.prepare("UPDATE email_campaign_recipients SET status='sent',provider_message_id=?,attempts=attempts+1,last_error=NULL,updated_at=? WHERE campaign_id=? AND email=?").bind(id,new Date().toISOString(),campaignId,email).run();await env.DB.prepare("UPDATE email_campaigns SET sent_count=sent_count+1,status='sending',updated_at=? WHERE id=?").bind(new Date().toISOString(),campaignId).run();}catch(error){await env.DB.prepare("UPDATE email_campaign_recipients SET status='failed',attempts=attempts+1,last_error=?,updated_at=? WHERE campaign_id=? AND email=?").bind(clean(error.message,400),new Date().toISOString(),campaignId,email).run();await env.DB.prepare("UPDATE email_campaigns SET failed_count=failed_count+1,updated_at=? WHERE id=?").bind(new Date().toISOString(),campaignId).run();}}const pending=await env.DB.prepare("SELECT COUNT(*) AS total FROM email_campaign_recipients WHERE campaign_id=? AND status='pending'").bind(campaignId).first();if(!(pending?.total)){await env.DB.prepare("UPDATE email_campaigns SET status=CASE WHEN failed_count>0 THEN 'completed_with_errors' ELSE 'sent' END,sent_at=?,updated_at=? WHERE id=?").bind(new Date().toISOString(),new Date().toISOString(),campaignId).run();}else{await env.DB.prepare("UPDATE email_campaigns SET status='queued',updated_at=? WHERE id=?").bind(new Date().toISOString(),campaignId).run();}}
async function processDueEmailCampaigns(env){await ensureSchemaOnce(env,"ensureEmailEngineTables",()=>ensureEmailEngineTables(env));const now=new Date().toISOString();const rows=await env.DB.prepare("SELECT id FROM email_campaigns WHERE status IN ('queued','sending') AND (scheduled_at IS NULL OR scheduled_at<=?) ORDER BY created_at LIMIT 5").bind(now).all();for(const row of rows.results||[]){try{await processEmailCampaignBatch(env,row.id,25);}catch(error){console.error("Email campaign batch failed",row.id,error);}}}

async function ensureEmailEngineTables(env){
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS email_contacts (email TEXT PRIMARY KEY,user_uid TEXT UNIQUE,country TEXT NOT NULL DEFAULT '',preferred_language TEXT NOT NULL DEFAULT 'en',preferred_currency TEXT NOT NULL DEFAULT 'USD',is_registered INTEGER NOT NULL DEFAULT 0,marketing_consent INTEGER NOT NULL DEFAULT 0,consent_at TEXT,consent_source TEXT NOT NULL DEFAULT '',updated_at TEXT NOT NULL)").run();
 await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_email_contacts_registered ON email_contacts(is_registered,marketing_consent)").run();
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS email_campaigns (id TEXT PRIMARY KEY,name TEXT NOT NULL,audience TEXT NOT NULL,subject TEXT NOT NULL,body TEXT NOT NULL,country TEXT NOT NULL DEFAULT '',language TEXT NOT NULL DEFAULT '',status TEXT NOT NULL DEFAULT 'draft',created_by TEXT NOT NULL,created_at TEXT NOT NULL,updated_at TEXT NOT NULL)").run();
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS email_suppressions (email TEXT PRIMARY KEY,reason TEXT NOT NULL DEFAULT 'unsubscribe',created_at TEXT NOT NULL)").run();
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS translation_cache (cache_key TEXT PRIMARY KEY,source_language TEXT NOT NULL,target_language TEXT NOT NULL,original_text TEXT NOT NULL,translated_text TEXT NOT NULL,created_at TEXT NOT NULL)").run();
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS email_engine_settings (setting_key TEXT PRIMARY KEY,setting_value TEXT NOT NULL,updated_at TEXT NOT NULL)").run();
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS email_campaign_recipients (campaign_id TEXT NOT NULL,email TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending',attempts INTEGER NOT NULL DEFAULT 0,provider_message_id TEXT,last_error TEXT,updated_at TEXT NOT NULL,PRIMARY KEY(campaign_id,email))").run();
 await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_email_campaign_queue ON email_campaign_recipients(status,updated_at)").run();
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS email_delivery_events (id TEXT PRIMARY KEY,provider_message_id TEXT NOT NULL,event_type TEXT NOT NULL,email TEXT NOT NULL DEFAULT '',campaign_id TEXT NOT NULL DEFAULT '',payload_json TEXT NOT NULL DEFAULT '{}',created_at TEXT NOT NULL)").run();
 for(const statement of ["ALTER TABLE email_campaigns ADD COLUMN scheduled_at TEXT","ALTER TABLE email_campaigns ADD COLUMN sent_at TEXT","ALTER TABLE email_campaigns ADD COLUMN sent_count INTEGER NOT NULL DEFAULT 0","ALTER TABLE email_campaigns ADD COLUMN failed_count INTEGER NOT NULL DEFAULT 0","ALTER TABLE email_campaigns ADD COLUMN approved_by TEXT","ALTER TABLE email_campaigns ADD COLUMN approved_at TEXT"]) { try { await env.DB.prepare(statement).run(); } catch (_) {} }
}
async function emailRegistryComplete(env){await ensureSchemaOnce(env,"ensureEmailEngineTables",()=>ensureEmailEngineTables(env));const row=await env.DB.prepare("SELECT setting_value FROM email_engine_settings WHERE setting_key=?").bind("registered_sync_complete").first();return row?.setting_value==="true"||env.REGISTERED_USER_SYNC_COMPLETE==="true";}



async function ensureReferralTables(env){
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS referral_codes (user_uid TEXT PRIMARY KEY,code TEXT NOT NULL UNIQUE,created_at TEXT NOT NULL)").run();
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS referral_records (id TEXT PRIMARY KEY,referrer_uid TEXT NOT NULL,referred_uid TEXT NOT NULL UNIQUE,code TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending',created_at TEXT NOT NULL,qualified_at TEXT,reviewed_at TEXT,reviewed_by TEXT,evidence TEXT,rejection_reason TEXT,FOREIGN KEY(referrer_uid) REFERENCES referral_codes(user_uid))").run();
 await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_referral_records_referrer_status ON referral_records(referrer_uid,status)").run();
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS referral_rewards (id TEXT PRIMARY KEY,referrer_uid TEXT NOT NULL,milestone INTEGER NOT NULL,days INTEGER NOT NULL,created_at TEXT NOT NULL,UNIQUE(referrer_uid,milestone))").run();
}
function makeReferralCode(){return crypto.randomUUID().replace(/-/g,"").slice(0,10).toUpperCase();}
async function referralCodeFor(env,uid){
 await ensureSchemaOnce(env,"ensureReferralTables",()=>ensureReferralTables(env));
 let row=await env.DB.prepare("SELECT code FROM referral_codes WHERE user_uid=?").bind(uid).first();
 if(row)return row.code;
 for(let i=0;i<5;i++){const code=makeReferralCode();try{await env.DB.prepare("INSERT INTO referral_codes (user_uid,code,created_at) VALUES (?,?,?)").bind(uid,code,new Date().toISOString()).run();return code;}catch(e){if(i===4)throw e;}}
}
async function grantReferralMilestones(env,referrerUid){
 const countRow=await env.DB.prepare("SELECT COUNT(*) AS total FROM referral_records WHERE referrer_uid=? AND status='qualified'").bind(referrerUid).first();
 const qualified=Number(countRow?.total||0),milestones=Math.floor(qualified/5);
 if(!milestones)return [];
 await ensureSchemaOnce(env,"agentAccessTable",()=>agentAccessTable(env));
 const granted=[];
 for(let milestone=1;milestone<=milestones;milestone++){
  const exists=await env.DB.prepare("SELECT id FROM referral_rewards WHERE referrer_uid=? AND milestone=?").bind(referrerUid,milestone).first();
  if(exists)continue;
  const now=new Date(),sub=await env.DB.prepare("SELECT started_at,expires_at FROM agent_subscriptions WHERE user_uid=?").bind(referrerUid).first();
  const priorExpiry=sub?.expires_at&&Date.parse(sub.expires_at)>now.getTime()?new Date(sub.expires_at):now;
  const nextExpiry=new Date(priorExpiry.getTime()+30*86400000);
  const rewardId=crypto.randomUUID(),stamp=now.toISOString();
  await env.DB.prepare("INSERT INTO referral_rewards (id,referrer_uid,milestone,days,created_at) VALUES (?,?,?,?,?)").bind(rewardId,referrerUid,milestone,30,stamp).run();
  await env.DB.prepare("INSERT INTO agent_subscriptions (user_uid,status,started_at,expires_at,last_reference,updated_at) VALUES (?,'active',?,?,?,?) ON CONFLICT(user_uid) DO UPDATE SET status='active',expires_at=excluded.expires_at,last_reference=excluded.last_reference,updated_at=excluded.updated_at").bind(referrerUid,sub?.started_at||stamp,nextExpiry.toISOString(),"referral:"+rewardId,stamp).run();
  granted.push({milestone,days:30,expires_at:nextExpiry.toISOString()});
 }
 return granted;
}


async function ensureJobsTables(env){
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS job_profiles (user_uid TEXT PRIMARY KEY,profile_type TEXT NOT NULL CHECK(profile_type IN ('freelancer','employer')),full_name TEXT NOT NULL DEFAULT '',country TEXT NOT NULL DEFAULT '',headline TEXT NOT NULL DEFAULT '',bio TEXT NOT NULL DEFAULT '',skills_json TEXT NOT NULL DEFAULT '[]',experience_years INTEGER NOT NULL DEFAULT 0,availability TEXT NOT NULL DEFAULT 'open',work_mode TEXT NOT NULL DEFAULT 'remote',expected_rate REAL,currency TEXT NOT NULL DEFAULT 'USD',cv_url TEXT NOT NULL DEFAULT '',portfolio_url TEXT NOT NULL DEFAULT '',public_profile INTEGER NOT NULL DEFAULT 1,organization_name TEXT NOT NULL DEFAULT '',organization_website TEXT NOT NULL DEFAULT '',verification_status TEXT NOT NULL DEFAULT 'pending_review',updated_at TEXT NOT NULL)").run();
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY,employer_uid TEXT NOT NULL,organization_name TEXT NOT NULL,title TEXT NOT NULL,description TEXT NOT NULL,category TEXT NOT NULL DEFAULT 'General',employment_type TEXT NOT NULL,workplace_type TEXT NOT NULL,country TEXT NOT NULL,city TEXT NOT NULL DEFAULT '',salary_min REAL,salary_max REAL,currency TEXT NOT NULL DEFAULT 'USD',skills_json TEXT NOT NULL DEFAULT '[]',status TEXT NOT NULL DEFAULT 'pending_review' CHECK(status IN ('pending_review','published','rejected','suspended','closed')),review_note TEXT NOT NULL DEFAULT '',reviewed_by TEXT,created_at TEXT NOT NULL,updated_at TEXT NOT NULL)").run();
 await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_jobs_public ON jobs(status,created_at)").run();
 await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_jobs_employer ON jobs(employer_uid,created_at)").run();
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS job_applications (id TEXT PRIMARY KEY,job_id TEXT NOT NULL,applicant_uid TEXT NOT NULL,cover_letter TEXT NOT NULL,cv_url TEXT NOT NULL DEFAULT '',status TEXT NOT NULL DEFAULT 'submitted' CHECK(status IN ('submitted','reviewing','shortlisted','rejected','withdrawn')),created_at TEXT NOT NULL,updated_at TEXT NOT NULL,UNIQUE(job_id,applicant_uid))").run();
 await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_job_applications_candidate ON job_applications(applicant_uid,created_at)").run();
 await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_job_applications_job ON job_applications(job_id,created_at)").run();
}
function validHttpUrl(value){if(!value)return true;try{const u=new URL(value);return u.protocol==='https:';}catch{return false;}}
function safeJob(row){let skills=[];try{skills=JSON.parse(row.skills_json||'[]')}catch{}return {id:row.id,title:row.title,description:row.description,category:row.category,employment_type:row.employment_type,workplace_type:row.workplace_type,country:row.country,city:row.city,salary_min:row.salary_min,salary_max:row.salary_max,currency:row.currency,skills,organization_name:row.organization_name,status:row.status,created_at:row.created_at,updated_at:row.updated_at};}

export default {async scheduled(controller,env,ctx){ctx.waitUntil(recheckExternalListings(env,20));ctx.waitUntil(processDueEmailCampaigns(env));},async fetch(request,env,ctx){
 const origin=request.headers.get("Origin")||"";const allowed=(env.ALLOWED_ORIGIN||"https://civellara.github.io,https://www.civellara.github.io,https://etidoz1.github.io").split(",").map(x=>x.trim()).filter(Boolean);const headers=cors(origin,allowed);if(request.method==="OPTIONS")return origin&&!allowed.includes(origin)?json({error:"Origin not allowed."},403):new Response(null,{status:204,headers});
 const url=new URL(request.url);if(url.pathname==="/health"&&request.method==="GET")return json({status:"ok",service:"Civellara property marketplace",database:!!env.DB,ai:!!env.GEMINI_API_KEY,global_search:!!env.TAVILY_API_KEY},200,headers);
  if(url.pathname==="/api/registration/record"&&request.method==="POST"){
   const user=await currentUser(request,env,false);if(!user)return json({error:"Registration could not be verified."},401,headers);
   await ensureSchemaOnce(env,"registrationAnalyticsTable",async()=>{await env.DB.prepare("CREATE TABLE IF NOT EXISTS registration_events (user_uid TEXT PRIMARY KEY,country TEXT NOT NULL DEFAULT '',country_code TEXT NOT NULL DEFAULT '',account_type TEXT NOT NULL DEFAULT 'individual',registered_at TEXT NOT NULL)").run();await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_registration_events_registered_at ON registration_events(registered_at)").run();});
   const b=await request.json().catch(()=>({})),country=clean(b.country,100),countryCode=clean(b.country_code,2).toUpperCase(),accountType=clean(b.account_type,30).toLowerCase();
   if(!country||!/^[A-Z]{2}$/.test(countryCode))return json({error:"A valid registration country is required."},400,headers);
   const now=new Date().toISOString();const result=await env.DB.prepare("INSERT OR IGNORE INTO registration_events (user_uid,country,country_code,account_type,registered_at) VALUES (?,?,?,?,?)").bind(user.uid,country,countryCode,accountType||"individual",now).run();
   return json({success:true,recorded:!!result.meta?.changes,already_recorded:!result.meta?.changes},200,headers);
  }
  if(url.pathname==="/api/owner/registration-stats"&&request.method==="GET"){
   const user=await currentUser(request,env);if(!user)return json({error:"Please sign in."},401,headers);if(await userRole(user,env)!=="owner")return json({error:"Owner authority required."},403,headers);
   await ensureSchemaOnce(env,"registrationAnalyticsTable",async()=>{await env.DB.prepare("CREATE TABLE IF NOT EXISTS registration_events (user_uid TEXT PRIMARY KEY,country TEXT NOT NULL DEFAULT '',country_code TEXT NOT NULL DEFAULT '',account_type TEXT NOT NULL DEFAULT 'individual',registered_at TEXT NOT NULL)").run();await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_registration_events_registered_at ON registration_events(registered_at)").run();});
   const [total,today,week,month,countries]=await Promise.all([
    env.DB.prepare("SELECT COUNT(*) AS total FROM registration_events").first(),
    env.DB.prepare("SELECT COUNT(*) AS total FROM registration_events WHERE date(registered_at)=date('now')").first(),
    env.DB.prepare("SELECT COUNT(*) AS total FROM registration_events WHERE registered_at>=datetime('now','-7 days')").first(),
    env.DB.prepare("SELECT COUNT(*) AS total FROM registration_events WHERE strftime('%Y-%m',registered_at)=strftime('%Y-%m','now')").first(),
    env.DB.prepare("SELECT country,country_code,COUNT(*) AS total FROM registration_events GROUP BY country,country_code ORDER BY total DESC,country ASC LIMIT 20").all()
   ]);
   return json({total:total?.total||0,today:today?.total||0,last_7_days:week?.total||0,this_month:month?.total||0,countries:countries.results||[],counting_since:"activation",timezone:"UTC"},200,headers);
  }

 if(origin&&!allowed.includes(origin))return json({error:"Origin not allowed."},403,headers);
 try{

  if(url.pathname==="/api/referrals/me"&&request.method==="GET"){
   const user=await currentUser(request,env);if(!user)return json({error:"Please sign in with a verified account."},401,headers);
   const code=await referralCodeFor(env,user.uid),stats=await env.DB.prepare("SELECT SUM(CASE WHEN status='qualified' THEN 1 ELSE 0 END) AS qualified,SUM(CASE WHEN status='pending' THEN 1 ELSE 0 END) AS pending FROM referral_records WHERE referrer_uid=?").bind(user.uid).first();
   const rewards=await env.DB.prepare("SELECT COALESCE(SUM(days),0) AS days FROM referral_rewards WHERE referrer_uid=?").bind(user.uid).first();
   return json({code,link:"https://civellara.github.io/register.html?ref="+encodeURIComponent(code),qualified:Number(stats?.qualified||0),pending:Number(stats?.pending||0),reward_days:Number(rewards?.days||0),next_reward:30-(Number(stats?.qualified||0)%5)},200,headers);
  }
  if(url.pathname==="/api/referrals/claim"&&request.method==="POST"){
   const user=await currentUser(request,env,false);if(!user)return json({error:"Registration session could not be verified."},401,headers);
   const body=await request.json().catch(()=>({})),code=clean(body.code,20).toUpperCase();if(!code)return json({success:true,claimed:false},200,headers);
   await ensureSchemaOnce(env,"ensureReferralTables",()=>ensureReferralTables(env));
   const owner=await env.DB.prepare("SELECT user_uid FROM referral_codes WHERE code=?").bind(code).first();
   if(!owner)return json({error:"This referral link is invalid or expired."},400,headers);
   if(owner.user_uid===user.uid)return json({error:"You cannot refer your own account."},400,headers);
   const already=await env.DB.prepare("SELECT id FROM referral_records WHERE referred_uid=?").bind(user.uid).first();
   if(already)return json({success:true,claimed:false,message:"A referral has already been attached to this account."},200,headers);
   await env.DB.prepare("INSERT INTO referral_records (id,referrer_uid,referred_uid,code,status,created_at) VALUES (?,?,?,?,'pending',?)").bind(crypto.randomUUID(),owner.user_uid,user.uid,code,new Date().toISOString()).run();
   return json({success:true,claimed:true,message:"Referral recorded. It will be reviewed after meaningful platform use."},201,headers);
  }
  if(url.pathname==="/api/admin/referrals"&&request.method==="GET"){
   const admin=await currentUser(request,env);if(!admin||!(await isAdmin(admin,env)))return json({error:"Administrator access required."},403,headers);
   await ensureSchemaOnce(env,"ensureReferralTables",()=>ensureReferralTables(env));
   const rows=await env.DB.prepare("SELECT r.id,r.referrer_uid,r.referred_uid,r.code,r.status,r.created_at,r.qualified_at,rc.code AS referrer_code FROM referral_records r LEFT JOIN referral_codes rc ON rc.user_uid=r.referrer_uid WHERE r.status='pending' ORDER BY r.created_at ASC LIMIT 100").all();
   return json({referrals:rows.results||[]},200,headers);
  }
  if(url.pathname==="/api/admin/referrals/review"&&request.method==="POST"){
   const admin=await currentUser(request,env);if(!admin||!(await isAdmin(admin,env)))return json({error:"Administrator access required."},403,headers);
   await ensureSchemaOnce(env,"ensureReferralTables",()=>ensureReferralTables(env));
   const body=await request.json().catch(()=>({})),id=clean(body.id,80),decision=clean(body.decision,20),evidence=clean(body.evidence,1200),activityDays=Number(body.activity_days||0),activityTypes=Number(body.activity_types||0),reason=clean(body.reason,500);
   if(!id||!["qualified","rejected"].includes(decision))return json({error:"A referral ID and valid decision are required."},400,headers);
   const referral=await env.DB.prepare("SELECT * FROM referral_records WHERE id=? AND status='pending'").bind(id).first();if(!referral)return json({error:"Pending referral not found."},404,headers);
   if(Date.now()-Date.parse(referral.created_at)<7*86400000)return json({error:"This referral must be at least seven days old before review."},409,headers);
   if(decision==="qualified"&&(evidence.length<30||activityDays<2||activityTypes<2))return json({error:"Qualification requires documented meaningful use, at least two distinct activity days, and at least two different genuine activity types."},400,headers);
   const stamp=new Date().toISOString();
   await env.DB.prepare("UPDATE referral_records SET status=?,qualified_at=?,reviewed_at=?,reviewed_by=?,evidence=?,rejection_reason=? WHERE id=? AND status='pending'").bind(decision,decision==="qualified"?stamp:null,stamp,admin.uid,evidence,decision==="rejected"?reason:null,id).run();
   const rewards=decision==="qualified"?await grantReferralMilestones(env,referral.referrer_uid):[];
   if(decision==="qualified")await notify(env,referral.referrer_uid,"referral_reward","Referral qualified","A referred member has passed review. "+(rewards.length?rewards.map(x=>x.days+" premium days").join(", ")+" have been added to your account.":"Your progress toward the next 30-day reward has increased."),"./referrals.html");
   return json({success:true,decision,rewards},200,headers);
  }

  if(url.pathname==='/api/opportunities/waitlist'&&request.method==='POST'){
   await env.DB.prepare("CREATE TABLE IF NOT EXISTS opportunities_waitlist (email TEXT PRIMARY KEY,interest TEXT NOT NULL DEFAULT 'general',country TEXT NOT NULL DEFAULT '',source TEXT NOT NULL DEFAULT 'opportunities-page',created_at TEXT NOT NULL)").run();
   await env.DB.prepare("CREATE TABLE IF NOT EXISTS opportunities_waitlist_rate (ip_hash TEXT PRIMARY KEY,window_started INTEGER NOT NULL,request_count INTEGER NOT NULL DEFAULT 0)").run();
   const b=await request.json().catch(()=>({}));
   if(clean(b.website,200))return json({success:true,message:'You are on the launch interest list.'},201,headers);
   const email=clean(b.email,254).toLowerCase(),interest=clean(b.interest,40),country=clean(b.country,80);
   if(!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email))return json({error:'Enter a valid email address.'},400,headers);
   const allowedInterest=['invest','partner','funding','acquire','collaborate','general'];if(!allowedInterest.includes(interest))return json({error:'Choose a valid interest.'},400,headers);
   const ip=request.headers.get('CF-Connecting-IP')||'unknown',digest=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(ip)),ipHash=Array.from(new Uint8Array(digest)).map(x=>x.toString(16).padStart(2,'0')).join(''),now=Date.now(),hour=60*60*1000;
   await env.DB.prepare("INSERT INTO opportunities_waitlist_rate (ip_hash,window_started,request_count) VALUES (?,?,1) ON CONFLICT(ip_hash) DO UPDATE SET request_count=CASE WHEN window_started<? THEN 1 ELSE request_count+1 END,window_started=CASE WHEN window_started<? THEN ? ELSE window_started END").bind(ipHash,now,now-hour,now-hour,now).run();
   const rate=await env.DB.prepare('SELECT request_count FROM opportunities_waitlist_rate WHERE ip_hash=?').bind(ipHash).first();if((rate?.request_count||0)>5)return json({error:'Too many attempts. Please try again later.'},429,headers);
   await env.DB.prepare("INSERT INTO opportunities_waitlist (email,interest,country,source,created_at) VALUES (?,?,?,?,?) ON CONFLICT(email) DO UPDATE SET interest=excluded.interest,country=excluded.country").bind(email,interest,country,'opportunities-page',new Date(now).toISOString()).run();
   return json({success:true,message:'You are on the list. We will use this email for Opportunities launch updates.'},201,headers);
  }
  if(url.pathname==="/api/payments/checkout"&&request.method==="POST"){
   const user=await currentUser(request,env);if(!user)return json({error:"Please sign in before making a payment."},401,headers);if(!user.email)return json({error:"Your account needs a valid email address for payment checkout."},400,headers);const b=await request.json();return await createPaymentCheckout(env,user,b,headers);
  }
if(url.pathname==="/api/payments/verify"&&request.method==="GET"){
   const user=await currentUser(request,env);if(!user)return json({error:"Please sign in to verify your payment."},401,headers);const reference=clean(url.searchParams.get("reference"),100),providerTransactionId=clean(url.searchParams.get("transaction_id"),100);if(!reference)return json({error:"Payment reference is required."},400,headers);await ensureSchemaOnce(env,"paymentTables",()=>paymentTables(env));const tx=await env.DB.prepare("SELECT * FROM payment_transactions WHERE reference=? AND buyer_uid=?").bind(reference,user.uid).first();if(!tx)return json({error:"Payment record not found for this account."},404,headers);if(tx.status==="success")return json({success:true,status:"success",reference:tx.reference,amount:tx.amount,currency:tx.currency,payment_type:tx.payment_type},200,headers);try{return json(await verifyPaymentRecord(env,tx,providerTransactionId),200,headers);}catch(e){return json({success:false,status:tx.status,error:e.message},409,headers);}
  }
if(url.pathname==="/api/webhooks/paystack"&&request.method==="POST"){
   await ensureSchemaOnce(env,"paymentTables",()=>paymentTables(env));const raw=await request.text();let event;try{event=JSON.parse(raw);}catch{return json({error:"Invalid webhook payload."},400,headers);}const reference=clean(event?.data?.reference,100);if(!reference)return json({received:true},200,headers);const tx=await env.DB.prepare("SELECT * FROM payment_transactions WHERE reference=? AND provider='paystack'").bind(reference).first();if(!tx)return json({received:true},200,headers);const secret=await decryptPaymentSecret(tx.secret_cipher,env);let valid=false;const modern=request.headers.get("Paystack-Signature")||"";if(modern&&tx.webhook_cipher){const webhookSecret=await decryptPaymentSecret(tx.webhook_cipher,env);let timestamp="",signatures=[];for(const part of modern.split(",")){const [k,...rest]=part.trim().split("=");const value=rest.join("=");if(k==="t")timestamp=value;if(k==="v1")signatures.push(value.includes(":")?value.slice(value.indexOf(":")+1):value);}const t=Number(timestamp);if(Number.isFinite(t)&&Math.abs(Math.floor(Date.now()/1000)-t)<=300){const expected=await hmacHex(webhookSecret,timestamp+"."+raw);valid=signatures.some(sig=>safeEqual(sig.toLowerCase(),expected));}}if(!valid){const legacy=request.headers.get("x-paystack-signature")||"";if(legacy){const expected=await hmacHex(secret,raw);valid=safeEqual(legacy.toLowerCase(),expected);}}if(!valid)return json({error:"Invalid Paystack webhook signature."},401,headers);if(event.event==="charge.success")try{await verifyPaymentRecord(env,tx,"");}catch(e){console.error("Paystack webhook verification failed",e);return json({error:"Paystack transaction verification failed. Provider may retry this webhook."},503,headers);}return json({received:true},200,headers);
  }
if(url.pathname==="/api/webhooks/flutterwave"&&request.method==="POST"){
   await ensureSchemaOnce(env,"paymentTables",()=>paymentTables(env));const raw=await request.text();let event;try{event=JSON.parse(raw);}catch{return json({error:"Invalid webhook payload."},400,headers);}
   const data=event?.data||{},reference=clean(data.tx_ref||data.reference,100);if(!reference)return json({received:true},200,headers);
   const tx=await env.DB.prepare("SELECT * FROM payment_transactions WHERE reference=? AND provider='flutterwave'").bind(reference).first();if(!tx)return json({received:true},200,headers);
   // Flutterwave sends the configured webhook secret hash verbatim in `verif-hash`; it is not an HMAC of the request body.
   const webhookSecret=await decryptPaymentSecret(tx.webhook_cipher,env),signature=request.headers.get("verif-hash")||"";
   if(!safeEqual(signature,webhookSecret))return json({error:"Invalid Flutterwave webhook signature."},401,headers);
   if(data.status==="successful"||event.type==="charge.completed")try{await verifyPaymentRecord(env,tx,String(data.id||""));}catch(e){console.error("Flutterwave webhook verification failed",e);return json({error:"Flutterwave transaction verification failed. Provider may retry this webhook."},503,headers);}
   return json({received:true},200,headers);
  }
if(url.pathname==="/api/payments/history"&&request.method==="GET"){
    const user=await currentUser(request,env);if(!user)return json({error:"Please sign in to view payment history."},401,headers);
    await ensureSchemaOnce(env,"paymentTables",()=>paymentTables(env));const admin=await isAdmin(user,env);
    const sql="SELECT id,reference,provider,mode,payment_type,booking_id,property_id,buyer_uid,seller_uid,amount,currency,status,created_at,updated_at,verified_at,base_amount,base_currency,fx_rate,fx_rate_date FROM payment_transactions "+(admin?"":"WHERE seller_uid=? OR buyer_uid=? ")+"ORDER BY created_at DESC LIMIT 100";
    const rows=admin?await env.DB.prepare(sql).all():await env.DB.prepare(sql).bind(user.uid,user.uid).all();
    const propertyDb=env.PROPERTY_DB||env.DB,payments=[];
    for(const tx of rows.results||[]){let property=null;try{property=await propertyDb.prepare("SELECT title,seller_name FROM properties WHERE id=?").bind(tx.property_id).first();}catch(e){console.warn("Payment property details unavailable",tx.property_id,e);}
     payments.push({...tx,property_title:tx.payment_type==="shop_order"?"Civellara Shops order "+String(tx.booking_id).slice(0,8):(property?.title||"Property no longer available"),seller_name:tx.payment_type==="shop_order"?"Civellara Shops":(property?.seller_name||"")});
    }
    return json({payments,scope:admin?"all":"own"},200,headers);
   }
if(url.pathname==="/api/owner/payment-pricing"&&(request.method==="GET"||request.method==="PUT")){
    const user=await currentUser(request,env);if(!user)return json({error:"Please sign in."},401,headers);if((await userRole(user,env))!=="owner")return json({error:"Only the platform owner can change payment pricing."},403,headers);await ensureSchemaOnce(env,"paymentPricingTable",()=>paymentPricingTable(env));
    if(request.method==="GET"){const row=await env.DB.prepare("SELECT currency,viewing_fee_mode,viewing_fee_amount,deposit_mode,deposit_amount,agent_access_monthly_amount,updated_at FROM payment_pricing WHERE id=1").first();return json({pricing:row||{currency:"NGN",viewing_fee_mode:"free",viewing_fee_amount:0,deposit_mode:"off",deposit_amount:0,agent_access_monthly_amount:0}},200,headers);}
    const b=await request.json(),currency=clean(b.currency,3).toUpperCase(),viewMode=clean(b.viewing_fee_mode,10).toLowerCase(),depositMode=clean(b.deposit_mode,12).toLowerCase(),viewAmount=Number(b.viewing_fee_amount),depositAmount=Number(b.deposit_amount),agentAccessAmount=Number(b.agent_access_monthly_amount??0);
    if(!/^[A-Z]{3}$/.test(currency)||!["free","fixed"].includes(viewMode)||!["off","fixed","percentage"].includes(depositMode)||!Number.isFinite(viewAmount)||!Number.isFinite(depositAmount)||!Number.isFinite(agentAccessAmount)||viewAmount<0||depositAmount<0||agentAccessAmount<0||viewAmount>1000000000||depositAmount>1000000000||agentAccessAmount>1000000000)return json({error:"Enter a valid currency and non-negative fee/deposit values."},400,headers);
    if(viewMode==="fixed"&&viewAmount<=0)return json({error:"A fixed viewing fee must be greater than zero."},400,headers);
    if(depositMode==="fixed"&&depositAmount<=0)return json({error:"A fixed booking deposit must be greater than zero."},400,headers);
    if(depositMode==="percentage"&&(depositAmount<=0||depositAmount>100))return json({error:"The deposit percentage must be greater than 0 and no more than 100."},400,headers);
    const now=new Date().toISOString();await env.DB.prepare("INSERT INTO payment_pricing (id,currency,viewing_fee_mode,viewing_fee_amount,deposit_mode,deposit_amount,agent_access_monthly_amount,updated_by,updated_at) VALUES (1,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET currency=excluded.currency,viewing_fee_mode=excluded.viewing_fee_mode,viewing_fee_amount=excluded.viewing_fee_amount,deposit_mode=excluded.deposit_mode,deposit_amount=excluded.deposit_amount,agent_access_monthly_amount=excluded.agent_access_monthly_amount,updated_by=excluded.updated_by,updated_at=excluded.updated_at").bind(currency,viewMode,viewMode==="fixed"?viewAmount:0,depositMode,depositMode==="off"?0:depositAmount,agentAccessAmount,user.uid,now).run();
    return json({success:true,message:"Viewing fee and booking deposit rules saved.",pricing:{currency,viewing_fee_mode:viewMode,viewing_fee_amount:viewMode==="fixed"?viewAmount:0,deposit_mode:depositMode,deposit_amount:depositMode==="off"?0:depositAmount,agent_access_monthly_amount:agentAccessAmount},updated_at:now},200,headers);
   }
if(url.pathname==="/api/owner/payment-settings"&&(request.method==="GET"||request.method==="PUT")){
    const user=await currentUser(request,env);if(!user)return json({error:"Please sign in."},401,headers);if((await userRole(user,env))!=="owner")return json({error:"Only the platform owner can change payment credentials."},403,headers);await ensureSchemaOnce(env,"paymentTables",()=>paymentTables(env));
    if(request.method==="GET"){const row=await env.DB.prepare("SELECT provider,mode,public_key,updated_at FROM payment_settings WHERE id=1").first();let encryptionReady=false;try{await paymentCryptoKey(env);encryptionReady=true;}catch{}const paystackEnvSecret=String(env.PAYSTACK_SECRET_KEY||"").trim(),paystackSecretMode=paystackEnvSecret.startsWith("sk_live_")?"live":paystackEnvSecret.startsWith("sk_test_")?"test":"unknown";return json({configured:!!row,provider:row?.provider||"paystack",mode:row?.mode||(paystackSecretMode!=="unknown"?paystackSecretMode:"test"),public_key:row?.public_key||"",updated_at:row?.updated_at||null,encryption_ready:encryptionReady,paystack_secret_ready:!!paystackEnvSecret,paystack_secret_mode:paystackSecretMode},200,headers);}
    const b=await request.json(),provider=clean(b.provider,20).toLowerCase(),mode=clean(b.mode,10).toLowerCase(),publicKey=typeof b.public_key==="string"?b.public_key.trim().slice(0,240):"",secretKey=typeof b.secret_key==="string"?b.secret_key.trim():"",effectiveSecretKey=secretKey||(provider==="paystack"?String(env.PAYSTACK_SECRET_KEY||"").trim():""),webhookSecret=typeof b.webhook_secret==="string"?b.webhook_secret.trim():"";
    if(!["paystack","flutterwave"].includes(provider)||!["test","live"].includes(mode)||!publicKey||publicKey.length>240||secretKey.length>500||webhookSecret.length>500)return json({error:"Choose a provider and mode, and enter a valid public key. New or changed provider credentials must be supplied."},400,headers);
    const existing=await env.DB.prepare("SELECT provider,mode,public_key,secret_cipher,webhook_cipher FROM payment_settings WHERE id=1").first();
    const sameConnection=existing&&existing.provider===provider&&existing.mode===mode&&existing.public_key===publicKey;
    if((!sameConnection||!existing.secret_cipher)&&!effectiveSecretKey)return json({error:provider==="paystack"?"Configure PAYSTACK_SECRET_KEY in Cloudflare or enter the Paystack secret key here.":"Enter the provider secret key when connecting a new provider or switching test/live mode."},400,headers);if(provider==="paystack"){const secretMode=effectiveSecretKey.startsWith("sk_live_")?"live":effectiveSecretKey.startsWith("sk_test_")?"test":"unknown",publicMode=publicKey.startsWith("pk_live_")?"live":publicKey.startsWith("pk_test_")?"test":"unknown";if(secretMode==="unknown"||publicMode==="unknown")return json({error:"Paystack keys must be valid sk_test_/sk_live_ and pk_test_/pk_live_ keys."},400,headers);if(secretMode!==mode||publicMode!==mode)return json({error:"The Paystack public key, secret key, and selected environment must all match (test or live)."},400,headers);}
    if(provider==="flutterwave"&&(!sameConnection||!existing.webhook_cipher)&&!webhookSecret)return json({error:"Enter the Flutterwave webhook secret when connecting or switching mode."},400,headers);
    let secretCipher=existing?.secret_cipher,webhookCipher=existing?.webhook_cipher??"";try{if(effectiveSecretKey)secretCipher=await encryptPaymentSecret(effectiveSecretKey,env);if(webhookSecret)webhookCipher=await encryptPaymentSecret(webhookSecret,env);else if(provider==="paystack"&&!sameConnection)webhookCipher="";}catch(e){return json({error:e.message},503,headers);}
    const now=new Date().toISOString();await env.DB.prepare("INSERT INTO payment_settings (id,provider,mode,public_key,secret_cipher,webhook_cipher,updated_by,updated_at) VALUES (1,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET provider=excluded.provider,mode=excluded.mode,public_key=excluded.public_key,secret_cipher=excluded.secret_cipher,webhook_cipher=excluded.webhook_cipher,updated_by=excluded.updated_by,updated_at=excluded.updated_at").bind(provider,mode,publicKey,secretCipher,webhookCipher,user.uid,now).run();
    return json({success:true,message:"Payment provider credentials saved securely.",provider,mode,updated_at:now},200,headers);
   }

  
   if(url.pathname==='/api/jobs'&&request.method==='GET'){
    await ensureSchemaOnce(env,"ensureJobsTables",()=>ensureJobsTables(env));const q=clean(url.searchParams.get('q')||'',100),country=clean(url.searchParams.get('country')||'',80),work=clean(url.searchParams.get('workplace_type')||'',20),type=clean(url.searchParams.get('employment_type')||'',30),limit=Math.min(Math.max(Number(url.searchParams.get('limit')||30),1),60);let sql="SELECT * FROM jobs WHERE status='published'",args=[];if(q){sql+=' AND (title LIKE ? OR description LIKE ? OR skills_json LIKE ?)';args.push('%'+q+'%','%'+q+'%','%'+q+'%');}if(country){sql+=' AND country=?';args.push(country);}if(['remote','hybrid','onsite'].includes(work)){sql+=' AND workplace_type=?';args.push(work);}if(['full_time','part_time','contract','temporary','internship','freelance'].includes(type)){sql+=' AND employment_type=?';args.push(type);}sql+=' ORDER BY created_at DESC LIMIT ?';args.push(limit);const r=await env.DB.prepare(sql).bind(...args).all();return json({jobs:(r.results||[]).map(safeJob)},200,headers);
   }
   if(url.pathname==='/api/jobs/profile'&&request.method==='GET'){
    const user=await currentUser(request,env);if(!user)return json({error:'Sign in to view your professional profile.'},401,headers);await ensureSchemaOnce(env,"ensureJobsTables",()=>ensureJobsTables(env));const row=await env.DB.prepare('SELECT * FROM job_profiles WHERE user_uid=?').bind(user.uid).first();if(!row)return json({profile:null},200,headers);let skills=[];try{skills=JSON.parse(row.skills_json||'[]')}catch{}return json({profile:{profile_type:row.profile_type,full_name:row.full_name,country:row.country,headline:row.headline,bio:row.bio,skills,experience_years:row.experience_years,availability:row.availability,work_mode:row.work_mode,expected_rate:row.expected_rate,currency:row.currency,cv_url:row.cv_url,portfolio_url:row.portfolio_url,public_profile:!!row.public_profile,organization_name:row.organization_name,organization_website:row.organization_website,verification_status:row.verification_status}},200,headers);
   }
   if(url.pathname==='/api/jobs/profile'&&request.method==='PUT'){
    const user=await currentUser(request,env);if(!user)return json({error:'Sign in to save your professional profile.'},401,headers);await ensureSchemaOnce(env,"ensureJobsTables",()=>ensureJobsTables(env));const b=await request.json().catch(()=>({})),type=clean(b.profile_type,20),name=clean(b.full_name,100),country=clean(b.country,80),headline=clean(b.headline,140),bio=redactContactText(clean(b.bio,2500)),skills=Array.isArray(b.skills)?[...new Set(b.skills.map(x=>clean(x,40)).filter(Boolean))].slice(0,30):[],years=Math.max(0,Math.min(60,Math.floor(Number(b.experience_years)||0))),availability=clean(b.availability,20),work=clean(b.work_mode,20),rate=b.expected_rate===''||b.expected_rate==null?null:Number(b.expected_rate),currency=clean(b.currency||'USD',3).toUpperCase(),cv=clean(b.cv_url,500),portfolio=clean(b.portfolio_url,500),org=clean(b.organization_name,140),website=clean(b.organization_website,500);if(!['freelancer','employer'].includes(type)||!name||!country)return json({error:'Choose a profile type and provide your name and country.'},400,headers);if(!validHttpUrl(cv)||!validHttpUrl(portfolio)||!validHttpUrl(website))return json({error:'CV, portfolio and company website links must use HTTPS.'},400,headers);if(type==='freelancer'&&(!headline||bio.length<40||skills.length===0))return json({error:'Freelancers need a professional headline, a short bio of at least 40 characters and at least one skill.'},400,headers);if(type==='employer'&&!org)return json({error:'Enter your organization or hiring name.'},400,headers);if(rate!==null&&(!Number.isFinite(rate)||rate<0))return json({error:'Enter a valid expected rate.'},400,headers);const now=new Date().toISOString();await env.DB.prepare("INSERT INTO job_profiles (user_uid,profile_type,full_name,country,headline,bio,skills_json,experience_years,availability,work_mode,expected_rate,currency,cv_url,portfolio_url,public_profile,organization_name,organization_website,verification_status,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'pending_review',?) ON CONFLICT(user_uid) DO UPDATE SET profile_type=excluded.profile_type,full_name=excluded.full_name,country=excluded.country,headline=excluded.headline,bio=excluded.bio,skills_json=excluded.skills_json,experience_years=excluded.experience_years,availability=excluded.availability,work_mode=excluded.work_mode,expected_rate=excluded.expected_rate,currency=excluded.currency,cv_url=excluded.cv_url,portfolio_url=excluded.portfolio_url,public_profile=excluded.public_profile,organization_name=excluded.organization_name,organization_website=excluded.organization_website,updated_at=excluded.updated_at").bind(user.uid,type,name,country,headline,bio,JSON.stringify(skills),years,availability||'open',work||'remote',rate,currency,cv,portfolio,b.public_profile===false?0:1,org,website,now).run();return json({success:true,message:type==='freelancer'?'Professional profile saved.':'Employer profile saved and marked for verification review.'},200,headers);
   }
   if(url.pathname==='/api/jobs'&&request.method==='POST'){
    const user=await currentUser(request,env);if(!user)return json({error:'Sign in to publish a job.'},401,headers);await ensureSchemaOnce(env,"ensureJobsTables",()=>ensureJobsTables(env));const profile=await env.DB.prepare("SELECT * FROM job_profiles WHERE user_uid=? AND profile_type='employer'").bind(user.uid).first();if(!profile)return json({error:'Create an employer profile before posting a job.'},403,headers);if(profile.verification_status!=='verified')return json({error:'Your employer profile is awaiting verification before you can publish vacancies.'},403,headers);const b=await request.json().catch(()=>({})),title=clean(b.title,140),description=redactContactText(clean(b.description,5000)),category=clean(b.category||'General',60),employment=clean(b.employment_type,30),work=clean(b.workplace_type,20),country=clean(b.country||profile.country,80),city=clean(b.city,80),min=b.salary_min===''||b.salary_min==null?null:Number(b.salary_min),max=b.salary_max===''||b.salary_max==null?null:Number(b.salary_max),currency=clean(b.currency||'USD',3).toUpperCase(),skills=Array.isArray(b.skills)?[...new Set(b.skills.map(x=>clean(x,40)).filter(Boolean))].slice(0,20):[];if(title.length<5||description.length<80||!country||!['full_time','part_time','contract','temporary','internship','freelance'].includes(employment)||!['remote','hybrid','onsite'].includes(work))return json({error:'Provide a clear title, description of at least 80 characters, country, employment type and workplace type.'},400,headers);if((min!==null&&(!Number.isFinite(min)||min<0))||(max!==null&&(!Number.isFinite(max)||max<0))||(min!==null&&max!==null&&max<min))return json({error:'Enter a valid salary range.'},400,headers);const id=crypto.randomUUID(),now=new Date().toISOString();await env.DB.prepare("INSERT INTO jobs (id,employer_uid,organization_name,title,description,category,employment_type,workplace_type,country,city,salary_min,salary_max,currency,skills_json,status,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,'pending_review',?,?)").bind(id,user.uid,profile.organization_name,title,description,category,employment,work,country,city,min,max,currency,JSON.stringify(skills),now,now).run();return json({success:true,id,status:'pending_review',message:'Job submitted. It will appear publicly after moderation.'},201,headers);
   }
   if(url.pathname==='/api/jobs/mine'&&request.method==='GET'){
    const user=await currentUser(request,env);if(!user)return json({error:'Sign in to view your job posts.'},401,headers);await ensureSchemaOnce(env,"ensureJobsTables",()=>ensureJobsTables(env));const r=await env.DB.prepare('SELECT * FROM jobs WHERE employer_uid=? ORDER BY created_at DESC LIMIT 100').bind(user.uid).all();return json({jobs:(r.results||[]).map(safeJob)},200,headers);
   }
   if(url.pathname==='/api/jobs/applications/mine'&&request.method==='GET'){
    const user=await currentUser(request,env);if(!user)return json({error:'Sign in to view your applications.'},401,headers);await ensureSchemaOnce(env,"ensureJobsTables",()=>ensureJobsTables(env));const r=await env.DB.prepare('SELECT a.id,a.job_id,a.status,a.created_at,j.title,j.organization_name,j.country,j.city FROM job_applications a JOIN jobs j ON j.id=a.job_id WHERE a.applicant_uid=? ORDER BY a.created_at DESC LIMIT 100').bind(user.uid).all();return json({applications:r.results||[]},200,headers);
   }
   if(url.pathname.startsWith('/api/jobs/')&&url.pathname.endsWith('/applications')&&request.method==='POST'){
    const user=await currentUser(request,env);if(!user)return json({error:'Sign in to apply for a job.'},401,headers);await ensureSchemaOnce(env,"ensureJobsTables",()=>ensureJobsTables(env));const id=decodeURIComponent(url.pathname.split('/')[3]||''),profile=await env.DB.prepare("SELECT profile_type,cv_url FROM job_profiles WHERE user_uid=?").bind(user.uid).first();if(!profile||profile.profile_type!=='freelancer')return json({error:'Create a freelancer profile before applying.'},403,headers);const job=await env.DB.prepare("SELECT id,employer_uid FROM jobs WHERE id=? AND status='published'").bind(id).first();if(!job)return json({error:'This job is no longer available.'},404,headers);if(job.employer_uid===user.uid)return json({error:'You cannot apply to your own job.'},403,headers);const b=await request.json().catch(()=>({})),letter=redactContactText(clean(b.cover_letter,3000)),cv=clean(b.cv_url||profile.cv_url,500);if(letter.length<40)return json({error:'Write a cover letter of at least 40 characters.'},400,headers);if(!validHttpUrl(cv))return json({error:'Your CV link must use HTTPS.'},400,headers);const now=new Date().toISOString();try{await env.DB.prepare("INSERT INTO job_applications (id,job_id,applicant_uid,cover_letter,cv_url,status,created_at,updated_at) VALUES (?,?,?,?,?,'submitted',?,?)").bind(crypto.randomUUID(),id,user.uid,letter,cv,now,now).run()}catch(e){if(String(e.message||e).includes('UNIQUE'))return json({error:'You have already applied for this job.'},409,headers);throw e;}return json({success:true,message:'Your application has been submitted.'},201,headers);
   }
   if(url.pathname.startsWith('/api/employer/jobs/')&&url.pathname.endsWith('/applications')&&request.method==='GET'){
    const user=await currentUser(request,env);if(!user)return json({error:'Sign in to review applications.'},401,headers);await ensureSchemaOnce(env,"ensureJobsTables",()=>ensureJobsTables(env));const id=decodeURIComponent(url.pathname.split('/')[4]||''),job=await env.DB.prepare('SELECT id FROM jobs WHERE id=? AND employer_uid=?').bind(id,user.uid).first();if(!job)return json({error:'Job not found or access denied.'},404,headers);const r=await env.DB.prepare("SELECT a.id,a.cover_letter,a.cv_url,a.status,a.created_at,p.full_name,p.country,p.headline,p.bio,p.skills_json,p.experience_years,p.portfolio_url FROM job_applications a LEFT JOIN job_profiles p ON p.user_uid=a.applicant_uid WHERE a.job_id=? ORDER BY a.created_at DESC LIMIT 100").bind(id).all();return json({applications:(r.results||[]).map(x=>({...x,skills:(()=>{try{return JSON.parse(x.skills_json||'[]')}catch{return []}})()}))},200,headers);
   }
   if(url.pathname.startsWith('/api/employer/applications/')&&request.method==='PATCH'){
    const user=await currentUser(request,env);if(!user)return json({error:'Sign in to update an application.'},401,headers);await ensureSchemaOnce(env,"ensureJobsTables",()=>ensureJobsTables(env));const id=decodeURIComponent(url.pathname.split('/').pop()||''),b=await request.json().catch(()=>({})),status=clean(b.status,20);if(!['reviewing','shortlisted','rejected'].includes(status))return json({error:'Choose a valid application stage.'},400,headers);const row=await env.DB.prepare('SELECT a.id,a.applicant_uid FROM job_applications a JOIN jobs j ON j.id=a.job_id WHERE a.id=? AND j.employer_uid=?').bind(id,user.uid).first();if(!row)return json({error:'Application not found or access denied.'},404,headers);const now=new Date().toISOString();await env.DB.prepare('UPDATE job_applications SET status=?,updated_at=? WHERE id=?').bind(status,now,id).run();return json({success:true,id,status},200,headers);
   }
   if(url.pathname==='/api/admin/jobs/review'&&request.method==='GET'){
    const user=await currentUser(request,env);if(!user)return json({error:'Sign in.'},401,headers);if(!await isAdmin(user,env))return json({error:'Administrator access required.'},403,headers);await ensureSchemaOnce(env,"ensureJobsTables",()=>ensureJobsTables(env));const [jobs,employers]=await Promise.all([env.DB.prepare("SELECT * FROM jobs WHERE status IN ('pending_review','rejected','suspended') ORDER BY created_at ASC LIMIT 100").all(),env.DB.prepare("SELECT user_uid,full_name,country,organization_name,organization_website,verification_status,updated_at FROM job_profiles WHERE profile_type='employer' AND verification_status='pending_review' ORDER BY updated_at ASC LIMIT 100").all()]);return json({jobs:(jobs.results||[]).map(safeJob),employers:employers.results||[]},200,headers);
   }
   if(url.pathname.startsWith('/api/admin/employers/')&&request.method==='PATCH'){
    const user=await currentUser(request,env);if(!user)return json({error:'Sign in.'},401,headers);if(!await isAdmin(user,env))return json({error:'Administrator access required.'},403,headers);await ensureSchemaOnce(env,"ensureJobsTables",()=>ensureJobsTables(env));const uid=decodeURIComponent(url.pathname.split('/').pop()||''),b=await request.json().catch(()=>({})),status=clean(b.status,20);if(!['verified','rejected'].includes(status))return json({error:'Choose verified or rejected.'},400,headers);const now=new Date().toISOString(),r=await env.DB.prepare("UPDATE job_profiles SET verification_status=?,updated_at=? WHERE user_uid=? AND profile_type='employer'").bind(status,now,uid).run();if(!r.meta?.changes)return json({error:'Employer profile not found.'},404,headers);return json({success:true,user_uid:uid,verification_status:status},200,headers);
   }
   if(url.pathname.startsWith('/api/admin/jobs/')&&request.method==='PATCH'){
    const user=await currentUser(request,env);if(!user)return json({error:'Sign in.'},401,headers);if(!await isAdmin(user,env))return json({error:'Administrator access required.'},403,headers);await ensureSchemaOnce(env,"ensureJobsTables",()=>ensureJobsTables(env));const id=decodeURIComponent(url.pathname.split('/').pop()||''),b=await request.json().catch(()=>({})),status=clean(b.status,20),note=redactContactText(clean(b.note,1000));if(!['published','rejected','suspended','closed'].includes(status))return json({error:'Choose a valid moderation status.'},400,headers);const now=new Date().toISOString(),r=await env.DB.prepare('UPDATE jobs SET status=?,review_note=?,reviewed_by=?,updated_at=? WHERE id=?').bind(status,note,user.uid,now,id).run();if(!r.meta?.changes)return json({error:'Job not found.'},404,headers);return json({success:true,id,status},200,headers);
   }

   if(url.pathname==='/api/marketplace/assets'&&request.method==='GET'){
   const cacheKey=publicCacheKey(request),cached=await readPublicCache(cacheKey);if(cached)return cached;
   const category=clean(url.searchParams.get('category')||'',24),q=clean(url.searchParams.get('q')||'',100),limit=Math.min(Math.max(Number(url.searchParams.get('limit')||36),1),60);
   let assets=[];
   if(category!=='shop'){
    let sql="SELECT a.*,c.logo_url AS company_logo_url,c.website AS company_website,c.name AS company_name FROM marketplace_assets a LEFT JOIN companies c ON c.id=a.company_id WHERE a.status='verified' AND (a.company_id IS NULL OR c.status='verified')",args=[];
    if(['property','website','company','opportunity'].includes(category)){sql+=' AND a.category=?';args.push(category);}
    if(q){sql+=' AND (a.title LIKE ? OR a.description LIKE ?)';args.push('%'+q+'%','%'+q+'%');}
    sql+=' ORDER BY a.created_at DESC LIMIT ?';args.push(limit);
    const r=await env.DB.prepare(sql).bind(...args).all();assets=(r.results||[]).map(x=>({...safeMarketplaceAsset(x,false),source_type:'asset'}));
    if(!category||category==='property'){
     const legacy=await searchProperties(env,url.searchParams,limit,null,request.url,true);
     assets=assets.concat(legacy.map(x=>({id:x.id,category:'property',title:x.title,description:x.description,price:x.price,currency:x.currency,details:{location:x.location,property_type:x.property_type,purpose:x.purpose,bedrooms:x.bedrooms,bathrooms:x.bathrooms,size_sqm:x.size_sqm,country:x.country,city:x.city,state:x.state},status:'published',verification_level:'legacy_not_reviewed',created_at:x.created_at,updated_at:x.updated_at,is_legacy:true,source_type:'property'})));
    }
   }
   if(!category||category==='shop'){
    const pattern='%'+q+'%';
    const productSql="SELECT p.id,p.title,p.slug,p.description,p.category,p.price_minor,p.currency,p.inventory_qty,p.image_url,p.created_at,s.id AS shop_id,s.name AS shop_name,s.slug AS shop_slug,s.country AS shop_country FROM shop_products p JOIN shops s ON s.id=p.shop_id WHERE p.status='active' AND s.status='active' AND (?='' OR p.title LIKE ? OR p.description LIKE ? OR p.category LIKE ? OR s.name LIKE ? OR s.country LIKE ?) ORDER BY p.created_at DESC LIMIT ?";
    const products=await env.DB.prepare(productSql).bind(q,pattern,pattern,pattern,pattern,pattern,limit).all();
    assets=assets.concat((products.results||[]).map(p=>({id:p.id,category:'shop',source_type:'shop_product',title:p.title,description:p.description||'',price:Number(p.price_minor||0)/100,currency:p.currency||'USD',price_minor:Number(p.price_minor||0),image_url:p.image_url||'',product_category:p.category||'General',inventory_qty:Number(p.inventory_qty||0),shop_id:p.shop_id,shop_name:p.shop_name,shop_slug:p.shop_slug,shop_country:p.shop_country,created_at:p.created_at,status:'active'})));
   }
   assets.sort((a,b)=>String(b.created_at||'').localeCompare(String(a.created_at||'')));
   const response=json({assets:assets.slice(0,limit),count:Math.min(assets.length,limit)},200,headers);response.headers.set("Cache-Control","public, max-age=30, s-maxage=30, stale-while-revalidate=60");writePublicCache(ctx,cacheKey,response);return response;
  }
  if(url.pathname==='/api/marketplace/assets'&&request.method==='POST'){
   const user=await currentUser(request,env);if(!user)return json({error:'Sign in before submitting a listing.'},401,headers);const b=await request.json().catch(()=>({})),v=validateMarketplaceSubmission(b);if(v.error)return json({error:v.error},400,headers);
   const x=v.value;await ensureSchemaOnce(env,"ensureCompanyTables",()=>ensureCompanyTables(env));const requestedCompanyId=clean(b.company_id,80);const company=requestedCompanyId?await companyMembership(env,user.uid,requestedCompanyId):null;if(requestedCompanyId&&!company)return json({error:'You are not an active member of the selected company.'},403,headers);if(company&&company.company_status!=='verified')return json({error:'Your company must be approved before publishing listings under its name. You can submit a personal listing instead.'},403,headers);const companyId=company?.company_id||null;if(x.category==='website'){const dup=await env.DB.prepare("SELECT COUNT(*) AS total FROM marketplace_assets WHERE category='website' AND details_json LIKE ? AND status!='rejected'").bind('%'+x.details.live_url+'%').first();if((dup?.total||0)>0){x.risk_flags.push('Possible duplicate website URL — reviewer should investigate');x.risk_score=Math.min(100,x.risk_score+35);}}const id=crypto.randomUUID(),now=new Date().toISOString();await env.DB.prepare("INSERT INTO marketplace_assets (id,seller_uid,company_id,category,title,description,price,currency,details_json,evidence_json,status,verification_level,risk_score,risk_flags_json,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,'pending_review','not_reviewed',?,?,?,?)").bind(id,user.uid,companyId,x.category,x.title,x.description,x.price,x.currency,JSON.stringify(x.details),JSON.stringify(x.evidence),x.risk_score,JSON.stringify(x.risk_flags),now,now).run();
   try{await notify(env,user.uid,'marketplace_submission','Submission received','Your '+x.category+' listing is awaiting review. It is not public yet.','./market-hub.html#my-submissions');}catch(e){console.error('Marketplace submission notification failed',e)}
   try{await notifyAdmins(env,'marketplace_submission','New marketplace listing awaiting review',x.title+' was submitted in '+x.category+'.','./market-review.html');}catch(e){console.error('Admin marketplace notification failed',e)}
   return json({success:true,id,status:'pending_review',message:'Submitted for review. Your listing will become public only after approval.'},201,headers);
  }
  if(url.pathname.startsWith('/api/marketplace/assets/')&&url.pathname.endsWith('/enquiries')&&request.method==='POST'){
   const user=await currentUser(request,env);if(!user)return json({error:'Sign in to express interest.'},401,headers);const id=decodeURIComponent(url.pathname.split('/')[4]||'');let row=await env.DB.prepare("SELECT id,seller_uid,status,title FROM marketplace_assets WHERE id=? AND status='verified'").bind(id).first();if(!row){const legacy=await env.DB.prepare("SELECT id,seller_uid,title FROM properties WHERE id=? AND status='published'").bind(id).first();if(legacy)row={...legacy,status:'published'};}if(!row)return json({error:'Approved listing not found.'},404,headers);if(row.seller_uid===user.uid)return json({error:'You cannot enquire about your own listing.'},400,headers);const b=await request.json().catch(()=>({})),message=redactContactText(clean(b.message,1800));if(message.length<10)return json({error:'Write at least 10 characters explaining your interest.'},400,headers);const eid=crypto.randomUUID(),now=new Date().toISOString();await env.DB.prepare("INSERT INTO marketplace_enquiries (id,asset_id,buyer_uid,seller_uid,message,created_at) VALUES (?,?,?,?,?,?)").bind(eid,id,user.uid,row.seller_uid,message,now).run();try{await notify(env,row.seller_uid,'marketplace_enquiry','New buyer enquiry','A buyer expressed interest in '+row.title+'. Sign in to review the message.','./market-hub.html#my-submissions')}catch(e){console.error('Enquiry notification failed',e)}return json({success:true,id:eid,message:'Your interest has been sent securely. The seller will be notified.'},201,headers);
  }
  if(url.pathname==='/api/marketplace/enquiries'&&request.method==='GET'){
   const user=await currentUser(request,env);if(!user)return json({error:'Sign in to view enquiries.'},401,headers);const memberships=await env.DB.prepare("SELECT company_id FROM company_members WHERE user_uid=? AND status='active' AND company_id IN (SELECT id FROM companies WHERE status!='suspended')").bind(user.uid).all();const cids=(memberships.results||[]).map(x=>x.company_id);const clause=cids.length?'((a.company_id IS NULL AND e.seller_uid=?) OR a.company_id IN ('+cids.map(()=>'?').join(',')+'))':'(a.company_id IS NULL AND e.seller_uid=?)';const r=await env.DB.prepare("SELECT e.id,e.asset_id,e.message,e.status,e.created_at,COALESCE(a.title,p.title) AS title,COALESCE(a.category,'property') AS category FROM marketplace_enquiries e LEFT JOIN marketplace_assets a ON a.id=e.asset_id LEFT JOIN properties p ON p.id=e.asset_id WHERE "+clause+" ORDER BY e.created_at DESC LIMIT 100").bind(user.uid,...cids).all();return json({enquiries:r.results||[]},200,headers);
  }
  if(url.pathname.startsWith('/api/marketplace/mine/')&&request.method==='PATCH'){
   const user=await currentUser(request,env);if(!user)return json({error:'Sign in to update your submission.'},401,headers);const id=decodeURIComponent(url.pathname.split('/').pop()||''),row=await env.DB.prepare('SELECT * FROM marketplace_assets WHERE id=?').bind(id).first();if(!row)return json({error:'Your listing was not found.'},404,headers);const member=row.company_id?await companyMembership(env,user.uid,row.company_id):null;if(member?.company_status==='suspended')return json({error:'This company account is suspended.'},403,headers);const canManage=row.company_id?!!member:row.seller_uid===user.uid;if(!canManage)return json({error:'You do not have permission to update this company listing.'},403,headers);if(row.status!=='more_information_required')return json({error:'This listing is not awaiting additional information.'},409,headers);const b=await request.json().catch(()=>({})),v=validateMarketplaceSubmission({...b,category:row.category});if(v.error)return json({error:v.error},400,headers);const x=v.value,now=new Date().toISOString();await env.DB.batch([env.DB.prepare("UPDATE marketplace_assets SET title=?,description=?,price=?,currency=?,details_json=?,evidence_json=?,status='pending_review',verification_level='not_reviewed',risk_score=?,risk_flags_json=?,updated_at=?,reviewed_at=NULL,reviewed_by=NULL WHERE id=?").bind(x.title,x.description,x.price,x.currency,JSON.stringify(x.details),JSON.stringify(x.evidence),x.risk_score,JSON.stringify(x.risk_flags),now,id),env.DB.prepare('INSERT INTO marketplace_review_events (id,asset_id,actor_uid,action,note,created_at) VALUES (?,?,?,?,?,?)').bind(crypto.randomUUID(),id,user.uid,'seller_resubmitted','Seller supplied additional information',now)]);return json({success:true,id,status:'pending_review'},200,headers);
  }
  if(url.pathname==='/api/marketplace/mine'&&request.method==='GET'){
   const user=await currentUser(request,env);if(!user)return json({error:'Sign in to view your submissions.'},401,headers);const memberships=await env.DB.prepare("SELECT company_id FROM company_members WHERE user_uid=? AND status='active' AND company_id IN (SELECT id FROM companies WHERE status!='suspended')").bind(user.uid).all();const cids=(memberships.results||[]).map(x=>x.company_id);const clauses=['(a.company_id IS NULL AND a.seller_uid=?)'];const args=[user.uid];if(cids.length){clauses.push('a.company_id IN ('+cids.map(()=>'?').join(',')+')');args.push(...cids);}const r=await env.DB.prepare('SELECT a.*,(SELECT note FROM marketplace_review_events e WHERE e.asset_id=a.id ORDER BY e.created_at DESC LIMIT 1) AS review_note FROM marketplace_assets a WHERE ('+clauses.join(' OR ')+') ORDER BY a.created_at DESC LIMIT 100').bind(...args).all();return json({assets:(r.results||[]).map(x=>safeMarketplaceAsset(x,true))},200,headers);
  }
  if(url.pathname.startsWith('/api/marketplace/assets/')&&request.method==='GET'){
   const id=decodeURIComponent(url.pathname.split('/').pop()||'');const row=await env.DB.prepare('SELECT a.*,c.logo_url AS company_logo_url,c.status AS company_status FROM marketplace_assets a LEFT JOIN companies c ON c.id=a.company_id WHERE a.id=?').bind(id).first();if(!row)return json({error:'Listing not found.'},404,headers);const user=await currentUser(request,env),admin=user?await isAdmin(user,env):false,member=user&&row.company_id?await companyMembership(env,user.uid,row.company_id):null,canManage=row.company_id?!!(member&&member.company_status!=='suspended'):row.seller_uid===user?.uid;if((row.status!=='verified'||row.company_id&&row.company_status!=='verified')&&!canManage&&!admin)return json({error:'This listing is not publicly available.'},404,headers);return json({asset:safeMarketplaceAsset(row,canManage||admin)},200,headers);
  }
  if(url.pathname.startsWith('/api/marketplace/assets/')&&url.pathname.endsWith('/report')&&request.method==='POST'){
   const user=await currentUser(request,env);if(!user)return json({error:'Sign in to report a listing.'},401,headers);const id=decodeURIComponent(url.pathname.split('/')[4]||''),b=await request.json().catch(()=>({})),reason=clean(b.reason,80),details=redactContactText(clean(b.details,1500));if(!reason)return json({error:'Choose a report reason.'},400,headers);let row=await env.DB.prepare('SELECT id FROM marketplace_assets WHERE id=?').bind(id).first();if(!row)row=await env.DB.prepare("SELECT id FROM properties WHERE id=? AND status='published'").bind(id).first();if(!row)return json({error:'Listing not found.'},404,headers);await env.DB.prepare("INSERT INTO marketplace_reports (id,asset_id,reporter_uid,reason,details,created_at) VALUES (?,?,?,?,?,?)").bind(crypto.randomUUID(),id,user.uid,reason,details,new Date().toISOString()).run();return json({success:true,message:'Report submitted for investigation.'},201,headers);
  }
  if(url.pathname==='/api/admin/marketplace/reviews'&&request.method==='GET'){
   const user=await currentUser(request,env);if(!user)return json({error:'Sign in.'},401,headers);if(!await isAdmin(user,env))return json({error:'Administrator access required.'},403,headers);const [assets,reports,events]=await Promise.all([env.DB.prepare("SELECT * FROM marketplace_assets WHERE status IN ('pending_review','more_information_required','verified','rejected','suspended') ORDER BY CASE status WHEN 'pending_review' THEN 0 WHEN 'more_information_required' THEN 1 ELSE 2 END,created_at DESC LIMIT 150").all(),env.DB.prepare("SELECT * FROM marketplace_reports WHERE status='open' ORDER BY created_at ASC LIMIT 100").all(),env.DB.prepare('SELECT * FROM marketplace_review_events ORDER BY created_at DESC LIMIT 300').all()]);return json({assets:(assets.results||[]).map(x=>safeMarketplaceAsset(x,true)),reports:reports.results||[],events:events.results||[]},200,headers);
  }
  if(url.pathname.startsWith('/api/admin/marketplace/reports/')&&request.method==='PATCH'){
   const user=await currentUser(request,env);if(!user)return json({error:'Sign in.'},401,headers);if(!await isAdmin(user,env))return json({error:'Administrator access required.'},403,headers);const id=decodeURIComponent(url.pathname.split('/').pop()||''),r=await env.DB.prepare('UPDATE marketplace_reports SET status=? WHERE id=? AND status=?').bind('resolved',id,'open').run();return json({success:true,updated:!!r.meta?.changes},200,headers);
  }
  if(url.pathname.startsWith('/api/admin/marketplace/assets/')&&request.method==='PATCH'){
   const user=await currentUser(request,env);if(!user)return json({error:'Sign in.'},401,headers);if(!await isAdmin(user,env))return json({error:'Administrator access required.'},403,headers);const id=decodeURIComponent(url.pathname.split('/').pop()||''),b=await request.json().catch(()=>({})),action=clean(b.action,40),note=redactContactText(clean(b.note,1500));const map={verify:['verified','platform_reviewed'],request_information:['more_information_required','not_reviewed'],reject:['rejected','not_verified'],suspend:['suspended','suspended'],restore_review:['pending_review','not_reviewed']};if(!map[action])return json({error:'Unsupported review action.'},400,headers);const row=await env.DB.prepare('SELECT id,seller_uid,status FROM marketplace_assets WHERE id=?').bind(id).first();if(!row)return json({error:'Listing not found.'},404,headers);const now=new Date().toISOString(),[status,level]=map[action];await env.DB.batch([env.DB.prepare('UPDATE marketplace_assets SET status=?,verification_level=?,reviewed_at=?,reviewed_by=?,updated_at=? WHERE id=?').bind(status,level,now,user.uid,now,id),env.DB.prepare('INSERT INTO marketplace_review_events (id,asset_id,actor_uid,action,note,created_at) VALUES (?,?,?,?,?,?)').bind(crypto.randomUUID(),id,user.uid,action,note,now)]);try{await notify(env,row.seller_uid,'listing_review_update','Listing review update','Your listing review status is now '+status+'.'+(note?' Note: '+note:''),'./market-hub.html#my-submissions')}catch(e){console.error('Review notification failed',e)}return json({success:true,id,status,verification_level:level},200,headers);
  }

  if(url.pathname==="/api/properties"&&request.method==="GET"){const isPublic=!request.headers.get("Authorization"),cacheKey=isPublic?publicCacheKey(request):null;if(cacheKey){const cached=await readPublicCache(cacheKey);if(cached)return cached;}const viewer=isPublic?null:await currentUser(request,env);const rows=await searchProperties(env,url.searchParams,Number(url.searchParams.get("limit")||24),viewer?.uid||null,request.url);const response=json({properties:rows},200,headers);if(cacheKey){response.headers.set("Cache-Control","public, max-age=30, s-maxage=30, stale-while-revalidate=60");writePublicCache(ctx,cacheKey,response);}return response;}
  if(url.pathname==="/api/properties"&&request.method==="POST"){
   const user=await currentUser(request,env);if(!user)return json({error:"Please sign in again before publishing."},401,headers);const b=await request.json();
   const name=redactContactText(clean(b.seller_name,100)),phone=clean(b.seller_phone,40),purpose=clean(b.purpose,10).toLowerCase(),type=clean(b.property_type,80),title=redactContactText(clean(b.title,140)),description=redactContactText(clean(b.description,3000)),location=redactContactText(clean(b.location,240)),city=redactContactText(clean(b.city,100)),state=redactContactText(clean(b.state,100)),country=redactContactText(clean(b.country,100)),currency=clean(b.currency,3).toUpperCase(),price=money(b.price),photos=Array.isArray(b.photos)?b.photos.slice(0,5):[];
   if(!name||!phone||!["sale","rent"].includes(purpose)||!type||!title||!description||!location||!city||!country||! /^[A-Z]{3}$/.test(currency)||!price)return json({error:"Complete all required property and seller details."},400,headers);
   if(b.authority_confirmed!==true||b.contact_consent!==true)return json({error:"Confirm your authority to list and consent to public contact details."},400,headers);
   if(!photos.length)return json({error:"Upload at least one real property photograph."},400,headers);
   for(const photo of photos)if(typeof photo!=="string"||!/^data:image\/(jpeg|png|webp);base64,/.test(photo)||photo.length>430000)return json({error:"Each photo must be JPG, PNG or WebP and under approximately 300 KB after compression."},400,headers);
   const id=crypto.randomUUID(),now=new Date().toISOString(),features=Array.isArray(b.features)?b.features.map(x=>clean(x,100)).filter(Boolean).slice(0,20):[];
   const statements=[env.DB.prepare("INSERT INTO properties (id,seller_uid,seller_name,seller_phone,seller_email,purpose,property_type,title,description,location,city,state,country,price,currency,bedrooms,bathrooms,size_sqm,condition,features,status,created_at,updated_at,seller_authority_confirmed,contact_consent) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?, ?,?,?,?,? ,'published',?,?,1,1)").bind(id,user.uid,name,phone,user.email,purpose,type,title,description,location,city,state,country,price,currency,Number(b.bedrooms)||null,Number(b.bathrooms)||null,Number(b.size_sqm)||null,clean(b.condition,80),JSON.stringify(features),now,now)];
   const uploadedKeys=[];
   if(env.PROPERTY_IMAGES){
    try{
     for(let i=0;i<photos.length;i++){const photo=photos[i],match=/^data:(image\/(?:jpeg|png|webp));base64,([A-Za-z0-9+/=]+)$/.exec(photo);if(!match)throw new Error("A property image could not be decoded.");const imageId=crypto.randomUUID(),extension=match[1]==="image/jpeg"?"jpg":match[1].slice(6),key="properties/"+id+"/"+imageId+"."+extension,bytes=Uint8Array.from(atob(match[2]),c=>c.charCodeAt(0));await env.PROPERTY_IMAGES.put(key,bytes,{httpMetadata:{contentType:match[1],cacheControl:"public, max-age=31536000, immutable"}});uploadedKeys.push(key);statements.push(env.DB.prepare("INSERT INTO property_images (id,property_id,image_data,mime_type,sort_order,created_at,r2_key) VALUES (?,?,'',?,?,?,?)").bind(imageId,id,match[1],i,now,key));}
     await env.DB.batch(statements);
    }catch(error){await Promise.all(uploadedKeys.map(key=>env.PROPERTY_IMAGES.delete(key).catch(()=>{})));throw error;}
   }else{photos.forEach((photo,i)=>statements.push(env.DB.prepare("INSERT INTO property_images (id,property_id,image_data,mime_type,sort_order,created_at) VALUES (?,?,?,?,?,?)").bind(crypto.randomUUID(),id,photo,photo.slice(5,photo.indexOf(";")),i,now)));await env.DB.batch(statements);}
   try{await notify(env,user.uid,"listing_created","Property published",title+" is now live on Civellara.","./ai-tools.html#seller-panel");}catch(e){console.error("Listing notification failed",e);}try{await notifyAdmins(env,"property_published","New property listing",title+" was published in "+city+", "+country+".","./admin.html");}catch(e){console.error("Admin property notification failed",e);}return json({success:true,property_id:id,message:"Your property has been published."},201,headers);
  }
  if(url.pathname.startsWith("/api/property-metrics/")&&request.method==="POST"){
   const id=decodeURIComponent(url.pathname.split("/").pop()||""),b=await request.json().catch(()=>({})),event=clean(b.event,8),visitor=clean(b.visitor_id,100);
   if(!id||!['view','click'].includes(event)||!/^[A-Za-z0-9_-]{20,100}$/.test(visitor))return json({error:"Invalid property metric event."},400,headers);
   const property=await env.DB.prepare("SELECT id,seller_uid FROM properties WHERE id=? AND status='published'").bind(id).first();if(!property)return json({error:"Property not found."},404,headers);
   const authHeader=request.headers.get("Authorization");if(authHeader){const viewer=await currentUser(request,env);if(viewer&&viewer.uid===property.seller_uid)return json({success:true,tracked:false},200,headers);}
   const visitorHash=await hashVisitor(visitor);await env.DB.prepare("INSERT OR IGNORE INTO property_analytics (property_id,visitor_hash,event_type,first_seen_at) VALUES (?,?,?,?)").bind(id,visitorHash,event,new Date().toISOString()).run();return json({success:true,tracked:true},200,headers);
  }
  if(url.pathname==="/api/my/properties"&&request.method==="GET"){
   const user=await currentUser(request,env);if(!user)return json({error:"Please sign in."},401,headers);
    const rows=await env.DB.prepare("SELECT p.id,p.title,p.purpose,p.property_type,p.price,p.currency,p.city,p.country,p.status,p.created_at,p.updated_at,(SELECT COUNT(*) FROM property_analytics a WHERE a.property_id=p.id AND a.event_type='view') AS view_count,(SELECT COUNT(*) FROM property_analytics a WHERE a.property_id=p.id AND a.event_type='click') AS click_count FROM properties p WHERE p.seller_uid=? AND p.status!='deleted' ORDER BY p.created_at DESC LIMIT 100").bind(user.uid).all();
   return json({properties:rows.results||[]},200,headers);
  }
  if(url.pathname.startsWith("/api/my/properties/")&&(request.method==="PATCH"||request.method==="DELETE")){
   const user=await currentUser(request,env);if(!user)return json({error:"Please sign in."},401,headers);
   const id=decodeURIComponent(url.pathname.split("/").pop()||"");if(!id)return json({error:"A property ID is required."},400,headers);
   const property=await env.DB.prepare("SELECT id,seller_uid,title,purpose,status FROM properties WHERE id=?").bind(id).first();
   if(!property||property.seller_uid!==user.uid)return json({error:"This listing was not found in your account."},404,headers);
   const now=new Date().toISOString();
   if(request.method==="PATCH"){
    const b=await request.json().catch(()=>({}));if(clean(b.status,20).toLowerCase()!=="sold")return json({error:"The only seller status action available here is Mark as sold."},400,headers);
    if(property.purpose!=="sale")return json({error:"Only property-for-sale listings can be marked as sold."},400,headers);
    if(property.status==="sold")return json({success:true,status:"sold",message:"This property is already marked as sold."},200,headers);
    if(property.status!=="published")return json({error:"Only a currently published listing can be marked as sold."},409,headers);
    await env.DB.prepare("UPDATE properties SET status='sold',updated_at=? WHERE id=? AND seller_uid=? AND status='published'").bind(now,id,user.uid).run();
    try{await notify(env,user.uid,"listing_sold","Property marked as sold",property.title+" is no longer available to buyers. You can now delete the listing while its transaction records remain available.","./ai-tools.html#seller-panel");}catch(e){console.error("Sold listing notification failed",e);}
    return json({success:true,status:"sold",message:"Property marked as sold and removed from buyer search. You can now delete the listing."},200,headers);
   }
   if(property.status!=="sold")return json({error:"Mark this property as sold before deleting its listing."},409,headers);
   await env.DB.prepare("UPDATE properties SET status='deleted',updated_at=? WHERE id=? AND seller_uid=? AND status='sold'").bind(now,id,user.uid).run();
   return json({success:true,status:"deleted",message:"Listing deleted from your dashboard and marketplace. Payment and transaction records have been preserved."},200,headers);
  }
  if(url.pathname==="/api/agent-access/status"&&request.method==="GET"){const user=await currentUser(request,env);if(!user)return json({error:"Please sign in."},401,headers);await ensureSchemaOnce(env,"agentAccessTable",()=>agentAccessTable(env));const row=await env.DB.prepare("SELECT status,started_at,expires_at FROM agent_subscriptions WHERE user_uid=?").bind(user.uid).first();const active=!!row&&row.status==="active"&&Date.parse(row.expires_at)>Date.now();return json({active,expires_at:active?row.expires_at:null,days_remaining:active?Math.max(0,Math.ceil((Date.parse(row.expires_at)-Date.now())/86400000)):0},200,headers);}
   if(url.pathname.startsWith("/api/external-listings/")&&url.pathname.endsWith("/contact")&&request.method==="GET"){const user=await currentUser(request,env);if(!user)return json({error:"Sign in to access original listing contact pages."},401,headers);if(!await hasAgentAccess(env,user.uid))return json({error:"A paid 30-day Agent Access subscription is required.",subscription_required:true},402,headers);const id=decodeURIComponent(url.pathname.split("/").slice(-2)[0]||"");await env.DB.prepare("CREATE TABLE IF NOT EXISTS external_listing_cache (id TEXT PRIMARY KEY,user_uid TEXT NOT NULL,url TEXT NOT NULL,title TEXT NOT NULL,expires_at TEXT NOT NULL)").run();const item=await env.DB.prepare("SELECT url,title FROM external_listing_cache WHERE id=? AND user_uid=? AND expires_at>?").bind(id,user.uid,new Date().toISOString()).first();if(!item)return json({error:"This search result has expired. Search again to refresh it."},404,headers);return json({url:item.url,title:item.title},200,headers);}
   if(url.pathname.startsWith("/api/property-images/")&&request.method==="GET"){
    const imageId=decodeURIComponent(url.pathname.split("/").pop()||"");if(!imageId||!env.PROPERTY_IMAGES)return json({error:"Property image storage is not configured."},404,headers);const row=await env.DB.prepare("SELECT i.r2_key,i.mime_type,i.image_data FROM property_images i JOIN properties p ON p.id=i.property_id WHERE i.id=? AND p.status='published'").bind(imageId).first();if(!row)return json({error:"Property image not found."},404,headers);const imageHeaders=new Headers();imageHeaders.set("Content-Type",row.mime_type||"image/jpeg");imageHeaders.set("Cache-Control","public, max-age=3600, stale-while-revalidate=86400");imageHeaders.set("X-Content-Type-Options","nosniff");if(row.r2_key&&env.PROPERTY_IMAGES){const object=await env.PROPERTY_IMAGES.get(row.r2_key);if(!object)return json({error:"Property image not found."},404,headers);object.writeHttpMetadata(imageHeaders);imageHeaders.set("Content-Type",row.mime_type||imageHeaders.get("Content-Type")||"application/octet-stream");return new Response(object.body,{headers:imageHeaders});}const match=String(row.image_data||"").match(/^data:([^;,]+);base64,([A-Za-z0-9+/=]+)$/);if(!match)return json({error:"Property image not found."},404,headers);const binary=atob(match[2]),bytes=Uint8Array.from(binary,c=>c.charCodeAt(0));imageHeaders.set("Content-Type",match[1]||row.mime_type||"image/jpeg");return new Response(bytes,{headers:imageHeaders});
   }
   if(url.pathname.startsWith("/api/properties/")&&url.pathname.endsWith("/contact")&&request.method==="GET"){const user=await currentUser(request,env);if(!user)return json({error:"Sign in to access agent contacts."},401,headers);if(!await hasAgentAccess(env,user.uid))return json({error:"A paid 30-day Agent Access subscription is required.",subscription_required:true},402,headers);const id=decodeURIComponent(url.pathname.split("/").slice(-2)[0]||"");const row=await env.DB.prepare("SELECT id,seller_name,seller_phone,seller_email FROM properties WHERE id=? AND status='published'").bind(id).first();if(!row)return json({error:"Property not found."},404,headers);return json({contact:row},200,headers);}
   if(url.pathname.startsWith("/api/properties/")&&request.method==="GET"){
   const id=url.pathname.split("/").pop(),row=await env.DB.prepare("SELECT * FROM properties WHERE id=? AND status='published'").bind(id).first();if(!row)return json({error:"Property not found."},404,headers);
   const {seller_phone,seller_email,seller_uid,seller_authority_confirmed,contact_consent,...publicProperty}=row;const imgs=await env.DB.prepare("SELECT id,image_data,mime_type,sort_order,r2_key FROM property_images WHERE property_id=? ORDER BY sort_order").bind(id).all();const imageBase=new URL("/api/property-images/",request.url).toString(),images=(imgs.results||[]).map(image=>{const {r2_key,...safeImage}=image;return {...safeImage,image_data:r2_key?imageBase+encodeURIComponent(image.id):image.image_data};});return json({property:intelligenceProcessRecord(publicProperty),images},200,headers);
  }
const CIVELLARA_LIBRARY_SEED = [
["marketplace","global marketplace platform; what is civellara; what can i do","Civellara is a global marketplace connecting people and businesses around property and land, websites, companies, opportunities, individual shops, and jobs. Visitors can discover listings, compare details, contact relevant parties through available platform features, and create an account to use member tools."],
["property-search","find property; buy house; rent apartment; land for sale; property search","Use the property marketplace to search by country, city or region, sale or rent, property type, budget and other available filters. Read the full listing, confirm the location and ownership evidence, and independently verify details before paying or committing."],
["land","buy land; land for sale; plots; plot of land; land listing","Land is included in the property category. Check the exact location, boundaries, permitted use, title and ownership documents with the relevant local land registry and an independent qualified professional. Never rely only on photos or a seller's verbal assurance."],
["create-listing","list property; post a property; sell my house; add listing","Sign in, open the property or marketplace listing area, choose the correct category, provide an accurate title and description, location, price and supporting details, then submit for the platform's applicable review. Do not publish another person's asset without authority."],
["property-safety","is property verified; avoid property scam; safe property purchase; ownership proof","A platform status or badge is not a substitute for independent due diligence. Verify seller identity and authority, inspect the property, check title and encumbrances with official records, use an independent lawyer or professional, and use traceable payment channels. Never pay a viewing or deposit fee to an unverified personal account."],
["websites","buy website; sell website; website marketplace; website listing","Website listings should clearly state the live URL, what is included, technology, traffic and revenue evidence where relevant, operating costs, hosting/domain arrangements and whether source code or social accounts are included. Verify analytics and ownership before any transfer."],
["companies","company listing; buy business; sell company; company marketplace","Company listings should describe the business, country, industry, operations and evidence supporting key claims. Independently verify registration, ownership, authority to sell, liabilities, tax position and financial statements with qualified professionals."],
["opportunities","investment opportunities; partnership; funding; acquisition","Opportunity listings may describe investment, partnership, funding, acquisition or project proposals. Treat projected returns as claims, not guarantees. Review risks, legal structure, counterparties, financial assumptions and regulatory requirements independently."],
["shops","create shop; open online shop; seller shop; storefront","Individuals can use the shop feature to create a storefront where available. Sign in, open Shops, follow the create-shop flow, provide accurate shop details and add products with clear descriptions, prices, inventory and permitted images or image URLs. Shop approval and payment features may depend on platform rules."],
["products","add product; shop product; sell items; product listing","Add products from your shop management area. Provide an accurate product name, description, category, price, currency, stock quantity and a suitable image URL or supported upload option. Keep inventory and prices current."],
["jobs","find job; post job; employment; freelancer","Civellara includes job-seeker and employer features. Job seekers can explore roles and maintain a profile; employers can use the available company and job-posting flow. Check job details and employer legitimacy, and never pay a recruiter for a promised job without verifying the arrangement."],
["account","create account; sign up; register; join civellara","Use the sign-up option on Civellara and provide the requested accurate information. Keep your login credentials private, use a strong unique password, and never share one-time codes or passwords with anyone claiming to be support."],
["login","cannot log in; sign in problem; forgot password; account access","Check that you are using the correct email and password, confirm your connection, and use the account recovery option if available. Do not share your password or verification code. If the problem persists, contact platform support with the error message, excluding sensitive credentials."],
["profile","edit profile; profile photo; change account details","Open your profile or account settings after signing in. Update only information you are authorized to provide, save the changes, and check that the new details appear. Profile-photo availability may depend on the current account settings and supported image source."],
["languages","change language; translate website; language selector; multilingual","Civellara supports English, Simplified Chinese, Hindi, French, Spanish, Arabic, Portuguese, German and Swahili. Use the language selector to change the interface language. Machine translations can contain errors; check important legal, financial and property information against the original."],
["payments","payment; paystack; subscription; payment failed; fee","Use only payment options presented inside the official Civellara flow. Check the amount, currency, recipient and payment status before confirming. Do not send card details, passwords or one-time codes in chat. If a payment is pending or fails, retain the reference and contact support rather than paying twice."],
["subscription","premium; agent access; subscription plan; renew subscription","Where a paid plan or Agent Access is offered, review the displayed price, duration, included features, renewal and cancellation terms before purchase. Access should be confirmed by the platform after payment verification; never assume a screenshot alone proves payment."],
["referrals","referral programme; invite friends; referral reward","Referral rewards are subject to the programme's current qualification and review rules. A referral should be a genuine new user who meaningfully uses the platform; duplicate, self-referral or artificial activity may be rejected. Check the in-product referral terms for current progress and eligibility."],
["contact","contact seller; message seller; enquire about listing","Use the enquiry or contact action shown on the relevant listing. Ask focused questions about availability, authority, condition, documentation and next steps. Protect your personal information and avoid sending money before independently verifying the counterparty."],
["reports","report scam; suspicious listing; report user; fraud","Use the report option on the relevant listing or contact support. Include the listing reference and a factual description of the concern. Do not post private identity documents, passwords or payment credentials in a public report."],
["privacy","privacy; personal data; protect information","Share only information needed for the service. Do not publish passwords, one-time codes, payment card details or private identity documents. Review the site's privacy information and use official account controls for personal data requests."],
["support","help; customer support; complaint; problem with website","Use the Help or Support area available on Civellara and describe the issue, the page or feature involved, what you expected, and the exact error. Include a listing or payment reference when relevant, but never include passwords or verification codes."],
["listing-images","image url; upload photo; listing picture; shop product image","Where an image URL field is provided, use a direct, publicly accessible HTTPS image URL that you have permission to use. If the page offers upload as a fallback, follow its upload instructions. Check that the image loads and accurately represents the item."],
["global","countries; international; worldwide; global users; currencies","Civellara is designed as a global marketplace rather than a Nigeria-only service. Use the country, location and currency fields relevant to the listing. Confirm local laws, currency, taxes and transaction requirements in the jurisdiction involved."],
["due-diligence","due diligence; verify seller; before buying; check documents","Before a major transaction, independently verify the counterparty, ownership and authority, asset condition, supporting records, liabilities and payment destination. Use qualified local legal, financial or technical advisers where appropriate. Do not rely solely on online descriptions or platform badges."],
["ai-help","what can ai do; ask civellara ai; ai assistant","Civellara AI can explain platform features, help prepare listing descriptions, clarify search requirements and provide general marketplace guidance. It cannot independently verify a person, guarantee a listing, confirm live availability or complete account and payment actions unless a specific connected feature explicitly offers that action."],
["website-access","website not opening; page not loading; broken link","Refresh the page, check your internet connection, try the latest version of your browser, and reopen the page from the official Civellara website. If a specific button or link remains unresponsive, report the page URL, device/browser and the visible error to support."],
["seller-guidance","become seller; start selling; seller account","Create an account, choose the relevant selling feature (marketplace listing or shop), provide complete and truthful details, and follow any review or approval steps shown. Keep contact and payment communication within safe, traceable channels."],
["pricing","listing price; set price; currency; valuation","Use a realistic asking price and select the correct currency. Research comparable assets in the same location and condition. An asking price is not an independent valuation; obtain a professional valuation for high-value or regulated transactions."],
["account-security","account hacked; suspicious login; password safety","If you suspect unauthorized access, change your password using the official account recovery flow, secure the email account linked to Civellara, sign out of other sessions if that option is available, and contact support. Never disclose verification codes."],
["accessibility","mobile; phone; android; browser support","Civellara can be accessed through a modern mobile or desktop browser. Keep your browser updated, use a stable connection, and if a layout or control fails on mobile, report the page and device details to support."]
];
async function ensureCivellaraLibrary(env){
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS civellara_knowledge_library (id TEXT PRIMARY KEY,topic TEXT NOT NULL,keywords TEXT NOT NULL,question TEXT NOT NULL,answer TEXT NOT NULL,language TEXT NOT NULL DEFAULT 'en',review_status TEXT NOT NULL DEFAULT 'approved',updated_at TEXT NOT NULL)").run();
 await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_civellara_library_language ON civellara_knowledge_library(language,review_status)").run();
 const now=new Date().toISOString();
 for(const [topic,keywords,answer] of CIVELLARA_LIBRARY_SEED){
  await env.DB.prepare("INSERT OR IGNORE INTO civellara_knowledge_library (id,topic,keywords,question,answer,language,review_status,updated_at) VALUES (?,?,?,?,?,'en','approved',?)").bind("seed-"+topic,topic,keywords,keywords.split(";")[0],answer,now).run();
 }
}
function libraryTerms(value){return String(value||"").toLowerCase().normalize("NFKD").replace(/[^a-z0-9\u00c0-\u024f\u4e00-\u9fff\s]/g," ").split(/\s+/).filter(x=>x.length>2);}
async function retrieveLibrary(env,question){
 await ensureCivellaraLibrary(env);
 const rows=await env.DB.prepare("SELECT topic,keywords,question,answer FROM civellara_knowledge_library WHERE language='en' AND review_status='approved'").all();
 const terms=libraryTerms(question),ranked=(rows.results||[]).map(row=>{
  const hay=libraryTerms(row.topic+" "+row.keywords+" "+row.question+" "+row.answer),unique=new Set(hay);let score=0;
  for(const term of new Set(terms)){if(unique.has(term))score+=term.length>5?2:1;}
  return {...row,score};
 }).filter(x=>x.score>=2).sort((a,b)=>b.score-a.score).slice(0,4);
 return ranked;
}

  if(url.pathname==="/api/ai-chat"&&request.method==="POST"){
   const body=await request.json().catch(()=>({}));
   const incoming=Array.isArray(body.messages)?body.messages.slice(-10):[];
   const messages=incoming.map(m=>({role:m?.role==="assistant"?"model":"user",content:clean(m?.content,2000)})).filter(m=>m.content);
   if(!messages.length||messages[messages.length-1].role!=="user")return json({error:"Send a question to Civellara AI."},400,headers);
   if(!env.DB)return json({error:"Civellara knowledge library is temporarily unavailable."},503,headers);
   const lastQuestion=messages[messages.length-1].content;
   let library=[];
   try{library=await retrieveLibrary(env,lastQuestion);}catch(error){console.error("Civellara library retrieval failed",error);return json({error:"Civellara knowledge library is temporarily unavailable. Please try again."},503,headers);}
   const system="You are Civellara AI, a helpful platform-wide assistant for a global marketplace. Help visitors and individual members with properties and land, websites, shops, companies, jobs, business opportunities, listing creation, account navigation, marketplace safety and general questions. Give practical steps and ask one concise clarification when needed. Never claim to perform account actions, publish listings, verify people, make payments or access private account data. Never request passwords, one-time codes, API keys, payment card details or private identity documents. Do not invent live listings, jobs, prices, availability, policies or account status. For transactions, encourage independent due diligence and caution against unsafe off-platform payments. Answer in the same language as the user's latest message.";
   const libraryBase=library.map(x=>x.answer).join("\n\n");
   if(!library.length)return json({reply:"I do not yet have a sufficiently relevant approved answer in the Civellara knowledge library, so I will not send this question to Gemini. Please rephrase it around a Civellara feature or ask about property, land, websites, companies, shops, jobs, payments, account help, safety or support.",library_used:[],library_share:1,source:"library-only-fallback",gemini_called:false},200,headers);
   if(!env.GEMINI_API_KEY){
    if(!library.length)return json({error:"I could not find a sufficiently relevant answer in the Civellara library yet."},503,headers);
    return json({reply:libraryBase,library_used:library.map(x=>x.topic),library_share:1,source:"civellara-knowledge-library"},200,headers);
   }
   const libraryContext=library.map((item,i)=>"LIBRARY ITEM "+(i+1)+" ["+item.topic+"]\n"+item.answer).join("\n\n");
   const instructions=library.length
    ?"The approved library material below is authoritative and must be the main answer. Your task is to provide ONLY a short supplemental note that adds a useful detail not already stated. Do not repeat the library material. Do not invent platform policies, fees, availability or capabilities. Keep the supplemental note concise; the server will append it after the library answer and enforce that the library supplies at least 70% of the final answer by word count.\n\nAPPROVED LIBRARY MATERIAL:\n"+libraryContext
    :"No sufficiently relevant approved library material was found. Give a concise general answer, and clearly identify any Civellara-specific detail you cannot confirm.";
   const contents=[{role:"user",parts:[{text:system+"\n\n"+instructions+"\n\nConversation:"}]}];
   for(const m of messages)contents.push({role:m.role,parts:[{text:m.content}]});
   const response=await fetch("https://generativelanguage.googleapis.com/v1beta/models/"+encodeURIComponent(env.GEMINI_MODEL||DEFAULT_MODEL)+":generateContent",{method:"POST",headers:{"Content-Type":"application/json","x-goog-api-key":env.GEMINI_API_KEY},body:JSON.stringify({contents,generationConfig:{temperature:.25,maxOutputTokens:library.length?240:900}})});
   const payload=await response.json().catch(()=>({}));
   if(!response.ok){console.warn("Civellara global AI provider error",response.status);return json({error:"Civellara AI is temporarily unavailable. Please try again shortly."},502,headers);}
   const generated=(payload.candidates?.[0]?.content?.parts||[]).map(x=>x.text||"").join("").trim();
   if(!generated)return json({error:"Civellara AI could not prepare a response. Please try again."},502,headers);
   if(!library.length)return json({reply:generated,library_used:[],library_share:0,source:"general-ai"},200,headers);
   const baseWords=libraryBase.trim().split(/\s+/).filter(Boolean);
   const maxSupplementWords=Math.floor(baseWords.length*3/7);
   const supplementWords=generated.split(/\s+/).filter(Boolean).slice(0,maxSupplementWords);
   const supplement=supplementWords.join(" ");
   const reply=supplement?libraryBase+"\n\n"+supplement:libraryBase;
   const libraryWords=baseWords.length,finalWords=reply.trim().split(/\s+/).filter(Boolean).length;
   const share=finalWords?libraryWords/finalWords:1;
   return json({reply,library_used:library.map(x=>x.topic),library_share:share,source:"library-first-ai"},200,headers);
  }
  if(url.pathname==="/api/ai-search"&&request.method==="POST"){
   const user=await currentUser(request,env);if(!user)return json({error:"Please sign in to search properties."},401,headers);const b=await request.json(),q=clean(b.query,1200);if(q.length<8)return json({error:"Describe the property you want in more detail."},400,headers);
   const parsed=await aiSearch(env,q);
   // Database-first policy: query Civellara before any external property search.
   const rows=await searchProperties(env,parsed.params,24,user.uid);
   const features=Array.isArray(parsed.criteria.features)?parsed.criteria.features:[];
   const results=rows.map(row=>{let score=0;const reasons=[];if(parsed.criteria.city&&String(row.city||"").toLowerCase().includes(String(parsed.criteria.city).toLowerCase())){score+=30;reasons.push("Preferred location");}if(parsed.criteria.property_type&&String(row.property_type||"").toLowerCase().includes(String(parsed.criteria.property_type).toLowerCase())){score+=20;reasons.push("Property type");}if(parsed.criteria.bedrooms&&Number(row.bedrooms)>=Number(parsed.criteria.bedrooms)){score+=15;reasons.push("Bedroom requirement");}if(parsed.criteria.max_price&&parsed.criteria.currency&&row.currency===String(parsed.criteria.currency).toUpperCase()&&Number(row.price)<=Number(parsed.criteria.max_price)){score+=20;reasons.push("Within budget");}if(parsed.criteria.purpose&&row.purpose===parsed.criteria.purpose){score+=15;reasons.push("Sale/rent preference");}const fs=JSON.parse(row.features||"[]").map(x=>String(x).toLowerCase());features.forEach(f=>{if(fs.some(x=>x.includes(String(f).toLowerCase()))){score+=5;reasons.push("Feature: "+f);}});return Object.assign({},row,{match_score:Math.min(score,100),match_reasons:reasons});}).sort((a,b)=>b.match_score-a.match_score);
   const minimumInternalResults=5;let external=[],externalFallbackUsed=false,externalSearchStatus="not_needed";
   if(results.length<minimumInternalResults){externalFallbackUsed=true;externalSearchStatus="searching";try{const found=await externalPropertySearch(env,q,parsed.criteria);external=found.slice(0,Math.max(1,minimumInternalResults-results.length));externalSearchStatus="completed";}catch(error){externalSearchStatus="unavailable";console.warn("External fallback search unavailable; preserving Civellara results",error);}}
   if(external.length){await env.DB.prepare("CREATE TABLE IF NOT EXISTS external_listing_cache (id TEXT PRIMARY KEY,user_uid TEXT NOT NULL,url TEXT NOT NULL,title TEXT NOT NULL,expires_at TEXT NOT NULL)").run();const expiry=new Date(Date.now()+30*60*1000).toISOString();await env.DB.prepare("CREATE TABLE IF NOT EXISTS external_listing_verification (id TEXT PRIMARY KEY,url TEXT NOT NULL,title TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'unchecked',last_checked_at TEXT,next_check_at TEXT,check_count INTEGER NOT NULL DEFAULT 0,updated_at TEXT NOT NULL)").run();for(const item of external){const cacheId=crypto.randomUUID();await env.DB.prepare("INSERT INTO external_listing_cache (id,user_uid,url,title,expires_at) VALUES (?,?,?,?,?)").bind(cacheId,user.uid,item.url,item.title,expiry).run();const nowCheck=new Date().toISOString();await env.DB.prepare("INSERT INTO external_listing_verification (id,url,title,status,next_check_at,updated_at) VALUES (?,?,?,'unchecked',?,?)").bind(cacheId,item.url,item.title,nowCheck,nowCheck).run();item.id=cacheId;item.availability_status='source_page_live_unconfirmed';item.availability_label='Source found — availability not confirmed';item.last_checked_at=null;item.url=null;}}
    return json({criteria:parsed.criteria,properties:results,external_results:external,internal_count:results.length,external_count:external.length,minimum_internal_results:minimumInternalResults,external_fallback_used:externalFallbackUsed,external_search_status:externalSearchStatus,search_scope:externalFallbackUsed?"agentcopilot_first_then_external":"agentcopilot_database_only"},200,headers);
  }

   if(url.pathname==="/api/notifications"&&request.method==="GET"){
    const user=await currentUser(request,env);if(!user)return json({error:"Please sign in."},401,headers);
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS admin_notifications (id TEXT PRIMARY KEY,type TEXT NOT NULL,title TEXT NOT NULL,message TEXT NOT NULL,link TEXT NOT NULL DEFAULT '',created_at TEXT NOT NULL)").run();
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS admin_notification_reads (notification_id TEXT NOT NULL,user_uid TEXT NOT NULL,read_at TEXT NOT NULL,PRIMARY KEY(notification_id,user_uid))").run();
    await env.DB.prepare("DELETE FROM notifications WHERE user_uid=? AND id NOT IN (SELECT id FROM notifications WHERE user_uid=? ORDER BY created_at DESC,id DESC LIMIT 50)").bind(user.uid,user.uid).run();
    const own=await env.DB.prepare("SELECT id,type,title,message,link,read_at,created_at FROM notifications WHERE user_uid=? ORDER BY created_at DESC,id DESC LIMIT 50").bind(user.uid).all();
    let items=own.results||[];
    if(await isAdmin(user,env)){
      const global=await env.DB.prepare("SELECT n.id,n.type,n.title,n.message,n.link,n.created_at,r.read_at FROM admin_notifications n LEFT JOIN admin_notification_reads r ON r.notification_id=n.id AND r.user_uid=? ORDER BY n.created_at DESC LIMIT 50").bind(user.uid).all();
      items=items.concat(global.results||[]).sort((x,y)=>String(y.created_at).localeCompare(String(x.created_at))).slice(0,50);
    }
    return json({notifications:items,unread:items.filter(x=>!x.read_at).length},200,headers);
   }
   if(url.pathname.startsWith("/api/notifications/")&&request.method==="PATCH"){
    const user=await currentUser(request,env);if(!user)return json({error:"Please sign in."},401,headers);
    const id=url.pathname.split("/").pop(),readAt=new Date().toISOString();const result=await env.DB.prepare("UPDATE notifications SET read_at=? WHERE id=? AND user_uid=?").bind(readAt,id,user.uid).run();
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS admin_notification_reads (notification_id TEXT NOT NULL,user_uid TEXT NOT NULL,read_at TEXT NOT NULL,PRIMARY KEY(notification_id,user_uid))").run();
    const global=await env.DB.prepare("SELECT id FROM admin_notifications WHERE id=?").bind(id).first();
    if(global&&await isAdmin(user,env))await env.DB.prepare("INSERT INTO admin_notification_reads(notification_id,user_uid,read_at) VALUES(?,?,?) ON CONFLICT(notification_id,user_uid) DO UPDATE SET read_at=excluded.read_at").bind(id,user.uid,readAt).run();
    return json({success:true,updated:(result.meta?.changes||0)+(global&&await isAdmin(user,env)?1:0)},200,headers);
   }
   if(url.pathname==="/api/crm/enquiries"&&request.method==="GET"){
    const user=await currentUser(request,env);if(!user)return json({error:"Please sign in."},401,headers);
    const admin=await isAdmin(user,env);
    const memberships=await env.DB.prepare("SELECT company_id FROM company_members WHERE user_uid=? AND status='active' AND company_id IN (SELECT id FROM companies WHERE status!='suspended')").bind(user.uid).all();
    const cids=(memberships.results||[]).map(x=>x.company_id),marks=cids.map(()=>"?").join(",");
    const legacySql="SELECT l.id,l.property_id AS asset_id,l.seller_uid,l.buyer_uid,l.buyer_name,l.buyer_email,l.buyer_phone,l.message,l.status,l.created_at,p.title AS property_title,p.city,p.country,'property' AS category,'property' AS source FROM leads l LEFT JOIN properties p ON p.id=l.property_id "+(admin?"":"WHERE l.seller_uid=? OR l.buyer_uid=? ")+"ORDER BY l.created_at DESC LIMIT 100";
    const legacy=admin?await env.DB.prepare(legacySql).all():await env.DB.prepare(legacySql).bind(user.uid,user.uid).all();
    const assetWhere=admin?"1=1":"(e.seller_uid=? OR a.company_id IN ("+(marks||"NULL")+"))";
    const assetSql="SELECT e.id,e.asset_id,e.seller_uid,e.buyer_uid,e.message,e.status,e.created_at,a.company_id,COALESCE(a.title,p.title,'Marketplace enquiry') AS property_title,'' AS buyer_email,'' AS buyer_phone,'Buyer account' AS buyer_name,'' AS city,'' AS country,COALESCE(a.category,'property') AS category,'marketplace' AS source FROM marketplace_enquiries e LEFT JOIN marketplace_assets a ON a.id=e.asset_id LEFT JOIN properties p ON p.id=e.asset_id WHERE "+assetWhere+" ORDER BY e.created_at DESC LIMIT 100";
    const asset=admin?await env.DB.prepare(assetSql).all():await env.DB.prepare(assetSql).bind(user.uid,...cids).all();
    const shopWhere=admin?"1=1":"(s.owner_uid=? OR s.company_id IN ("+(marks||"NULL")+"))";
    const shopSql="SELECT i.id,i.product_id AS asset_id,s.owner_uid AS seller_uid,i.buyer_uid,i.buyer_name,i.buyer_email,i.buyer_phone,i.details_json,i.status,i.created_at,p.title AS property_title,'shop product' AS category,'shop' AS source,'' AS city,s.country FROM shop_product_inquiries i JOIN shops s ON s.id=i.shop_id LEFT JOIN shop_products p ON p.id=i.product_id WHERE "+shopWhere+" ORDER BY i.created_at DESC LIMIT 100";
    const shop=admin?await env.DB.prepare(shopSql).all():await env.DB.prepare(shopSql).bind(user.uid,...cids).all();
    const rows=[...(legacy.results||[]),...(asset.results||[]),...(shop.results||[])].map(x=>{let details={};try{details=JSON.parse(x.details_json||"{}")}catch{};return {...x,buyer_name:x.buyer_name&&x.buyer_name!=="Buyer account"?x.buyer_name:(x.buyer_uid?"Buyer "+String(x.buyer_uid).slice(0,8):"Guest buyer"),message:x.message||details.message||"Product inquiry",buyer_email:x.buyer_email||details.buyer_email||"",buyer_phone:x.buyer_phone||details.buyer_phone||"",variant:details.variant||"",quantity:details.quantity||1,needed_by:details.needed_by||"",delivery_location:details.delivery_location||"",can_update:admin||x.seller_uid===user.uid||!!(x.company_id&&cids.includes(x.company_id))};}).sort((a,b)=>String(b.created_at).localeCompare(String(a.created_at))).slice(0,200);
    return json({leads:rows,total:rows.length},200,headers);
   }
   if(url.pathname.startsWith("/api/crm/enquiries/")&&request.method==="PATCH"){
    const user=await currentUser(request,env);if(!user)return json({error:"Please sign in."},401,headers);
    const id=decodeURIComponent(url.pathname.split("/").pop()||""),b=await request.json().catch(()=>({})),status=clean(b.status,20).toLowerCase();
    if(!["new","contacted","viewing","closed","lost"].includes(status))return json({error:"Invalid enquiry stage."},400,headers);
    const admin=await isAdmin(user,env);
    let row=await env.DB.prepare("SELECT id,seller_uid,buyer_uid FROM leads WHERE id=?").bind(id).first(),table="leads";
    if(!row){row=await env.DB.prepare("SELECT id,seller_uid,buyer_uid FROM marketplace_enquiries WHERE id=?").bind(id).first();table="marketplace_enquiries";}
    if(!row){row=await env.DB.prepare("SELECT i.id,s.owner_uid AS seller_uid,i.buyer_uid FROM shop_product_inquiries i JOIN shops s ON s.id=i.shop_id WHERE i.id=?").bind(id).first();table="shop_product_inquiries";}
    if(!row)return json({error:"Enquiry not found."},404,headers);
    let allowed=admin||row.seller_uid===user.uid;
    if(!allowed&&table==="marketplace_enquiries"){const member=await env.DB.prepare("SELECT 1 AS ok FROM marketplace_enquiries e JOIN marketplace_assets a ON a.id=e.asset_id JOIN company_members m ON m.company_id=a.company_id WHERE e.id=? AND m.user_uid=? AND m.status='active'").bind(id,user.uid).first();allowed=!!member;}
    if(!allowed&&table==="shop_product_inquiries"){const member=await env.DB.prepare("SELECT 1 AS ok FROM company_members m JOIN shops s ON s.company_id=m.company_id WHERE m.user_uid=? AND m.status='active' AND s.owner_uid=? LIMIT 1").bind(user.uid,row.seller_uid).first();allowed=!!member;}
    if(!allowed)return json({error:"Only the listing or shop owner can update this enquiry."},403,headers);
    if(table==="leads")await env.DB.prepare("UPDATE leads SET status=?,updated_at=? WHERE id=?").bind(status,new Date().toISOString(),id).run();
    else await env.DB.prepare("UPDATE "+table+" SET status=? WHERE id=?").bind(status,id).run();
    if(row.buyer_uid)try{await notify(env,row.buyer_uid,"lead_update","Enquiry updated","The seller changed your enquiry status to "+status+".","./leads.html")}catch(e){console.error("CRM enquiry notification failed",e)}
    return json({success:true,status},200,headers);
   }
   if(url.pathname==="/api/leads"&&request.method==="GET"){
    const user=await currentUser(request,env);if(!user)return json({error:"Please sign in."},401,headers);
    const admin=await isAdmin(user,env);const sql="SELECT l.*,p.title AS property_title,p.city,p.country,p.price,p.currency,p.seller_name FROM leads l LEFT JOIN properties p ON p.id=l.property_id "+(admin?"":"WHERE l.seller_uid=? OR l.buyer_uid=? ")+"ORDER BY l.created_at DESC LIMIT 100";
    const rows=admin?await env.DB.prepare(sql).all():await env.DB.prepare(sql).bind(user.uid,user.uid).all();return json({leads:(rows.results||[]).map(x=>({...x,can_update:admin||x.seller_uid===user.uid}))},200,headers);
   }
   if(url.pathname==="/api/leads"&&request.method==="POST"){
    const user=await currentUser(request,env);if(!user)return json({error:"Please sign in to send an enquiry."},401,headers);
    const b=await request.json(),propertyId=clean(b.property_id,80),name=clean(b.buyer_name,100)||clean(user.email.split("@")[0],80),phone=clean(b.buyer_phone,40),message=clean(b.message,1200);
    if(!propertyId||!message)return json({error:"Choose a property and include a short enquiry message."},400,headers);
    const property=await env.DB.prepare("SELECT id,seller_uid,seller_name,title FROM properties WHERE id=? AND status='published'").bind(propertyId).first();
    if(!property)return json({error:"This listing is no longer available on Civellara."},404,headers);
    if(property.seller_uid===user.uid)return json({error:"You cannot enquire about your own listing."},400,headers);
    const id=crypto.randomUUID(),now=new Date().toISOString();
    await env.DB.prepare("INSERT INTO leads (id,property_id,seller_uid,buyer_uid,buyer_name,buyer_email,buyer_phone,message,status,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?, 'new',?,?)").bind(id,property.id,property.seller_uid,user.uid,name,user.email,phone,message,now,now).run();
    await notify(env,property.seller_uid,"new_lead","New property enquiry",name+" is interested in "+property.title,"./leads.html");
    await notify(env,user.uid,"enquiry_sent","Enquiry sent","Your enquiry for "+property.title+" was sent to the seller.","./leads.html");
    return json({success:true,lead_id:id,message:"Your enquiry has been sent to the seller."},201,headers);
   }
   if(url.pathname.startsWith("/api/leads/")&&request.method==="PATCH"){
    const user=await currentUser(request,env);if(!user)return json({error:"Please sign in."},401,headers);
    const id=url.pathname.split("/").pop(),b=await request.json(),status=clean(b.status,20).toLowerCase();if(!["new","contacted","viewing","closed","lost"].includes(status))return json({error:"Invalid lead stage."},400,headers);
    const lead=await env.DB.prepare("SELECT * FROM leads WHERE id=?").bind(id).first();if(!lead)return json({error:"Enquiry not found."},404,headers);
    const admin=await isAdmin(user,env);if(lead.seller_uid!==user.uid&&!admin)return json({error:"Only the listing seller or an administrator can update this enquiry."},403,headers);
    await env.DB.prepare("UPDATE leads SET status=?,updated_at=? WHERE id=?").bind(status,new Date().toISOString(),id).run();
    await notify(env,lead.buyer_uid,"lead_update","Enquiry updated","The seller changed your enquiry status to "+status+".","./leads.html");return json({success:true,status},200,headers);
   }
   if(url.pathname==='/api/company/register'&&request.method==='POST'){
    const user=await currentUser(request,env);if(!user)return json({error:'Sign in with a verified email before creating a company account.'},401,headers);await ensureSchemaOnce(env,"ensureCompanyTables",()=>ensureCompanyTables(env));
    const existing=await companyMembership(env,user.uid);if(existing)return json({error:'This account already belongs to a company.'},409,headers);
    const b=await request.json().catch(()=>({}));
    const raw={name:b.name,country:b.country,category:b.category,email:b.email||user.email,registration_number:b.registration_number,website:b.website,phone:b.phone,address:b.address,description:b.description,logo_url:b.logo_url};
    const limits={name:140,country:80,category:80,email:254,registration_number:100,website:300,phone:50,address:240,description:2000,logo_url:1200};
    for(const [field,max] of Object.entries(limits)){const value=raw[field];if(value!==undefined&&value!==null&&String(value).length>max)return json({error:'Company '+field.replaceAll('_',' ')+' exceeds the maximum of '+max+' characters.'},400,headers);}
    for(const field of Object.keys(limits)){if(raw[field]!==undefined&&raw[field]!==null&&typeof raw[field]!=='string')return json({error:'Company '+field.replaceAll('_',' ')+' must be text.'},400,headers);}
    const name=clean(b.name,140),country=clean(b.country,80),category=clean(b.category,80),email=clean(b.email||user.email,254).toLowerCase(),registration=clean(b.registration_number,100),website=clean(b.website,300),phone=clean(b.phone,50),address=clean(b.address,240),description=clean(b.description,2000),logoUrl=clean(b.logo_url,1200);
    if(!name||!country||!category||!phone||!address||!description||description.length<30)return json({error:'Company name, country, category, phone, address and a description of at least 30 characters are required.'},400,headers);
    if(!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email))return json({error:'Enter a valid official company contact email address.'},400,headers);
    if(website&&!/^https:\/\//i.test(website))return json({error:'Company website must start with https://.'},400,headers);if(logoUrl&&!/^https:\/\//i.test(logoUrl))return json({error:'Company logo image must use HTTPS.'},400,headers);
    const id=crypto.randomUUID(),now=new Date().toISOString();
    await env.DB.batch([env.DB.prepare("INSERT INTO companies (id,owner_uid,name,registration_number,country,category,email,website,phone,address,description,logo_url,status,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,'pending_review',?,?)").bind(id,user.uid,name,registration,country,category,email,website,phone,address,description,logoUrl,now,now),env.DB.prepare("INSERT INTO company_members (company_id,user_uid,email,role,status,joined_at) VALUES (?,?,?,'owner','active',?)").bind(id,user.uid,email,now)]);
    try{await notify(env,user.uid,'company_submission','Company submitted','Your company profile is awaiting platform review.','./company.html');}catch(e){console.error('Company owner notification failed',e)}
    try{await notifyAdmins(env,'company_submission','New company awaiting review',name+' submitted a company profile for review.','./company-review.html');}catch(e){console.error('Admin company notification failed',e)}
    return json({success:true,company_id:id,status:'pending_review',message:'Company profile created and submitted for platform review.'},201,headers);
   }
   if(url.pathname==='/api/company/memberships'&&request.method==='GET'){
    const user=await currentUser(request,env);if(!user)return json({error:'Please sign in.'},401,headers);await ensureSchemaOnce(env,"ensureCompanyTables",()=>ensureCompanyTables(env));const r=await env.DB.prepare("SELECT c.id AS company_id,c.name,c.status,m.role,m.status AS membership_status FROM company_members m JOIN companies c ON c.id=m.company_id WHERE m.user_uid=? AND m.status='active' ORDER BY m.joined_at").bind(user.uid).all();return json({companies:(r.results||[]).map(x=>({company_id:x.company_id,name:x.name,status:x.status,role:x.role,membership_status:x.membership_status}))},200,headers);
   }
   if(url.pathname==='/api/company/me'&&request.method==='GET'){
    const user=await currentUser(request,env);if(!user)return json({error:'Please sign in.'},401,headers);await ensureSchemaOnce(env,"ensureCompanyTables",()=>ensureCompanyTables(env));const m=await companyMembership(env,user.uid);if(!m)return json({company:null,membership:null,members:[]},200,headers);
    const company=await env.DB.prepare('SELECT id,name,registration_number,country,category,email,website,phone,address,description,logo_url,status,created_at,updated_at FROM companies WHERE id=?').bind(m.company_id).first();
    const members=await env.DB.prepare("SELECT user_uid,email,role,status,joined_at FROM company_members WHERE company_id=? ORDER BY CASE role WHEN 'owner' THEN 0 WHEN 'company_admin' THEN 1 ELSE 2 END,joined_at").bind(m.company_id).all();
    const listings=await env.DB.prepare('SELECT COUNT(*) AS total FROM marketplace_assets WHERE company_id=?').bind(m.company_id).first();
    return json({company,membership:{role:m.role,company_id:m.company_id},members:members.results||[],listing_count:listings?.total||0},200,headers);
   }
   if(url.pathname==='/api/company/profile'&&request.method==='PATCH'){
    const user=await currentUser(request,env);if(!user)return json({error:'Please sign in.'},401,headers);await ensureSchemaOnce(env,"ensureCompanyTables",()=>ensureCompanyTables(env));const m=await companyMembership(env,user.uid);if(!m||!['owner','company_admin'].includes(m.role))return json({error:'Only a company owner or company admin can update the company image.'},403,headers);const b=await request.json().catch(()=>({})),logoUrl=b.logo_url===undefined?null:clean(b.logo_url,1200),website=b.website===undefined?null:clean(b.website,300);if(logoUrl!==null&&logoUrl&&!/^https:\/\//i.test(logoUrl))return json({error:'Company image must use HTTPS.'},400,headers);if(website!==null&&website&&!/^https:\/\//i.test(website))return json({error:'Company website must start with https://.'},400,headers);if(logoUrl===null&&website===null)return json({error:'No company profile changes were supplied.'},400,headers);const updates=[],values=[];if(logoUrl!==null){updates.push('logo_url=?');values.push(logoUrl)}if(website!==null){updates.push('website=?');values.push(website)}updates.push('updated_at=?');values.push(new Date().toISOString(),m.company_id);await env.DB.prepare('UPDATE companies SET '+updates.join(',')+' WHERE id=?').bind(...values).run();return json({success:true,...(logoUrl!==null?{logo_url:logoUrl}:{}),...(website!==null?{website}:{})},200,headers);
   }
   if(url.pathname==='/api/company/invites'&&request.method==='POST'){
    const user=await currentUser(request,env);if(!user)return json({error:'Please sign in.'},401,headers);await ensureSchemaOnce(env,"ensureCompanyTables",()=>ensureCompanyTables(env));const m=await companyMembership(env,user.uid);if(!m||!['owner','company_admin'].includes(m.role))return json({error:'Only a company owner or company admin can invite team members.'},403,headers);if(m.company_status==='suspended')return json({error:'This company account is suspended. Invitations are disabled.'},403,headers);
    const b=await request.json().catch(()=>({})),email=clean(b.email,254).toLowerCase(),role=clean(b.role,30);if(!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email))return json({error:'Enter a valid team member email.'},400,headers);if(!['company_admin','agent'].includes(role))return json({error:'Choose Company Admin or Agent.'},400,headers);if(email===String(user.email||'').toLowerCase())return json({error:'You cannot invite your own account.'},400,headers);
    const member=await env.DB.prepare("SELECT user_uid FROM company_members WHERE company_id=? AND email=? AND status='active'").bind(m.company_id,email).first();if(member)return json({error:'This person is already a company team member.'},409,headers);
    const token=randomHex(32),id=crypto.randomUUID(),now=new Date(),expires=new Date(now.getTime()+7*86400000).toISOString();await env.DB.prepare("INSERT INTO company_invites (id,company_id,email,role,token_hash,expires_at,created_at,invited_by) VALUES (?,?,?,?,?,?,?,?)").bind(id,m.company_id,email,role,await sha256hex(token),expires,now.toISOString(),user.uid).run();
    return json({success:true,email,role,expires_at:expires,invite_url:'./company.html?invite='+token,message:'Invitation created. Share this link securely with the invited person; it expires in 7 days.'},201,headers);
   }
   if(url.pathname==='/api/company/invites/accept'&&request.method==='POST'){
    const user=await currentUser(request,env);if(!user)return json({error:'Sign in with the email address that was invited.'},401,headers);await ensureSchemaOnce(env,"ensureCompanyTables",()=>ensureCompanyTables(env));const b=await request.json().catch(()=>({})),token=clean(b.token,128);if(!/^[a-f0-9]{64}$/.test(token))return json({error:'This invitation link is invalid.'},400,headers);
    const invite=await env.DB.prepare('SELECT * FROM company_invites WHERE token_hash=? AND used_at IS NULL').bind(await sha256hex(token)).first();if(!invite||new Date(invite.expires_at).getTime()<Date.now())return json({error:'This invitation has expired or has already been used.'},410,headers);if(String(user.email||'').toLowerCase()!==invite.email)return json({error:'Sign in using '+invite.email+' to accept this invitation.'},403,headers);
    const company=await env.DB.prepare('SELECT status FROM companies WHERE id=?').bind(invite.company_id).first();if(!company||company.status==='suspended')return json({error:'This company is not accepting invitations.'},403,headers);const current=await companyMembership(env,user.uid);if(current&&current.company_id!==invite.company_id)return json({error:'This account already belongs to another company. Contact the platform team for help.'},409,headers);const now=new Date().toISOString();await env.DB.batch([env.DB.prepare("INSERT INTO company_members (company_id,user_uid,email,role,status,joined_at) VALUES (?,?,?,?, 'active',?) ON CONFLICT(company_id,user_uid) DO UPDATE SET email=excluded.email,role=excluded.role,status='active'").bind(invite.company_id,user.uid,invite.email,invite.role,now),env.DB.prepare('UPDATE company_invites SET used_at=? WHERE id=? AND used_at IS NULL').bind(now,invite.id)]);return json({success:true,message:'You have joined the company team.'},200,headers);
   }
   if(url.pathname.startsWith('/api/company/members/')&&request.method==='DELETE'){
    const user=await currentUser(request,env);if(!user)return json({error:'Please sign in.'},401,headers);await ensureSchemaOnce(env,"ensureCompanyTables",()=>ensureCompanyTables(env));const m=await companyMembership(env,user.uid);if(!m||m.role!=='owner')return json({error:'Only the company owner can remove team members.'},403,headers);const target=decodeURIComponent(url.pathname.split('/').pop()||'');if(!target||target===user.uid)return json({error:'The company owner cannot remove their own account.'},400,headers);const row=await env.DB.prepare('SELECT role FROM company_members WHERE company_id=? AND user_uid=? AND status=\'active\'').bind(m.company_id,target).first();if(!row)return json({error:'Team member not found.'},404,headers);await env.DB.prepare("UPDATE company_members SET status='removed' WHERE company_id=? AND user_uid=?").bind(m.company_id,target).run();return json({success:true,message:'Team member access removed.'},200,headers);
   }
   if(url.pathname==='/api/admin/companies'&&request.method==='GET'){
    const user=await currentUser(request,env);if(!user)return json({error:'Please sign in.'},401,headers);if(!await isAdmin(user,env))return json({error:'Administrator access required.'},403,headers);await ensureSchemaOnce(env,"ensureCompanyTables",()=>ensureCompanyTables(env));const r=await env.DB.prepare("SELECT c.*,m.email AS owner_email,(SELECT COUNT(*) FROM company_members x WHERE x.company_id=c.id AND x.status='active') AS member_count,(SELECT COUNT(*) FROM marketplace_assets a WHERE a.company_id=c.id) AS listing_count FROM companies c LEFT JOIN company_members m ON m.company_id=c.id AND m.role='owner' ORDER BY CASE c.status WHEN 'pending_review' THEN 0 ELSE 1 END,c.created_at DESC LIMIT 200").all();return json({companies:r.results||[]},200,headers);
   }
   if(url.pathname.startsWith('/api/admin/companies/')&&request.method==='PATCH'){
    const user=await currentUser(request,env);if(!user)return json({error:'Please sign in.'},401,headers);if(!await isAdmin(user,env))return json({error:'Administrator access required.'},403,headers);await ensureSchemaOnce(env,"ensureCompanyTables",()=>ensureCompanyTables(env));const id=decodeURIComponent(url.pathname.split('/').pop()||''),b=await request.json().catch(()=>({})),status=clean(b.status,30);if(!['verified','rejected','suspended','pending_review'].includes(status))return json({error:'Choose a valid company review status.'},400,headers);const row=await env.DB.prepare('SELECT id FROM companies WHERE id=?').bind(id).first();if(!row)return json({error:'Company not found.'},404,headers);await env.DB.prepare('UPDATE companies SET status=?,updated_at=? WHERE id=?').bind(status,new Date().toISOString(),id).run();return json({success:true,id,status,message:'Company status updated.'},200,headers);
   }
   if(url.pathname==="/api/account/access"&&request.method==="GET"){
    const user=await currentUser(request,env);if(!user)return json({error:"Please sign in."},401,headers);
    const role=await userRole(user,env);let adminPaused=false;
    if(role==="admin"){await ensureSchemaOnce(env,"adminAccessTable",()=>adminAccessTable(env));const row=await env.DB.prepare("SELECT status FROM admin_access_overrides WHERE user_uid=?").bind(user.uid).first();adminPaused=!!row&&row.status==="paused";}
    return json({role:adminPaused?"user":role,account_role:role,admin_paused:adminPaused},200,headers);
   }
   if(url.pathname==="/api/owner/admin-access"&&request.method==="PATCH"){
    const user=await currentUser(request,env);if(!user)return json({error:"Please sign in."},401,headers);
    if(await userRole(user,env)!=="owner")return json({error:"Owner authority required."},403,headers);
    const b=await request.json().catch(()=>({})),uid=clean(b.uid,128),status=clean(b.status,20).toLowerCase();
    if(!uid||uid===user.uid)return json({error:"Enter a valid administrator UID. The owner account cannot be changed here."},400,headers);
    if(!["paused","active"].includes(status))return json({error:"Choose paused or active."},400,headers);
    await ensureSchemaOnce(env,"adminAccessTable",()=>adminAccessTable(env));
    await env.DB.prepare("INSERT INTO admin_access_overrides (user_uid,status,updated_at,updated_by) VALUES (?,?,?,?) ON CONFLICT(user_uid) DO UPDATE SET status=excluded.status,updated_at=excluded.updated_at,updated_by=excluded.updated_by").bind(uid,status,new Date().toISOString(),user.uid).run();
    return json({success:true,uid,status,message:status==="paused"?"Administrator access paused.":"Administrator access restored."},200,headers);
   }
   if(url.pathname==="/api/admin/overview"&&request.method==="GET"){
    const user=await currentUser(request,env);if(!user)return json({error:"Please sign in."},401,headers);if(!await isAdmin(user,env))return json({error:"Administrator access required."},403,headers);
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS property_moderation_events (id TEXT PRIMARY KEY,property_id TEXT NOT NULL,property_title TEXT NOT NULL,actor_uid TEXT NOT NULL,previous_status TEXT NOT NULL,new_status TEXT NOT NULL,created_at TEXT NOT NULL)").run();
    await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_property_moderation_events_created ON property_moderation_events(created_at DESC)").run();
    const [properties,sellers,leadCount,counts,moderationEvents]=await Promise.all([
     env.DB.prepare("SELECT id,title,seller_name,seller_email,city,country,price,currency,purpose,status,created_at,updated_at FROM properties ORDER BY created_at DESC LIMIT 100").all(),
     env.DB.prepare("SELECT seller_uid,seller_name,MAX(seller_email) AS seller_email,COUNT(*) AS listing_count FROM properties GROUP BY seller_uid ORDER BY MAX(created_at) DESC LIMIT 100").all(),
     env.DB.prepare("SELECT COUNT(*) AS total FROM leads").first(),
     env.DB.prepare("SELECT status,COUNT(*) AS total FROM properties GROUP BY status").all(),
     env.DB.prepare("SELECT id,property_id,property_title,actor_uid,previous_status,new_status,created_at FROM property_moderation_events ORDER BY created_at DESC LIMIT 10").all()
    ]);
    return json({properties:properties.results||[],sellers:sellers.results||[],lead_count:leadCount?.total||0,property_counts:counts.results||[],moderation_events:moderationEvents.results||[]},200,headers);
   }
   if(url.pathname.startsWith("/api/admin/properties/")&&request.method==="PATCH"){
    const user=await currentUser(request,env);if(!user)return json({error:"Please sign in."},401,headers);if(!await isAdmin(user,env))return json({error:"Administrator access required."},403,headers);
    const id=decodeURIComponent(url.pathname.split("/").pop()||""),b=await request.json().catch(()=>({})),status=clean(b.status,20).toLowerCase();
    if(!id)return json({error:"A property ID is required."},400,headers);
    if(!["published","paused","removed"].includes(status))return json({error:"Invalid listing status."},400,headers);
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS property_moderation_events (id TEXT PRIMARY KEY,property_id TEXT NOT NULL,property_title TEXT NOT NULL,actor_uid TEXT NOT NULL,previous_status TEXT NOT NULL,new_status TEXT NOT NULL,created_at TEXT NOT NULL)").run();
    const property=await env.DB.prepare("SELECT seller_uid,title,status FROM properties WHERE id=?").bind(id).first();if(!property)return json({error:"Listing not found."},404,headers);
    const previousStatus=String(property.status||"").toLowerCase();
    if(previousStatus===status)return json({success:true,status,previous_status:previousStatus,unchanged:true,message:"This listing already has that status."},200,headers);
    if(["sold","deleted"].includes(previousStatus))return json({error:"This listing has already completed its seller lifecycle and cannot be changed through moderation."},409,headers);
    const now=new Date().toISOString();
    const update=await env.DB.prepare("UPDATE properties SET status=?,updated_at=? WHERE id=? AND status=?").bind(status,now,id,property.status).run();
    if(!(update.meta?.changes>0))return json({error:"The listing changed while you were reviewing it. Refresh and try again."},409,headers);
    await env.DB.prepare("INSERT INTO property_moderation_events (id,property_id,property_title,actor_uid,previous_status,new_status,created_at) VALUES (?,?,?,?,?,?,?)").bind(crypto.randomUUID(),id,property.title,user.uid,previousStatus,status,now).run();
    let notificationSent=true;
    try{await notify(env,property.seller_uid,"listing_status","Listing status changed",property.title+" is now "+status+".","./ai-tools.html#seller-panel");}
    catch(error){notificationSent=false;console.error("Property moderation notification failed",error);}
    return json({success:true,status,previous_status:previousStatus,updated_at:now,notification_sent:notificationSent},200,headers);
   }
  if(url.pathname.startsWith("/api/support")&&(request.method==="GET"||request.method==="POST"||request.method==="PATCH")){
    const user=await currentUser(request,env);if(!user)return json({error:"Please sign in to contact support."},401,headers);
    const admin=await isAdmin(user,env);const now=new Date().toISOString();
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS support_threads (id TEXT PRIMARY KEY,user_uid TEXT NOT NULL,user_email TEXT NOT NULL,user_name TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'open',created_at TEXT NOT NULL,updated_at TEXT NOT NULL,last_message TEXT NOT NULL DEFAULT '')").run();
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS support_messages (id TEXT PRIMARY KEY,thread_id TEXT NOT NULL,sender_uid TEXT NOT NULL,sender_role TEXT NOT NULL,message TEXT NOT NULL,created_at TEXT NOT NULL)").run();
    if(url.pathname==="/api/support"&&request.method==="GET"){
      if(admin){const rows=await env.DB.prepare("SELECT t.*, (SELECT COUNT(*) FROM support_messages m WHERE m.thread_id=t.id AND m.sender_role='user') AS user_message_count FROM support_threads t ORDER BY CASE t.status WHEN 'open' THEN 0 ELSE 1 END,t.updated_at DESC LIMIT 150").all();return json({threads:rows.results||[]},200,headers);}
      const thread=await env.DB.prepare("SELECT id,status,created_at,updated_at,last_message FROM support_threads WHERE user_uid=?").bind(user.uid).first();return json({thread:thread||null},200,headers);
    }
    if(url.pathname==="/api/support"&&request.method==="POST"){
      const b=await request.json(),message=clean(b.message,3000).trim();if(!message)return json({error:"Enter a message before sending."},400,headers);
      let threadId=clean(b.thread_id,80);let thread;
      if(admin){if(!threadId)return json({error:"Select a support conversation."},400,headers);thread=await env.DB.prepare("SELECT id,user_uid,status FROM support_threads WHERE id=?").bind(threadId).first();if(!thread)return json({error:"Conversation not found."},404,headers);}
      else{thread=await env.DB.prepare("SELECT id,user_uid,status FROM support_threads WHERE user_uid=?").bind(user.uid).first();if(!thread){threadId=crypto.randomUUID();const name=clean(user.email.split('@')[0],100)||'Civellara user';await env.DB.prepare("INSERT INTO support_threads (id,user_uid,user_email,user_name,status,created_at,updated_at,last_message) VALUES (?,?,?,?,'open',?,?,?)").bind(threadId,user.uid,user.email,name,now,now,message.slice(0,180)).run();thread={id:threadId,user_uid:user.uid,status:'open'};}else threadId=thread.id;if(thread.status==='resolved')await env.DB.prepare("UPDATE support_threads SET status='open' WHERE id=?").bind(threadId).run();}
      const mid=crypto.randomUUID();await env.DB.prepare("INSERT INTO support_messages (id,thread_id,sender_uid,sender_role,message,created_at) VALUES (?,?,?,?,?,?)").bind(mid,threadId,user.uid,admin?'admin':'user',message,now).run();await env.DB.prepare("UPDATE support_threads SET updated_at=?,last_message=?,status=? WHERE id=?").bind(now,message.slice(0,180),admin?'open':'open',threadId).run();
      if(admin)await notify(env,thread.user_uid,'support_reply','Support replied','The Civellara support team replied to your message.','./support.html');
      return json({success:true,thread_id:threadId,message_id:mid},201,headers);
    }
    const id=decodeURIComponent(url.pathname.split('/').pop()||'');if(!id||id==='support')return json({error:'Conversation ID required.'},400,headers);
    const thread=await env.DB.prepare("SELECT * FROM support_threads WHERE id=?").bind(id).first();if(!thread)return json({error:'Conversation not found.'},404,headers);if(!admin&&thread.user_uid!==user.uid)return json({error:'You cannot access this conversation.'},403,headers);
    if(request.method==='GET'){const rows=await env.DB.prepare("SELECT id,sender_role,message,created_at FROM support_messages WHERE thread_id=? ORDER BY created_at ASC LIMIT 500").bind(id).all();return json({thread:{id:thread.id,status:thread.status,user_name:thread.user_name,user_email:admin?thread.user_email:null},messages:rows.results||[]},200,headers);}
    if(request.method==='PATCH'){if(!admin)return json({error:'Administrator access required.'},403,headers);const b=await request.json(),status=clean(b.status,20);if(!['open','resolved'].includes(status))return json({error:'Invalid conversation status.'},400,headers);await env.DB.prepare("UPDATE support_threads SET status=?,updated_at=? WHERE id=?").bind(status,now,id).run();return json({success:true,status},200,headers);}
  }

  if(url.pathname==="/api/email/contacts/sync"&&request.method==="POST"){
   const user=await currentUser(request,env);if(!user)return json({error:"Please sign in."},401,headers);
   await ensureSchemaOnce(env,"ensureEmailEngineTables",()=>ensureEmailEngineTables(env));const b=await request.json().catch(()=>({}));
   const email=String(user.email||"").trim().toLowerCase();if(!email||!email.includes("@"))return json({error:"A verified account email is required."},400,headers);
   const consent=b.marketing_consent===true,now=new Date().toISOString();
   await env.DB.prepare("INSERT INTO email_contacts (email,user_uid,country,preferred_language,preferred_currency,is_registered,marketing_consent,consent_at,consent_source,updated_at) VALUES (?,?,?,?,?,1,?,?,?,?) ON CONFLICT(email) DO UPDATE SET user_uid=excluded.user_uid,country=excluded.country,preferred_language=excluded.preferred_language,preferred_currency=excluded.preferred_currency,is_registered=1,marketing_consent=excluded.marketing_consent,consent_at=CASE WHEN excluded.marketing_consent=1 THEN COALESCE(email_contacts.consent_at,excluded.consent_at) ELSE NULL END,consent_source=CASE WHEN excluded.marketing_consent=1 THEN excluded.consent_source ELSE '' END,updated_at=excluded.updated_at")
    .bind(email,user.uid,clean(b.country,100),clean(b.preferred_language,12)||"en",clean(b.preferred_currency,3).toUpperCase()||"USD",consent?1:0,consent?now:null,consent?clean(b.consent_source,40):"",now).run();
   return json({success:true,registered:true,marketing_consent:consent},200,headers);
  }

  if(url.pathname==="/api/owner/email/registered-sync"&&request.method==="POST"){
   const user=await currentUser(request,env);if(!user)return json({error:"Please sign in."},401,headers);if((await userRole(user,env))!=="owner")return json({error:"Only the platform owner can reconcile existing registered accounts."},403,headers);await ensureSchemaOnce(env,"ensureEmailEngineTables",()=>ensureEmailEngineTables(env));const b=await request.json().catch(()=>({})),items=Array.isArray(b.contacts)?b.contacts.slice(0,500):[],source=clean(b.source,160);if(!source||!items.length)return json({error:"Provide the source and at least one registered account email."},400,headers);let imported=0,invalid=0;const now=new Date().toISOString();for(const item of items){const email=String(typeof item==="string"?item:item?.email||"").trim().toLowerCase();if(!email.includes("@")||!email.includes(".")||email.includes(" ")){invalid++;continue;}const result=await env.DB.prepare("INSERT INTO email_contacts (email,user_uid,country,preferred_language,preferred_currency,is_registered,marketing_consent,consent_at,consent_source,updated_at) VALUES (?,NULL,'','en','USD',1,0,NULL,'existing-account-reconciliation',?) ON CONFLICT(email) DO UPDATE SET is_registered=1,updated_at=excluded.updated_at").bind(email,now).run();if(result.meta?.changes>0)imported++;}if(b.confirmed_complete===true&&invalid>0)return json({error:"The final batch contains invalid addresses. Correct them before confirming the full registered-account export."},400,headers);if(b.confirmed_complete===true){await env.DB.prepare("INSERT INTO email_engine_settings (setting_key,setting_value,updated_at) VALUES ('registered_sync_complete','true',?) ON CONFLICT(setting_key) DO UPDATE SET setting_value='true',updated_at=excluded.updated_at").bind(now).run();}return json({success:true,imported,invalid_skipped:invalid,registered_user_sync_complete:await emailRegistryComplete(env),message:b.confirmed_complete===true?"Registered-account reconciliation completed.":"Addresses imported. Import all remaining batches before confirming the directory is complete."},200,headers);
  }
  if(url.pathname==="/api/admin/email/contacts/import"&&request.method==="POST"){
   const user=await currentUser(request,env);if(!user)return json({error:"Please sign in."},401,headers);if(!await isAdmin(user,env))return json({error:"Administrator access required."},403,headers);
   await ensureSchemaOnce(env,"ensureEmailEngineTables",()=>ensureEmailEngineTables(env));const b=await request.json().catch(()=>({})),contacts=Array.isArray(b.contacts)?b.contacts.slice(0,100):[];
   if(b.confirmed_permission!==true||!clean(b.source,160)||!contacts.length)return json({error:"Confirm permission to contact every person and provide the source of consent."},400,headers);
   let imported=0,registered=0,suppressed=0,invalid=0,duplicates=0;const now=new Date().toISOString();
   for(const item of contacts){
    const email=clean(item?.email,254).toLowerCase(),country=clean(item?.country,100),language=clean(item?.language,12)||"en";
    if(!email.includes("@")||!email.includes(".")||email.includes(" ")){invalid++;continue;}
    const existing=await env.DB.prepare("SELECT is_registered FROM email_contacts WHERE email=?").bind(email).first();
    if(existing?.is_registered===1){registered++;continue;}
    const blocked=await env.DB.prepare("SELECT email FROM email_suppressions WHERE email=?").bind(email).first();
    if(blocked){suppressed++;continue;}
    const result=await env.DB.prepare("INSERT OR IGNORE INTO email_contacts (email,user_uid,country,preferred_language,preferred_currency,is_registered,marketing_consent,consent_at,consent_source,updated_at) VALUES (?,NULL,?,?, 'USD',0,1,?,?,?)").bind(email,country,language,now,clean(b.source,160),now).run();
    if(result.meta?.changes>0)imported++;else duplicates++;
   }
   return json({success:true,imported,registered_skipped:registered,suppressed_skipped:suppressed,invalid_skipped:invalid,duplicates_skipped:duplicates,message:"Only contacts with documented permission were imported. Registered accounts and suppressed addresses were excluded."},200,headers);
  }
  if(url.pathname==="/api/admin/email/overview"&&request.method==="GET"){
   const user=await currentUser(request,env);if(!user)return json({error:"Please sign in."},401,headers);if(!await isAdmin(user,env))return json({error:"Administrator access required."},403,headers);
   await ensureSchemaOnce(env,"ensureEmailEngineTables",()=>ensureEmailEngineTables(env));const [registered,optedIn,suppressed,campaigns]=await Promise.all([
    env.DB.prepare("SELECT COUNT(*) AS total FROM email_contacts WHERE is_registered=1").first(),
    env.DB.prepare("SELECT COUNT(*) AS total FROM email_contacts WHERE is_registered=1 AND marketing_consent=1").first(),
    env.DB.prepare("SELECT COUNT(*) AS total FROM email_suppressions").first(),
    env.DB.prepare("SELECT COUNT(*) AS total FROM email_campaigns").first()
   ]);
   const prospects=await env.DB.prepare("SELECT COUNT(*) AS total FROM email_contacts WHERE is_registered=0 AND marketing_consent=1").first();const readiness=await emailSendingReady(env);return json({registered_users:registered?.total||0,registered_marketing_opt_in:optedIn?.total||0,consented_prospects:prospects?.total||0,suppressed_emails:suppressed?.total||0,draft_campaigns:campaigns?.total||0,registered_user_sync_complete:await emailRegistryComplete(env),live_sending_enabled:readiness.ready,sending_block_reason:readiness.reason||"",sender_domain:readiness.domain||""},200,headers);
  }
  if(url.pathname==="/api/admin/email/campaigns"&&request.method==="GET"){
   const user=await currentUser(request,env);if(!user)return json({error:"Please sign in."},401,headers);if(!await isAdmin(user,env))return json({error:"Administrator access required."},403,headers);
   await ensureSchemaOnce(env,"ensureEmailEngineTables",()=>ensureEmailEngineTables(env));const rows=await env.DB.prepare("SELECT c.id,c.name,c.audience,c.subject,c.country,c.language,c.status,c.scheduled_at,c.sent_at,c.sent_count,c.failed_count,c.created_at,c.updated_at,(SELECT COUNT(*) FROM email_campaign_recipients r WHERE r.campaign_id=c.id) AS recipient_count FROM email_campaigns c ORDER BY c.created_at DESC LIMIT 50").all();return json({campaigns:rows.results||[]},200,headers);
  }
  if(url.pathname==="/api/admin/email/campaigns"&&request.method==="POST"){
   const user=await currentUser(request,env);if(!user)return json({error:"Please sign in."},401,headers);if(!await isAdmin(user,env))return json({error:"Administrator access required."},403,headers);
   await ensureSchemaOnce(env,"ensureEmailEngineTables",()=>ensureEmailEngineTables(env));const b=await request.json().catch(()=>({})),name=clean(b.name,100),audience=clean(b.audience,30),subject=clean(b.subject,180),body=clean(b.body,8000),country=clean(b.country,100),language=clean(b.language,12);
   if(!name||!subject||!body||!["prospects","registered_users"].includes(audience))return json({error:"Enter a campaign name, subject, message and valid audience."},400,headers);
   if(audience==="registered_users"&&b.confirmed_opt_in_only!==true)return json({error:"Registered-user campaigns must explicitly target opted-in members only."},400,headers);
   const id=crypto.randomUUID(),now=new Date().toISOString();await env.DB.prepare("INSERT INTO email_campaigns (id,name,audience,subject,body,country,language,status,created_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,'draft',?,?,?)").bind(id,name,audience,subject,body,country,language,user.uid,now,now).run();
   return json({success:true,id,status:"draft",message:"Campaign saved as a draft. No email has been sent."},201,headers);
  }
  if(url.pathname==="/api/admin/email/campaigns/"&&request.method==="GET"){
   const user=await currentUser(request,env);if(!user)return json({error:"Please sign in."},401,headers);if(!await isAdmin(user,env))return json({error:"Administrator access required."},403,headers);return json({error:"Campaign ID required."},400,headers);
  }
  if(url.pathname.startsWith("/api/admin/email/campaigns/")&&url.pathname.endsWith("/approve")&&request.method==="POST"){
   const user=await currentUser(request,env);if(!user)return json({error:"Please sign in."},401,headers);if(!await isAdmin(user,env))return json({error:"Administrator access required."},403,headers);await ensureSchemaOnce(env,"ensureEmailEngineTables",()=>ensureEmailEngineTables(env));const id=decodeURIComponent(url.pathname.split("/").slice(-2,-1)[0]||"");const campaign=await env.DB.prepare("SELECT id,status,audience FROM email_campaigns WHERE id=?").bind(id).first();if(!campaign)return json({error:"Campaign not found."},404,headers);if(campaign.status!=="draft")return json({error:"Only draft campaigns can be approved."},409,headers);const ready=await emailSendingReady(env);if(!ready.ready)return json({error:ready.reason},409,headers);if(campaign.audience==="prospects"&&!(await emailRegistryComplete(env)))return json({error:"Prospect sending remains locked until the existing registered-user directory has been fully reconciled."},409,headers);const now=new Date().toISOString();await env.DB.prepare("UPDATE email_campaigns SET status='approved',approved_by=?,approved_at=?,updated_at=? WHERE id=?").bind(user.uid,now,now,id).run();return json({success:true,status:"approved",message:"Campaign approved. It has not been sent yet."},200,headers);
  }
  if(url.pathname.startsWith("/api/admin/email/campaigns/")&&url.pathname.endsWith("/schedule")&&request.method==="POST"){
   const user=await currentUser(request,env);if(!user)return json({error:"Please sign in."},401,headers);if(!await isAdmin(user,env))return json({error:"Administrator access required."},403,headers);await ensureSchemaOnce(env,"ensureEmailEngineTables",()=>ensureEmailEngineTables(env));const id=decodeURIComponent(url.pathname.split("/").slice(-2,-1)[0]||"");const b=await request.json().catch(()=>({}));const when=new Date(b.scheduled_at||"");if(!Number.isFinite(when.getTime())||when.getTime()<Date.now()+60000)return json({error:"Choose a future send time at least one minute from now."},400,headers);const campaign=await env.DB.prepare("SELECT id,status,audience FROM email_campaigns WHERE id=?").bind(id).first();if(!campaign)return json({error:"Campaign not found."},404,headers);if(campaign.status!=="approved")return json({error:"Approve the campaign before scheduling it."},409,headers);const ready=await emailSendingReady(env);if(!ready.ready)return json({error:ready.reason},409,headers);if(campaign.audience==="prospects"&&!(await emailRegistryComplete(env)))return json({error:"Prospect sending is locked until registered-user sync is complete."},409,headers);const where=campaign.audience==="registered_users"?"is_registered=1":"is_registered=0";const values=[id,new Date().toISOString()];let filter="";if(campaign.country){filter+=" AND lower(country)=lower(?)";values.push(campaign.country);}if(campaign.language){filter+=" AND preferred_language=?";values.push(campaign.language);}await env.DB.prepare("INSERT OR IGNORE INTO email_campaign_recipients (campaign_id,email,status,updated_at) SELECT ?,c.email,'pending',? FROM email_contacts c WHERE c.marketing_consent=1 AND "+where+" AND NOT EXISTS (SELECT 1 FROM email_suppressions s WHERE s.email=c.email)"+filter).bind(...values).run();const count=await env.DB.prepare("SELECT COUNT(*) AS total FROM email_campaign_recipients WHERE campaign_id=?").bind(id).first();if(!(count?.total))return json({error:"No eligible, consented recipients were found for this campaign."},409,headers);await env.DB.prepare("UPDATE email_campaigns SET scheduled_at=?,status='queued',updated_at=? WHERE id=?").bind(when.toISOString(),new Date().toISOString(),id).run();return json({success:true,status:"queued",scheduled_at:when.toISOString()},200,headers);
  }
  if(url.pathname.startsWith("/api/admin/email/campaigns/")&&url.pathname.endsWith("/send")&&request.method==="POST"){
   const user=await currentUser(request,env);if(!user)return json({error:"Please sign in."},401,headers);if(!await isAdmin(user,env))return json({error:"Administrator access required."},403,headers);await ensureSchemaOnce(env,"ensureEmailEngineTables",()=>ensureEmailEngineTables(env));const id=decodeURIComponent(url.pathname.split("/").slice(-2,-1)[0]||"");const campaign=await env.DB.prepare("SELECT * FROM email_campaigns WHERE id=?").bind(id).first();if(!campaign)return json({error:"Campaign not found."},404,headers);if(campaign.status!=="approved")return json({error:"Approve this campaign before sending."},409,headers);const ready=await emailSendingReady(env);if(!ready.ready)return json({error:ready.reason},409,headers);if(campaign.audience==="prospects"&&!(await emailRegistryComplete(env)))return json({error:"Prospect sending remains locked until all existing registered users are reconciled."},409,headers);const where=campaign.audience==="registered_users"?"is_registered=1":"is_registered=0";const args=[campaign.id];let filter="";if(campaign.country){filter+=" AND lower(country)=lower(?)";args.push(campaign.country);}if(campaign.language){filter+=" AND preferred_language=?";args.push(campaign.language);}const inserted=await env.DB.prepare("INSERT OR IGNORE INTO email_campaign_recipients (campaign_id,email,status,updated_at) SELECT ?,c.email,'pending',? FROM email_contacts c WHERE c.marketing_consent=1 AND "+where+" AND NOT EXISTS (SELECT 1 FROM email_suppressions s WHERE s.email=c.email)"+filter).bind(campaign.id,new Date().toISOString(),...args.slice(1)).run();const total=await env.DB.prepare("SELECT COUNT(*) AS total FROM email_campaign_recipients WHERE campaign_id=?").bind(id).first();if(!(total?.total))return json({error:"No eligible, consented recipients were found for this campaign."},409,headers);await env.DB.prepare("UPDATE email_campaigns SET status='queued',scheduled_at=NULL,updated_at=? WHERE id=?").bind(new Date().toISOString(),id).run();await processEmailCampaignBatch(env,id,25);return json({success:true,status:"queued",recipients:total.total,queued:inserted.meta?.changes||0,message:"Campaign queued. The Worker will send in small batches and recheck consent and suppression before each delivery."},202,headers);
  }
  if(url.pathname==="/api/email/unsubscribe"&&request.method==="POST"){
   const raw=await request.text();let token=url.searchParams.get("token")||"";try{const b=JSON.parse(raw);token=b.token||token;}catch{const form=new URLSearchParams(raw);token=form.get("token")||token;}const email=await verifyUnsubscribeToken(token,env);if(!email)return json({error:"This unsubscribe link is invalid or expired."},400,headers);await ensureSchemaOnce(env,"ensureEmailEngineTables",()=>ensureEmailEngineTables(env));const now=new Date().toISOString();await env.DB.prepare("INSERT INTO email_suppressions (email,reason,created_at) VALUES (?,'unsubscribe',?) ON CONFLICT(email) DO UPDATE SET reason='unsubscribe',created_at=excluded.created_at").bind(email,now).run();await env.DB.prepare("UPDATE email_contacts SET marketing_consent=0,updated_at=? WHERE email=?").bind(now,email).run();await env.DB.prepare("UPDATE email_campaign_recipients SET status='suppressed',last_error='Unsubscribed',updated_at=? WHERE email=? AND status='pending'").bind(now,email).run();return json({success:true,message:"You have been unsubscribed from Civellara marketing emails."},200,headers);
  }
  if(url.pathname==="/api/webhooks/resend"&&request.method==="POST"){
   if(!env.RESEND_WEBHOOK_SECRET)return json({error:"Webhook verification is not configured."},503,headers);const raw=await request.text(),id=request.headers.get("svix-id")||"",timestamp=request.headers.get("svix-timestamp")||"",signature=request.headers.get("svix-signature")||"";if(!id||!timestamp||!signature||Math.abs(Date.now()/1000-Number(timestamp))>300)return json({error:"Invalid webhook signature headers."},401,headers);try{const secret=atob(env.RESEND_WEBHOOK_SECRET.replace(/^whsec_/,""));const key=await crypto.subtle.importKey("raw",Uint8Array.from(secret,c=>c.charCodeAt(0)),{name:"HMAC",hash:"SHA-256"},false,["verify"]);const signed=new TextEncoder().encode(id+"."+timestamp+"."+raw);let valid=false;for(const part of signature.split(" ")){const [version,value]=part.split(",");if(version!=="v1"||!value)continue;try{if(await crypto.subtle.verify("HMAC",key,Uint8Array.from(atob(value),c=>c.charCodeAt(0)),signed)){valid=true;break;}}catch{}}if(!valid)return json({error:"Webhook signature verification failed."},401,headers);}catch{return json({error:"Webhook verification failed."},401,headers);}let event;try{event=JSON.parse(raw);}catch{return json({error:"Invalid webhook payload."},400,headers);}const messageId=clean(event.data?.email_id||event.data?.id,160),type=clean(event.type,60);if(messageId){await ensureSchemaOnce(env,"ensureEmailEngineTables",()=>ensureEmailEngineTables(env));const recipient=await env.DB.prepare("SELECT campaign_id,email FROM email_campaign_recipients WHERE provider_message_id=?").bind(messageId).first();if(recipient){await env.DB.prepare("INSERT INTO email_delivery_events (id,provider_message_id,event_type,email,campaign_id,payload_json,created_at) VALUES (?,?,?,?,?,?,?)").bind(crypto.randomUUID(),messageId,type,recipient.email,recipient.campaign_id,JSON.stringify(event).slice(0,12000),new Date().toISOString()).run();if(type==="email.delivered")await env.DB.prepare("UPDATE email_campaign_recipients SET status='delivered',updated_at=? WHERE provider_message_id=?").bind(new Date().toISOString(),messageId).run();if(type==="email.bounced"||type==="email.complained"){await env.DB.prepare("INSERT OR IGNORE INTO email_suppressions (email,reason,created_at) VALUES (?,?,?)").bind(recipient.email,type,new Date().toISOString()).run();await env.DB.prepare("UPDATE email_contacts SET marketing_consent=0,updated_at=? WHERE email=?").bind(new Date().toISOString(),recipient.email).run();}}}return json({received:true},200,headers);
  }

  if(url.pathname==="/api/translate-ui"&&request.method==="POST"){
   if(!origin||!allowed.includes(origin))return json({error:"Origin not allowed."},403,headers);
   const b=await request.json().catch(()=>({})),target=clean(b.target_language,12);
   const languages={"en":"English","zh-CN":"Simplified Chinese","hi":"Hindi","fr":"French","es":"Spanish","ar":"Arabic","pt":"Portuguese","de":"German","sw":"Swahili"};
   const strings=Array.isArray(b.strings)?b.strings.slice(0,30).map(x=>clean(x,650)):[];
   if(!languages[target]||!strings.length||strings.some(x=>!x)||strings.join("").length>12000)return json({error:"Provide up to 30 text strings and a supported language."},400,headers);
   if(target==="en")return json({translations:strings,machine_translated:false},200,headers);
   if(!env.DB||!env.GEMINI_API_KEY)return json({error:"Translation service is not configured."},503,headers);
   await ensureSchemaOnce(env,"ensureEmailEngineTables",()=>ensureEmailEngineTables(env));
   const translations=new Array(strings.length),pending=[];
   await Promise.all(strings.map(async(original,index)=>{
    const cacheKey=await sha256hex("ui|"+target+"|"+original);
    const cached=await env.DB.prepare("SELECT translated_text FROM translation_cache WHERE cache_key=?").bind(cacheKey).first();
    if(cached)translations[index]=cached.translated_text;else pending.push({index,original,cacheKey});
   }));
   if(pending.length){
    const ip=request.headers.get("CF-Connecting-IP")||"unknown",ipHash=await sha256hex(ip),windowStart=Math.floor(Date.now()/600000)*600;
    await ensureSchemaOnce(env,"ensurePublicTranslationLimits",()=>Promise.all([
     env.DB.prepare("CREATE TABLE IF NOT EXISTS translation_public_limits (ip_hash TEXT NOT NULL, window_start INTEGER NOT NULL, request_count INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(ip_hash,window_start))").run(),
     env.DB.prepare("CREATE TABLE IF NOT EXISTS translation_daily_limits (day TEXT PRIMARY KEY, request_count INTEGER NOT NULL DEFAULT 0)").run()
    ]));
    if(windowStart%3600===0)await env.DB.prepare("DELETE FROM translation_public_limits WHERE window_start<?").bind(windowStart-604800).run();
    await env.DB.prepare("INSERT INTO translation_public_limits (ip_hash,window_start,request_count) VALUES (?,?,1) ON CONFLICT(ip_hash,window_start) DO UPDATE SET request_count=request_count+1").bind(ipHash,windowStart).run();
    const quota=await env.DB.prepare("SELECT request_count FROM translation_public_limits WHERE ip_hash=? AND window_start=?").bind(ipHash,windowStart).first();
    if(Number(quota?.request_count||0)>20)return json({error:"New translation limit reached. Previously cached translations remain available."},429,headers);
    const day=new Date().toISOString().slice(0,10);
    await env.DB.prepare("INSERT INTO translation_daily_limits (day,request_count) VALUES (?,1) ON CONFLICT(day) DO UPDATE SET request_count=request_count+1").bind(day).run();
    const daily=await env.DB.prepare("SELECT request_count FROM translation_daily_limits WHERE day=?").bind(day).first();
    const dailyLimit=Math.max(1,Math.min(10000,Number(env.TRANSLATION_DAILY_REQUEST_LIMIT)||1000));
    if(Number(daily?.request_count||0)>dailyLimit)return json({error:"Civellara's daily new-translation budget has been reached. Cached translations are still available."},429,headers);
    const input=pending.map((item,i)=>({id:i,text:item.original}));
    const prompt="Translate each text item into "+languages[target]+". Return ONLY a valid JSON array of objects with exactly id and text fields. Keep brand names, personal names, URLs, email addresses, phone numbers, numbers, prices, currencies, measurements, dates, legal wording and reference codes unchanged. Do not add facts, omit meaning, or combine items. Preserve short UI labels naturally. Input JSON: "+JSON.stringify(input);
    const response=await fetch("https://generativelanguage.googleapis.com/v1beta/models/"+encodeURIComponent(env.GEMINI_MODEL||DEFAULT_MODEL)+":generateContent",{method:"POST",headers:{"Content-Type":"application/json","x-goog-api-key":env.GEMINI_API_KEY},body:JSON.stringify({contents:[{role:"user",parts:[{text:prompt}]}],generationConfig:{temperature:0.1,maxOutputTokens:5000,responseMimeType:"application/json"}})});
    const payload=await response.json().catch(()=>({}));
    if(!response.ok)return json({error:"Translation service is temporarily unavailable."},502,headers);
    let parsed;try{const raw=(payload.candidates?.[0]?.content?.parts||[]).map(x=>x.text||"").join("").trim();parsed=JSON.parse(raw.replace(/^```(?:json)?\s*/i,"").replace(/\s*```$/,""));}catch{return json({error:"Translation service returned an invalid response."},502,headers);}
    if(!Array.isArray(parsed))return json({error:"Translation service returned an invalid response."},502,headers);
    await Promise.all(pending.map(async(item,i)=>{
     const found=parsed.find(x=>Number(x.id)===i),translated=typeof found?.text==="string"&&found.text.trim()?found.text.trim():item.original;
     translations[item.index]=translated;
     if(translated!==item.original)await env.DB.prepare("INSERT OR REPLACE INTO translation_cache (cache_key,source_language,target_language,original_text,translated_text,created_at) VALUES (?,?,?,?,?,?)").bind(item.cacheKey,"auto",target,item.original,translated,new Date().toISOString()).run();
    }));
   }
   return json({translations,machine_translated:true,target_language:target,from_cache:pending.length===0,notice:"Machine translation. Review important legal, financial and property details against the original."},200,headers);
  }

  if(url.pathname==="/api/translate"&&request.method==="POST"){
   const user=await currentUser(request,env);if(!user)return json({error:"Please sign in to translate listing content."},401,headers);
   const b=await request.json().catch(()=>({})),original=clean(b.text,6000),target=clean(b.target_language,12),source=clean(b.source_language,12)||"auto";
   const languages={"en":"English","zh-CN":"Simplified Chinese","hi":"Hindi","fr":"French","es":"Spanish","ar":"Arabic","pt":"Portuguese","de":"German","sw":"Swahili"};
   if(!original||!languages[target])return json({error:"Provide text and a supported target language."},400,headers);
   if(target===source)return json({original,translated:original,source_language:source,target_language:target,machine_translated:false},200,headers);
   await ensureSchemaOnce(env,"ensureEmailEngineTables",()=>ensureEmailEngineTables(env));const cacheKey=await sha256hex(source+"|"+target+"|"+original),cached=await env.DB.prepare("SELECT translated_text FROM translation_cache WHERE cache_key=?").bind(cacheKey).first();
   if(cached)return json({original,translated:cached.translated_text,source_language:source,target_language:target,machine_translated:true,from_cache:true,notice:"Machine translation. Review important legal, financial and property details against the original."},200,headers);
   if(!env.GEMINI_API_KEY)return json({error:"Translation service is not configured."},503,headers);
   const prompt="Translate the following listing text into "+languages[target]+". Preserve all names, addresses, numbers, prices, currencies, measurements, dates, URLs, reference codes and legal terms exactly. Do not add facts or summarize. Return only the translation. Text:\\n"+original;
   const response=await fetch("https://generativelanguage.googleapis.com/v1beta/models/"+encodeURIComponent(env.GEMINI_MODEL||DEFAULT_MODEL)+":generateContent",{method:"POST",headers:{"Content-Type":"application/json","x-goog-api-key":env.GEMINI_API_KEY},body:JSON.stringify({contents:[{role:"user",parts:[{text:prompt}]}],generationConfig:{temperature:0.1,maxOutputTokens:1800}})});
   const payload=await response.json().catch(()=>({}));if(!response.ok)return json({error:"Translation service is temporarily unavailable."},502,headers);
   const translated=(payload.candidates?.[0]?.content?.parts||[]).map(x=>x.text||"").join("").trim();if(!translated)return json({error:"No translation was returned."},502,headers);
   await env.DB.prepare("INSERT OR REPLACE INTO translation_cache (cache_key,source_language,target_language,original_text,translated_text,created_at) VALUES (?,?,?,?,?,?)").bind(cacheKey,source,target,original,translated,new Date().toISOString()).run();
   return json({original,translated,source_language:source,target_language:target,machine_translated:true,from_cache:false,notice:"Machine translation. Review important legal, financial and property details against the original."},200,headers);
  }
  if(url.pathname==="/api/generate"&&request.method==="POST"){const user=await currentUser(request,env);if(!user)return json({error:"Please sign in to use listing generation."},401,headers);const b=await request.json(),prompt=clean(b.prompt,12000);if(!prompt)return json({error:"Please provide property information."},400,headers);return json({result:await listingCopy(env,prompt)},200,headers);}
  return json({error:"Not found."},404,headers);
 }catch(e){console.error("Civellara API error",e);return json({error:e.message||"The request could not be completed."},500,headers);}
}};
