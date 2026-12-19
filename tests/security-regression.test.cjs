const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { spawnSync } = require('node:child_process');
const root = path.resolve(__dirname, '..');
const read = name => fs.readFileSync(path.join(root, name), 'utf8');

test('contact redaction masks common international phone and email formats', () => {
  const source = read('payment-worker-staging.js');
  const declaration = source.match(/function redactContactText\(value\)\{[\s\S]*?\n\}/);
  assert.ok(declaration, 'redaction function must exist');
  const context = {};
  vm.createContext(context);
  vm.runInContext(declaration[0] + ';this.redact=redactContactText;', context);
  for (const input of ['+234 816 360 9815', '0816-360-9815', '+1 (202) 555-0199', 'owner@example.com']) {
    assert.match(context.redact(input), /contact protected/i, input);
  }
});

test('public property detail never serializes seller contact fields', () => {
  const payment = read('payment-worker-staging.js');
  assert.ok(payment.includes('const {seller_phone,seller_email,...publicProperty}=row'));
  assert.ok(payment.includes('property:publicProperty'));
  assert.ok(!payment.includes('return json({property:row,images:imgs.results||[]}'));
  const marketplace = read('worker.js');
  assert.ok(marketplace.includes('const {seller_phone,seller_email,seller_uid,seller_authority_confirmed,contact_consent,...publicProperty}=row'));
  assert.ok(marketplace.includes('seller_uid,seller_authority_confirmed,contact_consent,...publicRow'));
  assert.ok(marketplace.includes('is_own_listing:!!viewerUid&&seller_uid===viewerUid'));
});

test('listing generation sanitizes prompt before Gemini and output before response', () => {
  for (const name of ['worker.js', 'payment-worker-staging.js']) {
    const source = read(name);
    assert.ok(source.includes('const safePrompt=redactContactText(prompt)'), name + ' prompt');
    assert.ok(source.includes('parts:[{text:safePrompt}]'), name + ' provider payload');
    assert.ok(source.includes('return redactContactText(out)'), name + ' response');
  }
});

test('AI search parser uses its query argument and does not reference undefined prompt', () => {
  for (const name of ['worker.js', 'payment-worker-staging.js']) {
    const source = read(name);
    const search = source.match(/async function aiSearch\(env,text\)\{[\s\S]*?\n\}/)?.[0];
    assert.ok(search, name + ' aiSearch');
    assert.ok(!search.includes('redactContactText(prompt)'), name + ' must not use undefined prompt');
    assert.ok(search.includes('redactContactText(text)'), name + ' query is sanitized');
    assert.ok(search.includes('parts:[{text:prompt}]'), name + ' uses assembled prompt');
  }
});

test('Gemini listing generation requires a verified signed-in user', () => {
  for (const name of ['worker.js', 'payment-worker-staging.js']) {
    const source = read(name);
    assert.ok(source.includes('Please sign in to use listing generation.'), name);
  }
});

test('all checked-in application JavaScript parses as modules', () => {
  for (const name of ['worker.js','payment-worker-staging.js','marketplace.js','script.js','payments-staging.js','payment-result-staging.js','email-engine.js','email-unsubscribe.js']) {
    const temp = path.join(require('node:os').tmpdir(), 'agentcopilot-check-' + name + '.mjs');
    fs.writeFileSync(temp, read(name));
    const result = spawnSync(process.execPath, ['--check', temp], { encoding: 'utf8' });
    fs.unlinkSync(temp);
    assert.equal(result.status, 0, name + ': ' + result.stderr);
  }
});


test('package manifest and lockfile dependency declarations are consistent', () => {
  const manifest = JSON.parse(read('package.json'));
  const lock = JSON.parse(read('package-lock.json'));
  assert.deepEqual(lock.packages[''].dependencies, manifest.dependencies);
  assert.equal(manifest.scripts.test, 'node --test tests/*.test.cjs');
  const result = spawnSync(process.execPath, ['--check', path.join(root, 'server.js')], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
});


test('legacy Render Gemini endpoint requires Firebase auth and limits quota use', () => {
  const server = read('server.js');
  assert.ok(server.includes("app.post('/api/generate', requireFirebaseUser, limitGeneration"));
  assert.ok(server.includes('crypto.verify(\'RSA-SHA256\''));
  assert.ok(server.includes('entry.count >= 20'));
  assert.ok(server.includes("https://civellara.github.io"));
  assert.ok(server.includes("replace(/^Bearer\\s+/i, '')"), 'Bearer header must be parsed correctly');
  assert.ok(server.includes('claims.email_verified !== true'), 'verified email is required');
  assert.ok(!server.includes(': true'));
});

test('email engine protects existing accounts and requires consent, suppression and verified sending readiness', () => {
  const worker = read('worker.js');
  const page = read('email-engine.html');
  const ui = read('email-engine.js');
  assert.ok(worker.includes('email_contacts'));
  assert.ok(worker.includes('marketing_consent=1'));
  assert.ok(worker.includes('email_suppressions'));
  assert.ok(worker.includes('REGISTERED_USER_SYNC_COMPLETE'));
  assert.ok(worker.includes('List-Unsubscribe'));
  assert.ok(worker.includes('email.bounced'));
  assert.ok(worker.includes('email.complained'));
  assert.ok(worker.includes('api.resend.com/emails'));
  assert.ok(worker.includes('processDueEmailCampaigns'));
  assert.ok(page.includes('email-engine.js'));
  assert.ok(ui.includes('data-approve'));
  assert.ok(ui.includes('data-send'));
  assert.ok(ui.includes('data-schedule'));
  assert.ok(read('admin.html').includes('email-engine.html'));
  assert.ok(read('wrangler.toml').includes('*/5 * * * *'));
});


test('referral rewards require server-side review and extend existing premium entitlement', () => {
  const worker = read('worker.js');
  assert.ok(worker.includes('CREATE TABLE IF NOT EXISTS referral_records'));
  assert.ok(worker.includes('CREATE TABLE IF NOT EXISTS referral_rewards'));
  assert.ok(worker.includes('Date.now()-Date.parse(referral.created_at)<7*86400000'));
  assert.ok(worker.includes('evidence.length<30||activityDays<2||activityTypes<2'));
  assert.ok(worker.includes('Math.floor(qualified/5)'));
  assert.ok(worker.includes('30*86400000'));
  assert.ok(worker.includes('expires_at=excluded.expires_at'));
  assert.ok(worker.includes('owner.user_uid===user.uid'));
  assert.ok(worker.includes('url.pathname==="/api/admin/referrals/review"'));
  const registration = read('register.html');
  assert.ok(registration.includes('/api/referrals/claim'));
  const dashboard = read('referrals.html');
  assert.ok(dashboard.includes('/api/admin/referrals'));
});
