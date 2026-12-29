const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const read = name => fs.readFileSync(path.join(__dirname, "..", name), "utf8");
const worker = read("shops-worker.js");
const shopsPage = read("shops.html");
const managerPage = read("shop-dashboard.html");
const managerScript = read("shop-dashboard.js");
const marketplace = read("shop-marketplace.html");
const adminScript = read("admin-shops.js");

test("dropshipping and existing shop JavaScript modules parse cleanly", () => {
  const { spawnSync } = require("node:child_process");
  const check = (source, label) => {
    const result = spawnSync(process.execPath, ["--input-type=module", "--check"], { input: source, encoding: "utf8" });
    assert.equal(result.status, 0, label + ": " + result.stderr);
  };
  for (const file of ["shops-worker.js", "shop-dashboard.js", "admin-shops.js"]) check(read(file), file);
  for (const [file, html] of [["shops.html", shopsPage], ["shop-marketplace.html", marketplace]]) {
    const blocks = [...html.matchAll(new RegExp('<script type="module">([\\s\\S]*?)<\\/script>', "g"))];
    assert.ok(blocks.length, file + " should contain a module script");
    blocks.forEach((match, index) => check(match[1], file + " inline module " + index));
  }
});

test("dropshipping schema is added without replacing existing shop product records", () => {
  assert.match(worker, /PRAGMA table_info\(shop_products\)/);
  assert.match(worker, /const columns=\[\["fulfillment_model","TEXT NOT NULL DEFAULT 'seller_stock'"/);
  assert.match(worker, /ALTER TABLE shop_products ADD COLUMN "\+name/);
  for (const column of ["fulfillment_model", "supplier_name", "supplier_product_url", "supplier_country", "supplier_lead_days", "supplier_notes"]) {
    assert.ok(worker.includes('"'+column+'"'), "migration includes "+column);
  }
  assert.match(worker, /DEFAULT 'seller_stock'/);
});

test("dropshipping submissions require verifiable supplier and delivery details", () => {
  assert.match(worker, /function validateFulfillment/);
  assert.match(worker, /\["seller_stock","dropshipping"\]/);
  assert.match(worker, /supplier product link, supplier country/);
  assert.match(worker, /leadDays<1\|\|leadDays>180/);
  assert.match(worker, /fulfillment\.error/);
});

test("supplier details are stored on create and update and edits return to review", () => {
  assert.match(worker, /INSERT INTO shop_products\([^)]*supplier_name[^)]*supplier_notes/);
  assert.match(worker, /UPDATE shop_products SET title=[^;]*supplier_name=[^;]*supplier_notes=[^;]*status='pending'/);
});

test("public product API exposes delivery metadata but not private supplier details", () => {
  const publicQuery = worker.match(/SELECT p\.id,p\.title,p\.slug,p\.description,p\.category,p\.price_minor,p\.currency,p\.inventory_qty,p\.image_url,p\.fulfillment_model,p\.supplier_country,p\.supplier_lead_days[^"]*FROM shop_products/);
  assert.ok(publicQuery, "public product query should include only safe dropshipping metadata");
  assert.doesNotMatch(publicQuery[0], /supplier_name|supplier_product_url|supplier_notes/);
});

test("shop application and Shop Manager can submit and edit dropshipping products", () => {
  for (const page of [shopsPage, managerPage]) {
    assert.match(page, /id="fulfillmentModel"/);
    assert.match(page, /id="supplierProductUrl"/);
    assert.match(page, /id="supplierCountry"/);
    assert.match(page, /id="supplierLeadDays"/);
  }
  assert.match(shopsPage, /fulfillment_model:el\("fulfillmentModel"\)\.value/);
  assert.match(managerScript, /fulfillment_model:\$\("fulfillmentModel"\)\.value/);
  assert.match(managerScript, /supplier_product_url:\$\("supplierProductUrl"\)\.value/);
  assert.match(managerScript, /toggleDropshipFields/);
});

test("buyers see dispatch country and estimated delivery, not private supplier records", () => {
  assert.match(marketplace, /Dropshipping · dispatches from/);
  assert.match(marketplace, /estimated/);
  assert.match(shopsPage, /Dropshipping · dispatches from/);
  assert.doesNotMatch(marketplace, /supplier_product_url|supplier_notes|supplier_name/);
});

test("admin review queue receives private supplier evidence for moderation", () => {
  assert.match(worker, /SELECT p\.\*,s\.name AS shop_name FROM shop_products/);
  assert.match(adminScript, /Review supplier product page/);
  assert.match(adminScript, /Private supplier notes/);
});

test("existing buyer inquiry flow remains available for dropshipping orders", () => {
  assert.match(shopsPage, /delivery_location/);
  assert.match(shopsPage, /quantity/);
  assert.match(managerScript, /loadInquiries/);
  assert.match(managerPage, /Buyer inquiries/);
});
