-- Civellara Shops initial schema
-- Safe to run repeatedly: all tables and indexes use IF NOT EXISTS.
CREATE TABLE IF NOT EXISTS shops (
 id TEXT PRIMARY KEY, owner_uid TEXT NOT NULL, company_id TEXT, name TEXT NOT NULL, slug TEXT NOT NULL UNIQUE, description TEXT NOT NULL DEFAULT '', logo_url TEXT NOT NULL DEFAULT '', banner_url TEXT NOT NULL DEFAULT '', country TEXT NOT NULL DEFAULT '', currency TEXT NOT NULL DEFAULT 'USD', status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','active','suspended','rejected')), plan TEXT NOT NULL DEFAULT 'free' CHECK(plan IN ('free','standard','professional','business_plus')), commission_bps INTEGER NOT NULL DEFAULT 500 CHECK(commission_bps BETWEEN 0 AND 3000), created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_shops_owner ON shops(owner_uid,status);
CREATE INDEX IF NOT EXISTS idx_shops_status ON shops(status,created_at);
CREATE TABLE IF NOT EXISTS shop_products (
 id TEXT PRIMARY KEY, shop_id TEXT NOT NULL REFERENCES shops(id), title TEXT NOT NULL, slug TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', category TEXT NOT NULL DEFAULT 'General', price_minor INTEGER NOT NULL CHECK(price_minor>=0), currency TEXT NOT NULL DEFAULT 'USD', inventory_qty INTEGER NOT NULL DEFAULT 0 CHECK(inventory_qty>=0), image_url TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('draft','pending','active','rejected','archived')), created_at TEXT NOT NULL, updated_at TEXT NOT NULL, UNIQUE(shop_id,slug)
);
CREATE INDEX IF NOT EXISTS idx_shop_products_public ON shop_products(status,shop_id,created_at);
CREATE TABLE IF NOT EXISTS shop_orders (
 id TEXT PRIMARY KEY, buyer_uid TEXT NOT NULL, currency TEXT NOT NULL, subtotal_minor INTEGER NOT NULL, commission_minor INTEGER NOT NULL DEFAULT 0, total_minor INTEGER NOT NULL, payment_provider TEXT NOT NULL DEFAULT 'manual', payment_reference TEXT UNIQUE, payment_status TEXT NOT NULL DEFAULT 'pending' CHECK(payment_status IN ('pending','paid','failed','refunded','partially_refunded')), order_status TEXT NOT NULL DEFAULT 'pending' CHECK(order_status IN ('pending','processing','shipped','delivered','cancelled','disputed')), delivery_address_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_shop_orders_buyer ON shop_orders(buyer_uid,created_at);
CREATE TABLE IF NOT EXISTS shop_order_items (
 id TEXT PRIMARY KEY, order_id TEXT NOT NULL REFERENCES shop_orders(id), shop_id TEXT NOT NULL REFERENCES shops(id), product_id TEXT NOT NULL REFERENCES shop_products(id), seller_uid TEXT NOT NULL, title_snapshot TEXT NOT NULL, quantity INTEGER NOT NULL CHECK(quantity>0), unit_price_minor INTEGER NOT NULL, line_total_minor INTEGER NOT NULL, commission_minor INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_shop_order_items_shop ON shop_order_items(shop_id,order_id);
CREATE TABLE IF NOT EXISTS shop_commission_ledger (
 id TEXT PRIMARY KEY, order_id TEXT NOT NULL REFERENCES shop_orders(id), shop_id TEXT NOT NULL REFERENCES shops(id), seller_uid TEXT NOT NULL, currency TEXT NOT NULL, gross_minor INTEGER NOT NULL, commission_minor INTEGER NOT NULL, seller_net_minor INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','earned','reversed','paid_out')), created_at TEXT NOT NULL, UNIQUE(order_id,shop_id)
);
CREATE TABLE IF NOT EXISTS shop_subscriptions (
 id TEXT PRIMARY KEY, shop_id TEXT NOT NULL REFERENCES shops(id), plan TEXT NOT NULL CHECK(plan IN ('standard','professional','business_plus')), status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','active','past_due','cancelled')), provider TEXT NOT NULL DEFAULT 'paystack', provider_reference TEXT UNIQUE, starts_at TEXT, ends_at TEXT, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS shop_promotions (
 id TEXT PRIMARY KEY, shop_id TEXT NOT NULL REFERENCES shops(id), product_id TEXT REFERENCES shop_products(id), kind TEXT NOT NULL CHECK(kind IN ('featured_shop','featured_product','sponsored')), status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','active','expired','rejected')), starts_at TEXT, ends_at TEXT, price_minor INTEGER NOT NULL DEFAULT 0, currency TEXT NOT NULL DEFAULT 'USD', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS shop_delivery_options (
 id TEXT PRIMARY KEY, shop_id TEXT NOT NULL REFERENCES shops(id), name TEXT NOT NULL, country TEXT NOT NULL DEFAULT '', region TEXT NOT NULL DEFAULT '', fee_minor INTEGER NOT NULL DEFAULT 0, currency TEXT NOT NULL DEFAULT 'USD', estimated_days TEXT NOT NULL DEFAULT '', active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS shop_reviews (
 id TEXT PRIMARY KEY, shop_id TEXT NOT NULL REFERENCES shops(id), buyer_uid TEXT NOT NULL, order_id TEXT NOT NULL REFERENCES shop_orders(id), rating INTEGER NOT NULL CHECK(rating BETWEEN 1 AND 5), review TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','published','hidden')), created_at TEXT NOT NULL, UNIQUE(order_id,buyer_uid)
);