-- pg-guard-mcp demo database.
--
-- A small SaaS / e-commerce schema with deterministic synthetic data and a few deliberate
-- problems for the tools to find:
--
--   1. orders.customer_id is a foreign key with no index, and the workload below filters on it.
--   2. products has idx_products_sku_dup, a duplicate of the unique constraint's index.
--   3. orders.shipped_at has an index nothing ever uses.
--   4. audit_events has autovacuum disabled and a burst of updates/deletes: heavy dead tuples.
--   5. customers stores password_hash, ssn and api_key: blocked by the default guard policy,
--      and hidden from the read-only role with column-level grants.
--
-- Runs once, as the superuser, when the container's data volume is first created.

\set ON_ERROR_STOP on

SELECT setseed(0.42);

CREATE TABLE customers (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    email         text        NOT NULL UNIQUE,
    full_name     text        NOT NULL,
    country       char(2)     NOT NULL,
    plan          text        NOT NULL CHECK (plan IN ('free', 'pro', 'enterprise')),
    password_hash text        NOT NULL,
    ssn           text,
    api_key       text,
    created_at    timestamptz NOT NULL DEFAULT now()
);
COMMENT ON TABLE customers IS 'Accounts. password_hash, ssn and api_key are sensitive.';

CREATE TABLE products (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    sku         text        NOT NULL UNIQUE,
    name        text        NOT NULL,
    category    text        NOT NULL,
    price_cents integer     NOT NULL CHECK (price_cents > 0),
    stock       integer     NOT NULL DEFAULT 0,
    created_at  timestamptz NOT NULL DEFAULT now()
);
-- Pitfall 2: duplicates the index behind the UNIQUE (sku) constraint.
CREATE INDEX idx_products_sku_dup ON products (sku);

CREATE TABLE orders (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- Pitfall 1: no index on this foreign key.
    customer_id bigint      NOT NULL REFERENCES customers (id),
    status      text        NOT NULL CHECK (status IN ('pending', 'paid', 'shipped', 'refunded', 'cancelled')),
    total_cents bigint      NOT NULL,
    created_at  timestamptz NOT NULL,
    shipped_at  timestamptz
);
CREATE INDEX idx_orders_created_at ON orders (created_at);
-- Pitfall 3: never used by the workload.
CREATE INDEX idx_orders_shipped_at ON orders (shipped_at);

CREATE TABLE order_items (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    order_id         bigint  NOT NULL REFERENCES orders (id),
    product_id       bigint  NOT NULL REFERENCES products (id),
    quantity         integer NOT NULL CHECK (quantity > 0),
    unit_price_cents integer NOT NULL
);
CREATE INDEX idx_order_items_order_id ON order_items (order_id);
CREATE INDEX idx_order_items_product_id ON order_items (product_id);

-- Pitfall 4: autovacuum disabled, so dead tuples accumulate.
CREATE TABLE audit_events (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    customer_id bigint      REFERENCES customers (id),
    event_type  text        NOT NULL,
    payload     jsonb       NOT NULL DEFAULT '{}'::jsonb,
    created_at  timestamptz NOT NULL
) WITH (autovacuum_enabled = false, toast.autovacuum_enabled = false);
CREATE INDEX idx_audit_events_customer_id ON audit_events (customer_id);
CREATE INDEX idx_audit_events_created_at ON audit_events (created_at);

-- Data -----------------------------------------------------------------------------------

INSERT INTO customers (email, full_name, country, plan, password_hash, ssn, api_key, created_at)
SELECT
    'user' || g || '@example.com',
    (ARRAY['Ada', 'Grace', 'Linus', 'Margaret', 'Ken', 'Barbara', 'Dennis', 'Frances'])[1 + g % 8]
        || ' '
        || (ARRAY['Lovelace', 'Hopper', 'Torvalds', 'Hamilton', 'Thompson', 'Liskov', 'Ritchie', 'Allen'])[1 + (g / 8) % 8],
    (ARRAY['US', 'DE', 'GB', 'FR', 'IL', 'JP', 'BR', 'IN'])[1 + g % 8],
    CASE WHEN g % 20 = 0 THEN 'enterprise' WHEN g % 4 = 0 THEN 'pro' ELSE 'free' END,
    'demo$' || md5('password-' || g),
    '900-' || lpad((g % 100)::text, 2, '0') || '-' || lpad(g::text, 4, '0'),
    'demo_key_' || md5('key-' || g),
    now() - random() * interval '730 days'
FROM generate_series(1, 5000) AS g;

INSERT INTO products (sku, name, category, price_cents, stock, created_at)
SELECT
    'SKU-' || lpad(g::text, 5, '0'),
    (ARRAY['Widget', 'Gadget', 'Doohickey', 'Gizmo', 'Sprocket'])[1 + g % 5] || ' ' || g,
    (ARRAY['hardware', 'software', 'books', 'apparel', 'home'])[1 + (g / 5) % 5],
    500 + floor(random() * 49500)::int,
    floor(random() * 1000)::int,
    now() - random() * interval '1000 days'
FROM generate_series(1, 500) AS g;

INSERT INTO orders (customer_id, status, total_cents, created_at, shipped_at)
SELECT
    1 + floor(random() * 5000)::bigint,
    s.status,
    1000 + floor(random() * 200000)::bigint,
    s.created_at,
    CASE WHEN s.status IN ('shipped', 'refunded') THEN s.created_at + random() * interval '5 days' END
FROM (
    SELECT
        g,
        (ARRAY['pending', 'paid', 'paid', 'shipped', 'shipped', 'shipped', 'refunded', 'cancelled'])[1 + floor(random() * 8)::int] AS status,
        now() - random() * interval '720 days' AS created_at
    FROM generate_series(1, 25000) AS g
) AS s;

INSERT INTO order_items (order_id, product_id, quantity, unit_price_cents)
SELECT
    1 + floor(random() * 25000)::bigint,
    1 + floor(random() * 500)::bigint,
    1 + floor(random() * 4)::int,
    500 + floor(random() * 49500)::int
FROM generate_series(1, 60000) AS g;

INSERT INTO audit_events (customer_id, event_type, payload, created_at)
SELECT
    1 + floor(random() * 5000)::bigint,
    (ARRAY['login', 'logout', 'password_change', 'api_key_rotated', 'plan_changed'])[1 + g % 5],
    jsonb_build_object('ip', '10.0.' || (g % 256) || '.' || (g % 250), 'seq', g),
    now() - random() * interval '365 days'
FROM generate_series(1, 20000) AS g;

-- Pitfall 4: churn audit_events without vacuuming.
UPDATE audit_events SET payload = payload || '{"reviewed": true}' WHERE id % 2 = 0;
DELETE FROM audit_events WHERE id % 10 = 1;

-- Refresh planner statistics (ANALYZE does not remove dead tuples).
ANALYZE;

-- Simulated workload so pg_stat_user_tables / pg_stat_user_indexes have a story to tell ----

DO $$
BEGIN
    FOR i IN 1..60 LOOP
        -- Lookups by customer: sequential scans on orders because customer_id is not indexed.
        PERFORM count(*) FROM orders WHERE customer_id = i * 7;
        -- Primary-key and FK-indexed lookups: index scans.
        PERFORM email FROM customers WHERE id = i;
        PERFORM sum(quantity) FROM order_items WHERE order_id = i * 11;
        PERFORM name FROM products WHERE sku = 'SKU-' || lpad(i::text, 5, '0');
    END LOOP;
    FOR i IN 1..10 LOOP
        PERFORM count(*) FROM orders WHERE created_at >= now() - (i || ' days')::interval;
    END LOOP;
END
$$;

-- Read-only role for the MCP server --------------------------------------------------------

CREATE ROLE guard_ro LOGIN PASSWORD 'guard_ro'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
ALTER ROLE guard_ro SET default_transaction_read_only = on;
ALTER ROLE guard_ro SET statement_timeout = '15s';

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE shop TO guard_ro;
GRANT USAGE ON SCHEMA public TO guard_ro;
GRANT SELECT ON products, orders, order_items, audit_events TO guard_ro;
-- Column-level grant: the role cannot read the sensitive customer columns at all.
GRANT SELECT (id, email, full_name, country, plan, created_at) ON customers TO guard_ro;
