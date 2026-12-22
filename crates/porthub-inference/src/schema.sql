PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS gateways(id TEXT PRIMARY KEY, owner TEXT NOT NULL, config TEXT NOT NULL, revision INTEGER NOT NULL DEFAULT 1);
CREATE INDEX IF NOT EXISTS by_owner ON gateways(owner);
CREATE TABLE IF NOT EXISTS gateway_slugs(
    gateway TEXT PRIMARY KEY REFERENCES gateways ON DELETE CASCADE,
    site TEXT NOT NULL, slug TEXT NOT NULL, UNIQUE(site,slug));
CREATE TABLE IF NOT EXISTS gateway_groups(
    id TEXT PRIMARY KEY, owner TEXT NOT NULL, name TEXT NOT NULL COLLATE NOCASE, UNIQUE(owner,name));
CREATE TABLE IF NOT EXISTS gateway_group_members(
    group_id TEXT REFERENCES gateway_groups ON DELETE CASCADE,
    gateway_id TEXT REFERENCES gateways ON DELETE CASCADE, PRIMARY KEY(group_id,gateway_id));
CREATE TABLE IF NOT EXISTS credentials(gateway TEXT REFERENCES gateways ON DELETE CASCADE, provider TEXT, sealed BLOB NOT NULL, PRIMARY KEY(gateway,provider));
CREATE TABLE IF NOT EXISTS keys(id TEXT PRIMARY KEY, gateway TEXT REFERENCES gateways ON DELETE CASCADE, name TEXT NOT NULL,
    digest TEXT UNIQUE NOT NULL, prefix TEXT NOT NULL, scope TEXT NOT NULL, expires INTEGER, revoked INTEGER);
CREATE TABLE IF NOT EXISTS client_secrets(key_id TEXT PRIMARY KEY REFERENCES keys ON DELETE CASCADE, sealed BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS usage(id TEXT PRIMARY KEY, gateway TEXT REFERENCES gateways ON DELETE CASCADE, stamp INTEGER NOT NULL,
    key_id TEXT, alias TEXT, provider TEXT, status INTEGER, ms INTEGER, ttft INTEGER, input INTEGER, output INTEGER, cached INTEGER,
    style TEXT, skills TEXT, injected_bytes INTEGER, reason TEXT, cost REAL);
CREATE INDEX IF NOT EXISTS usage_time ON usage(gateway,stamp);

CREATE TABLE IF NOT EXISTS initial_gateway(owner TEXT PRIMARY KEY);
