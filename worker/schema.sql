-- AccessProof D1 schema (paid fulfillment MVP).
-- Parent: create the database and bind it as DB, then apply this file:
--   wrangler d1 create accessproof
--   wrangler d1 execute accessproof --remote --file=schema.sql
-- License keys and evidence tokens are stored only as SHA-256 hashes.

CREATE TABLE IF NOT EXISTS licenses (
  license_hash TEXT PRIMARY KEY,
  tier TEXT NOT NULL CHECK (tier IN ('store', 'agency')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sites (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  license_hash TEXT NOT NULL REFERENCES licenses(license_hash),
  site_url TEXT NOT NULL,
  -- site_host is the activation identity: hostname + optional path
  -- (subdir installs), lowercased. Unique per license.
  site_host TEXT NOT NULL,
  evidence_token_hash TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL,
  last_scan_at TEXT,
  active INTEGER NOT NULL DEFAULT 1,
  UNIQUE (license_hash, site_host)
);

CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  site_id INTEGER NOT NULL REFERENCES sites(id),
  scanned_at TEXT NOT NULL,
  score INTEGER NOT NULL,
  coverage_percent INTEGER NOT NULL,
  final_url TEXT,
  findings_json TEXT NOT NULL,
  limitations_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scans_site_time ON scans (site_id, scanned_at DESC);
CREATE INDEX IF NOT EXISTS idx_sites_license ON sites (license_hash, active);

CREATE TABLE IF NOT EXISTS webhook_events (
  event_id TEXT PRIMARY KEY,
  received_at TEXT NOT NULL,
  type TEXT
);
