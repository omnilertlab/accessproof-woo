-- AccessProof D1 schema (paid fulfillment).
-- Parent: create the database and bind it as DB, then apply this file:
--   wrangler d1 create accessproof
--   wrangler d1 execute accessproof --remote --file=schema.sql
-- License keys and evidence tokens are stored only as SHA-256 hashes.
--
-- Existing databases: the Worker also runs idempotent ALTER TABLE
-- migrations for the round-2 columns on first D1 use per isolate
-- (duplicate-column errors ignored) and degrades gracefully if they
-- are missing, so deploying the Worker before applying this file is
-- safe. Applying this file remains the canonical record. The ALTER
-- statements at the bottom are for manual application; each will
-- error harmlessly if the column already exists.

CREATE TABLE IF NOT EXISTS licenses (
  license_hash TEXT PRIMARY KEY,
  tier TEXT NOT NULL CHECK (tier IN ('store', 'agency')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  -- Polar identifiers captured at validation time. Raw keys are never
  -- stored, so weekly re-validation and cancellation webhooks match
  -- on these instead.
  polar_license_id TEXT,
  customer_id TEXT,
  customer_email TEXT,
  subscription_id TEXT,
  license_status TEXT,
  last_validated_at TEXT,
  deactivated_at TEXT,
  deactivation_reason TEXT
);

CREATE TABLE IF NOT EXISTS sites (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  license_hash TEXT NOT NULL REFERENCES licenses(license_hash),
  site_url TEXT NOT NULL,
  -- site_host is the activation identity: hostname (www. stripped, so
  -- www.example.com and example.com are one store) + optional path
  -- (subdir installs), lowercased. Unique per license.
  site_host TEXT NOT NULL,
  evidence_token_hash TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL,
  last_scan_at TEXT,
  active INTEGER NOT NULL DEFAULT 1,
  -- Customer drift-alert email captured at registration (optional).
  admin_email TEXT,
  -- Persisted drift state for the plugin admin notice
  -- (GET /api/site/status). Cleared by the next clean scan.
  drift_alert INTEGER NOT NULL DEFAULT 0,
  drift_message TEXT,
  drift_at TEXT,
  deactivated_at TEXT,
  deactivation_reason TEXT,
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
CREATE INDEX IF NOT EXISTS idx_licenses_customer ON licenses (customer_id, customer_email);

CREATE TABLE IF NOT EXISTS webhook_events (
  event_id TEXT PRIMARY KEY,
  received_at TEXT NOT NULL,
  type TEXT
);

-- D1-backed fixed-window rate counters (scan per IP hash + per target
-- host, license, register, scan-now, status, evidence). Atomic
-- INSERT .. ON CONFLICT increment; expired windows are deleted
-- opportunistically by /api/internal/rescan-all. 0 KV writes.
CREATE TABLE IF NOT EXISTS rate_counters (
  counter_key TEXT PRIMARY KEY,
  bucket TEXT NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  window_end INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rate_counters_window ON rate_counters (window_end);

-- Manual migration for pre-round-2 databases (Worker also attempts
-- these automatically; duplicate-column errors are expected/harmless):
-- ALTER TABLE licenses ADD COLUMN polar_license_id TEXT;
-- ALTER TABLE licenses ADD COLUMN customer_id TEXT;
-- ALTER TABLE licenses ADD COLUMN customer_email TEXT;
-- ALTER TABLE licenses ADD COLUMN subscription_id TEXT;
-- ALTER TABLE licenses ADD COLUMN license_status TEXT;
-- ALTER TABLE licenses ADD COLUMN last_validated_at TEXT;
-- ALTER TABLE licenses ADD COLUMN deactivated_at TEXT;
-- ALTER TABLE licenses ADD COLUMN deactivation_reason TEXT;
-- ALTER TABLE sites ADD COLUMN admin_email TEXT;
-- ALTER TABLE sites ADD COLUMN drift_alert INTEGER NOT NULL DEFAULT 0;
-- ALTER TABLE sites ADD COLUMN drift_message TEXT;
-- ALTER TABLE sites ADD COLUMN drift_at TEXT;
-- ALTER TABLE sites ADD COLUMN deactivated_at TEXT;
-- ALTER TABLE sites ADD COLUMN deactivation_reason TEXT;
