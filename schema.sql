-- Audit log: one row per tool call. Never stores returned data or tokens.
CREATE TABLE IF NOT EXISTS audit (
  id       INTEGER PRIMARY KEY AUTOINCREMENT,
  ts       TEXT    NOT NULL,  -- ISO 8601, UTC
  staff_id TEXT    NOT NULL,  -- Accelo staff ID of the person
  name     TEXT,              -- person's name in Accelo
  tool     TEXT    NOT NULL,  -- MCP tool called
  path     TEXT    NOT NULL,  -- Accelo API path read
  query    TEXT,              -- filters, search, fields, paging
  ok       INTEGER NOT NULL,  -- 1 success, 0 error
  ms       INTEGER NOT NULL   -- duration
);
CREATE INDEX IF NOT EXISTS audit_ts ON audit (ts);
CREATE INDEX IF NOT EXISTS audit_staff ON audit (staff_id, ts);
