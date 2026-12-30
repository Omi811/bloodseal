-- Gate 11 (SQL / SQLite, Features #17 & #18): Audit schema, anomaly views & snapshot diff.

CREATE TABLE IF NOT EXISTS audit_events (
  seq       INTEGER PRIMARY KEY,
  event     TEXT NOT NULL,
  detail    TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  hash      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_event ON audit_events(event);

-- Summary view
CREATE VIEW IF NOT EXISTS v_summary AS
SELECT event, COUNT(*) AS total
FROM audit_events
GROUP BY event
ORDER BY total DESC;

-- Feature #17a: Denied streaks (flag clusters of blocked actions)
CREATE VIEW IF NOT EXISTS v_denied_streaks AS
SELECT seq, event, detail, hash
FROM audit_events
WHERE event IN ('DENIED', 'ROLLED_BACK')
ORDER BY seq;

-- Feature #17b: Capability escalation attempts
CREATE VIEW IF NOT EXISTS v_cap_escalations AS
SELECT seq, event, detail
FROM audit_events
WHERE detail LIKE '%shell.exec%'
   OR detail LIKE '%net.exfil%'
   OR detail LIKE '%fs.delete%'
   OR detail LIKE '%outside_sandbox%'
   OR detail LIKE '%undeclared_cap%';

-- Feature #17c: Duplicate webhook storms
CREATE VIEW IF NOT EXISTS v_dup_webhook_storms AS
SELECT seq, detail
FROM audit_events
WHERE event = 'NOOP_IDEMPOTENT'
ORDER BY seq;

-- Feature #18: Hash-chain adjacency verifier (returns rows ONLY if broken)
CREATE VIEW IF NOT EXISTS v_chain_breaks AS
WITH chained AS (
  SELECT
    seq,
    prev_hash,
    LAG(hash, 1, '0000000000000000000000000000000000000000000000000000000000000000')
      OVER (ORDER BY seq) AS expected_prev
  FROM audit_events
)
SELECT seq, prev_hash, expected_prev
FROM chained
WHERE prev_hash != expected_prev;

-- Feature #18: Example queries
SELECT * FROM v_summary;
SELECT * FROM v_cap_escalations;
SELECT * FROM v_chain_breaks;
