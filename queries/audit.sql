-- Gate 11 (SQL / SQLite): Queryable time-travel audit schema & diagnostics.

CREATE TABLE IF NOT EXISTS audit_events (
  seq       INTEGER PRIMARY KEY,
  event     TEXT NOT NULL,
  detail    TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  hash      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_event ON audit_events(event);

-- 1. Summary counts by gate outcome.
SELECT event, COUNT(*) AS total
FROM audit_events
GROUP BY event
ORDER BY total DESC;

-- 2. Find every blocked undeclared capability or rolled-back violation.
SELECT seq, event, detail, hash
FROM audit_events
WHERE event IN ('DENIED', 'ROLLED_BACK')
ORDER BY seq DESC;

-- 3. Verify chain adjacency in SQL (returns rows only if a seq/prev_hash link broke).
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
