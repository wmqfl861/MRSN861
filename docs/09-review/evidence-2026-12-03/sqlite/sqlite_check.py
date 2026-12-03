"""Check the SQL text used by internal/enrollment/sqlite_store.go on a real SQLite engine."""
import sqlite3

db = sqlite3.connect(":memory:")
db.execute("""CREATE TABLE IF NOT EXISTS mrsn_enrollment_requests (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    token_hash BLOB NOT NULL CHECK(length(token_hash)=32),
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
)""")
db.execute("CREATE INDEX IF NOT EXISTS idx_mrsn_enrollment_status_expiry ON mrsn_enrollment_requests(status, expires_at)")
ins = "INSERT INTO mrsn_enrollment_requests(id,status,payload_json,token_hash,expires_at,created_at) VALUES(?,?,?,?,?,?)"
db.execute(ins, ("r1", "PENDING", "{}", bytes(32), "2026-12-03T12:00:00Z", "2026-12-03T11:50:00Z"))
print("insert ok")
try:
    db.execute(ins, ("r1", "PENDING", "{}", bytes(32), "x", "y"))
except sqlite3.IntegrityError as e:
    print("duplicate id ->", type(e).__name__, e)
try:
    db.execute(ins, ("r2", "PENDING", "{}", bytes(31), "x", "y"))
except sqlite3.IntegrityError as e:
    print("31-byte hash ->", type(e).__name__, e)
cas = "UPDATE mrsn_enrollment_requests SET status=?,payload_json=?,token_hash=?,expires_at=? WHERE id=? AND status=?"
print("CAS PENDING->APPROVED rows:", db.execute(cas, ("APPROVED", "{}", bytes(32), "2026-12-03T12:00:00Z", "r1", "PENDING")).rowcount)
print("CAS PENDING->APPROVED again rows:", db.execute(cas, ("APPROVED", "{}", bytes(32), "2026-12-03T12:00:00Z", "r1", "PENDING")).rowcount)
try:
    db.execute(ins, (None, "PENDING", "{}", bytes(32), "x", "y"))
    print("NULL id accepted:", db.execute("SELECT count(*) FROM mrsn_enrollment_requests WHERE id IS NULL").fetchone()[0], "row(s)")
except sqlite3.IntegrityError as e:
    print("NULL id ->", e)
db.execute(ins, ("a", "APPROVED", "{}", bytes(32), "2026-12-03T12:00:00Z", "c"))
db.execute(ins, ("b", "APPROVED", "{}", bytes(32), "2026-12-03T12:00:00.5Z", "c"))
print("ORDER BY expires_at:", [r[0] for r in db.execute("SELECT id FROM mrsn_enrollment_requests WHERE id IN ('a','b') ORDER BY expires_at")], "(chronological order would be ['a', 'b'])")
print("sqlite", sqlite3.sqlite_version)
