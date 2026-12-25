"""Append-only, hash-chained chain-of-custody log."""
import hashlib, json
from datetime import datetime, timezone

GENESIS = "0" * 64
FIELDS = ("seq", "ts", "actor", "actor_name", "action", "target_id", "detail", "prev_hash")

def now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

def entry_hash(entry):
    canon = json.dumps({k: entry[k] for k in FIELDS}, sort_keys=True,
                       separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canon.encode()).hexdigest()

def append(db, actor_name, action, target_id, detail=None, actor="examiner"):
    """Caller must hold a write transaction, so two writers cannot fork the chain."""
    last = db.execute("SELECT seq, hash FROM custody ORDER BY seq DESC LIMIT 1").fetchone()
    e = dict(seq=last[0] + 1 if last else 1, ts=now(), actor=actor, actor_name=actor_name,
             action=action, target_id=target_id, detail=detail or {},
             prev_hash=last[1] if last else GENESIS)
    db.execute("INSERT INTO custody VALUES (?,?,?,?,?,?,?,?,?)",
               [json.dumps(e[k]) if k == "detail" else e[k] for k in FIELDS] + [entry_hash(e)])

def check_chain(db):
    """Return (head_hash, first_problem or None)."""
    prev, expected = GENESIS, 1
    for row in db.execute("SELECT * FROM custody ORDER BY seq"):
        e = dict(zip(FIELDS + ("hash",), row))
        try:
            e["detail"] = json.loads(e["detail"])
        except ValueError:
            return prev, f"entry {expected}: unreadable detail"
        if e["seq"] != expected or e["prev_hash"] != prev or entry_hash(e) != e["hash"]:
            return prev, f"custody chain breaks at entry {expected}"
        prev, expected = e["hash"], expected + 1
    return prev, None
