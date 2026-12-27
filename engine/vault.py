"""Content-addressed evidence vault: one directory and one SQLite file per case."""
import argparse, hashlib, json, os, sqlite3, tempfile, uuid
from contextlib import contextmanager
from pathlib import Path
from . import custody

SOURCE_TYPES = ("evtx_security", "evtx_system", "sysmon", "auditd", "syslog",
                "cloudtrail", "idp_signin", "zeek", "netflow", "winjson")
SCHEMA = """
CREATE TABLE case_info(case_id TEXT, title TEXT, examiner TEXT, created_at TEXT,
  window_start TEXT, window_end TEXT);
CREATE TABLE evidence_file(file_id TEXT PRIMARY KEY, case_id TEXT, name TEXT,
  size_bytes INTEGER, sha256 TEXT UNIQUE, source_type TEXT, host TEXT,
  declared_tz TEXT, acquired_how TEXT, received_at TEXT);
CREATE TABLE custody(seq INTEGER PRIMARY KEY, ts TEXT, actor TEXT, actor_name TEXT,
  action TEXT, target_id TEXT, detail TEXT, prev_hash TEXT, hash TEXT);
"""

class DuplicateFile(Exception):
    pass

@contextmanager
def open_db(case_dir):
    path = Path(case_dir) / "case.db"
    if not path.is_file():
        raise FileNotFoundError(f"no case at {case_dir}")
    db = sqlite3.connect(path, isolation_level=None)
    try:
        db.execute("BEGIN IMMEDIATE")
        yield db
        db.execute("COMMIT")
    finally:
        db.close()  # an uncommitted transaction is rolled back

def create_case(root, title, examiner):
    case_id = str(uuid.uuid4())
    case_dir = Path(root) / case_id
    (case_dir / "vault").mkdir(parents=True)
    db = sqlite3.connect(case_dir / "case.db")
    db.executescript(SCHEMA)
    db.close()
    with open_db(case_dir) as db:
        db.execute("INSERT INTO case_info VALUES (?,?,?,?,NULL,NULL)",
                   (case_id, title, examiner, custody.now()))
        custody.append(db, examiner, "case.created", case_id, {"title": title})
    return case_dir

def add_file(case_dir, source, source_type, actor, host="unknown",
             declared_tz="unknown", acquired_how="unknown", log_year=None):
    log_year = int(log_year) if log_year else None
    if source_type not in SOURCE_TYPES:
        raise ValueError(f"unsupported source type: {source_type}")
    vault = Path(case_dir) / "vault"
    digest, size = hashlib.sha256(), 0
    fd, tmp = tempfile.mkstemp(dir=vault, prefix=".intake-")
    try:
        with os.fdopen(fd, "wb") as out, open(source, "rb") as src:
            while chunk := src.read(1 << 20):
                digest.update(chunk)
                out.write(chunk)
                size += len(chunk)
        sha, file_id = digest.hexdigest(), str(uuid.uuid4())
        with open_db(case_dir) as db:
            if db.execute("SELECT 1 FROM evidence_file WHERE sha256=?", (sha,)).fetchone():
                raise DuplicateFile(sha)
            case_id = db.execute("SELECT case_id FROM case_info").fetchone()[0]
            db.execute("INSERT INTO evidence_file VALUES (?,?,?,?,?,?,?,?,?,?)",
                       (file_id, case_id, Path(source).name, size, sha, source_type,
                        host, declared_tz, acquired_how, custody.now()))
            db.execute("CREATE TABLE IF NOT EXISTS file_hint(file_id TEXT PRIMARY KEY, log_year INTEGER)")
            db.execute("INSERT INTO file_hint VALUES (?,?)", (file_id, log_year))
            custody.append(db, actor, "file.received", file_id,
                           {"sha256": sha, "size": size, "log_year": log_year})
            os.chmod(tmp, 0o444)
            os.replace(tmp, vault / sha)
        return {"file_id": file_id, "sha256": sha, "size_bytes": size}
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)

def manifest(case_dir):
    cols = ("file_id", "name", "size_bytes", "sha256", "received_at")
    with open_db(case_dir) as db:
        rows = db.execute(f"SELECT {','.join(cols)} FROM evidence_file ORDER BY received_at, file_id")
        return {"version": 1, "algorithm": "SHA-256",
                "files": [dict(zip(cols, r)) for r in rows]}

def _sha256(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def verify(case_dir, actor):
    with open_db(case_dir) as db:
        head, failure = custody.check_chain(db)
        rows = db.execute("SELECT file_id, name, sha256 FROM evidence_file").fetchall()
        # The custody log must agree with the file table.
        logged = {t: json.loads(d)["sha256"] for t, d in db.execute(
            "SELECT target_id, detail FROM custody WHERE action='file.received'")} if not failure else {}
        if not failure and logged != {r[0]: r[2] for r in rows}:
            failure = "file table does not match custody log"
        for file_id, name, sha in rows:
            path = Path(case_dir) / "vault" / sha
            if not failure and not path.is_file():
                failure = f"missing: {name}"
            elif not failure and _sha256(path) != sha:
                failure = f"hash mismatch: {name}"
        result = {"valid": failure is None, "files_checked": len(rows),
                  "chain_head": head, "first_failure": failure}
        custody.append(db, actor, "file.verified", "vault", result)
    return result

def main():
    p = argparse.ArgumentParser(prog="python3 -m engine.vault")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create"); c.add_argument("title"); c.add_argument("--root", default="data")
    a = sub.add_parser("add"); a.add_argument("case_dir"); a.add_argument("file")
    a.add_argument("--type", required=True, choices=SOURCE_TYPES)
    for opt in ("--host", "--tz", "--how"):
        a.add_argument(opt, default="unknown")
    a.add_argument("--year", type=int)
    m = sub.add_parser("manifest"); m.add_argument("case_dir")
    v = sub.add_parser("verify"); v.add_argument("case_dir")
    for s in (c, a, v):
        s.add_argument("--actor", required=True)
    x = p.parse_args()
    if x.cmd == "create":
        print(create_case(x.root, x.title, x.actor))
    elif x.cmd == "add":
        try:
            print(json.dumps(add_file(x.case_dir, x.file, x.type, x.actor, x.host, x.tz, x.how, x.year)))
        except DuplicateFile as e:
            raise SystemExit(f"already in vault: {e}")
    elif x.cmd == "manifest":
        print(json.dumps(manifest(x.case_dir), indent=2))
    else:
        r = verify(x.case_dir, x.actor)
        print(json.dumps(r, indent=2))
        raise SystemExit(0 if r["valid"] else 1)

if __name__ == "__main__":
    main()
