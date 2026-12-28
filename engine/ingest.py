"""Parse job: one vault file -> raw records, events and rejects in DuckDB."""
import argparse
import hashlib
import json
import uuid
from datetime import datetime
from pathlib import Path

import duckdb
import pyarrow as pa

from . import custody, vault
from .normalize import mapping
from .parsers import auditd, cloudtrail, idp_signin, syslog, winjson, zeek

PARSERS = {"winjson": winjson.parse, "zeek": zeek.parse, "auditd": auditd.parse,
           "syslog": syslog.parse, "cloudtrail": cloudtrail.parse,
           "idp_signin": idp_signin.parse}
MAPPINGS = Path(__file__).resolve().parents[1] / "mappings"
BATCH = 10_000
S, N, B = pa.string(), pa.int64(), pa.binary()
TABLES = {
    "raw_record": [("file_id", S), ("line", N), ("record_id", S), ("record_sha256", S), ("raw", B)],
    "event": [("event_id", S), ("file_id", S), ("line", N), ("time_utc", S), ("source_type", S),
              ("sensor_id", S), ("class_name", S), ("host", S), ("user_name", S), ("data", S)],
    "reject": [("file_id", S), ("line", N), ("reason", S)],
}
SQL_TYPES = {S: "VARCHAR", N: "BIGINT", B: "BLOB"}
JOB = """CREATE TABLE IF NOT EXISTS job(job_id TEXT PRIMARY KEY, file_id TEXT, state TEXT,
  read INTEGER, mapped INTEGER, unmapped INTEGER, rejected INTEGER, error TEXT)"""

def _text(value):
    """Log text is hostile: make lone surrogates storable."""
    return None if value is None else str(value).encode("utf-8", "backslashreplace").decode()

def _flush(db, batches):
    for name, rows in batches.items():
        if rows:
            columns = list(zip(*rows))
            data = pa.table([pa.array(c, t) for c, (_, t) in zip(columns, TABLES[name])],
                            names=[n for n, _ in TABLES[name]])
            db.register("batch", data)
            db.execute(f"INSERT INTO {name} SELECT * FROM batch")
            db.unregister("batch")
            rows.clear()

def _load(case_dir, file_id, sha, source_type, offset, log_name, year):
    """Replace everything derived from this file, all or nothing."""
    rules = mapping.load(MAPPINGS / f"{source_type}.yaml")
    counts = dict(read=0, mapped=0, unmapped=0, rejected=0)
    batches = {name: [] for name in TABLES}
    db = duckdb.connect(str(Path(case_dir) / "events.duckdb"),
                        config={"memory_limit": "1GB"})
    try:
        for name, columns in TABLES.items():
            spec = ", ".join(f"{n} {SQL_TYPES[t]}" for n, t in columns)
            db.execute(f"CREATE TABLE IF NOT EXISTS {name}({spec})")
        db.execute("BEGIN")
        for name in TABLES:
            db.execute(f"DELETE FROM {name} WHERE file_id=?", [file_id])
        for record in PARSERS[source_type](Path(case_dir) / "vault" / sha):
            line = int(record.locator.removeprefix("line:"))
            result = mapping.normalize(record, rules, file_id, sha, offset, log_name, year)
            counts["read"] += 1
            counts[result.status] += 1
            batches["raw_record"].append(
                (file_id, line, _text(record.record_id), record.sha256, record.raw))
            if result.status == "rejected":
                batches["reject"].append((file_id, line, _text(result.reason)))
            else:
                e = result.event
                batches["event"].append((
                    e["event_id"], file_id, line, e["time_utc_uncorrected"], source_type,
                    e.get("sensor_id"), e["class_name"], _text(e.get("host")),
                    _text(e.get("user")), json.dumps(e)))
            if len(batches["raw_record"]) >= BATCH:
                _flush(db, batches)
        _flush(db, batches)
        db.execute("COMMIT")
    finally:
        db.close()  # an uncommitted transaction is rolled back
    return counts

def start(case_dir, file_id, actor):
    """Check the file and record a running job. Returns what run() needs."""
    with vault.open_db(case_dir) as db:
        row = db.execute("SELECT sha256, source_type, declared_tz, name FROM evidence_file "
                         "WHERE file_id=?", (file_id,)).fetchone()
    if not row:
        raise ValueError("no such file in this case")
    sha, source_type, declared_tz, name = row
    if source_type not in PARSERS:
        raise ValueError(f"no parser yet for {source_type}")
    offset = mapping.parse_offset(declared_tz)  # fails early on a bad zone
    with open(Path(case_dir) / "vault" / sha, "rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != sha:
            raise ValueError("hash mismatch: stored file was changed")
    job_id = str(uuid.uuid4())
    with vault.open_db(case_dir) as db:
        db.execute(JOB)
        db.execute("CREATE TABLE IF NOT EXISTS file_hint(file_id TEXT PRIMARY KEY, log_year INTEGER)")
        hint = db.execute("SELECT log_year FROM file_hint WHERE file_id=?", (file_id,)).fetchone()
        received = db.execute("SELECT received_at FROM evidence_file WHERE file_id=?", (file_id,)).fetchone()[0]
        year = (hint[0] if hint else None, datetime.fromisoformat(received))
        db.execute("INSERT INTO job(job_id, file_id, state) VALUES (?,?,'running')",
                   (job_id, file_id))
        custody.append(db, actor, "parse.started", file_id, {"job_id": job_id})
    return job_id, (case_dir, file_id, sha, source_type, offset, name, year), actor

def run(job_id, args, actor):
    case_dir, file_id = args[:2]
    job = {"job_id": job_id, "file_id": file_id, "state": "failed", "error": None}
    try:
        job.update(_load(*args), state="succeeded")
    except Exception as e:
        job["error"] = f"{type(e).__name__}: {e}"
        raise
    finally:
        with vault.open_db(case_dir) as db:
            db.execute("UPDATE job SET state=?, read=?, mapped=?, unmapped=?, rejected=?, "
                       "error=? WHERE job_id=?",
                       [job.get(k) for k in ("state", "read", "mapped", "unmapped",
                                             "rejected", "error", "job_id")])
            custody.append(db, actor, "parse.finished", file_id, job)
    return job

def parse_file(case_dir, file_id, actor):
    return run(*start(case_dir, file_id, actor))

def pending(case_dir):
    """Files with no successful parse yet, so a re-run resumes where it stopped."""
    with vault.open_db(case_dir) as db:
        db.execute(JOB)
        rows = db.execute("SELECT file_id FROM evidence_file WHERE file_id NOT IN "
                          "(SELECT file_id FROM job WHERE state='succeeded') "
                          "ORDER BY received_at, file_id").fetchall()
    return [r[0] for r in rows]

def main():
    p = argparse.ArgumentParser(prog="python3 -m engine.ingest")
    p.add_argument("case_dir")
    p.add_argument("file_id", nargs="?", help="leave out to parse all new files")
    p.add_argument("--actor", required=True)
    x = p.parse_args()
    for file_id in [x.file_id] if x.file_id else pending(x.case_dir):
        try:
            print(json.dumps(parse_file(x.case_dir, file_id, x.actor), indent=2))
        except Exception as e:  # one bad file must not stop the rest
            print(json.dumps({"file_id": file_id, "state": "failed", "error": str(e)}))

if __name__ == "__main__":
    main()
