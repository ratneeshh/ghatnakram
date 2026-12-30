"""Parse, job, event, raw-record and coverage routes."""
import hashlib
import json
from datetime import datetime, timedelta

import duckdb
from fastapi import BackgroundTasks, Depends, Query

from engine import custody, ingest, vault
from engine.timefix import apply

def register(app, ApiError, role, examiner, case_path, data_dir):
    running = set()  # file ids being parsed by this server
    failures = {}    # file id -> why the bulk run could not parse it

    def rows(path, sql, args=()):
        if not (path / "events.duckdb").is_file():
            return []
        db = duckdb.connect(str(path / "events.duckdb"), config={"memory_limit": "1GB"})
        try:
            return db.execute(sql, list(args)).fetchall()
        finally:
            db.close()

    def find(sql, args, code):
        """Ids in these routes carry no case, so look through the cases."""
        for db_file in data_dir().glob("*/case.db"):
            with vault.open_db(db_file.parent) as db:
                db.execute(ingest.JOB)
                row = db.execute(sql, args).fetchone()
            if row:
                return db_file.parent, row
        raise ApiError(404, code, "Not found.")

    def find_event(event_id):
        for db_file in data_dir().glob("*/events.duckdb"):
            found = rows(db_file.parent, "SELECT file_id, line, data FROM event WHERE event_id=?",
                         [event_id])
            if found:
                return db_file.parent, found[0]
        raise ApiError(404, "event_not_found", "No such event.")

    def work(file_id, job):
        try:
            ingest.run(*job)
        finally:
            running.discard(file_id)

    @app.post("/api/v1/files/{file_id}/parse", status_code=202)
    def parse(file_id: str, tasks: BackgroundTasks, who: str = Depends(examiner)):
        path, _ = find("SELECT 1 FROM evidence_file WHERE file_id=?", (file_id,), "file_not_found")
        if file_id in running:
            raise ApiError(409, "job_running", "This file is already being parsed.")
        running.add(file_id)
        try:
            job = ingest.start(path, file_id, who)
        except ValueError as e:
            running.discard(file_id)
            code = "hash_mismatch" if "hash mismatch" in str(e) else "cannot_parse"
            raise ApiError(409, code, str(e))
        tasks.add_task(work, file_id, job)
        return {"job_id": job[0], "file_id": file_id, "state": "running"}

    @app.get("/api/v1/jobs/{job_id}", dependencies=[Depends(role)])
    def get_job(job_id: str):
        _, row = find("SELECT * FROM job WHERE job_id=?", (job_id,), "job_not_found")
        keys = ("job_id", "file_id", "state", "read", "mapped", "unmapped", "rejected", "error")
        return dict(zip(keys, row))

    @app.get("/api/v1/cases/{case_id}/events", dependencies=[Depends(role)])
    def list_events(path=Depends(case_path), host: str = "", user: str = "", source_type: str = "",
                    start: str = Query("", alias="from"), to: str = "", q: str = "", mapped: bool = False,
                    limit: int = Query(100, ge=1, le=1000), cursor: int = Query(0, ge=0)):
        filters = [("host = ?", host), ("user_name = ?", user), ("source_type = ?", source_type),
                   ("time_utc >= ?", start), ("time_utc <= ?", to), ("contains(data, ?)", q),
                   ("class_name <> ?", "Unmapped" if mapped else "")]
        used = [(sql, value) for sql, value in filters if value]
        where = "WHERE " + " AND ".join(sql for sql, _ in used) if used else ""
        fixed = rows(path, "SELECT 1 FROM information_schema.tables WHERE table_name='correction'")
        join = ("LEFT JOIN correction c ON c.file_id = e.file_id AND c.host IS NOT DISTINCT FROM e.host"
                if fixed else "")
        extra, shift = ("c.offset_ms, c.uncertainty_ms", "COALESCE(c.offset_ms, 0)") if fixed else ("NULL, NULL", "0")
        found = rows(path, f"""SELECT e.data, {extra} FROM (SELECT * FROM event {where}) e {join}
                     ORDER BY epoch_ms(TRY_CAST(replace(e.time_utc, 'Z', '') AS TIMESTAMP)) + {shift},
                     e.source_type, e.file_id, e.line LIMIT ? OFFSET ?""",
                     [v for _, v in used] + [limit + 1, cursor])
        items = []
        for data, offset, uncertainty in found[:limit]:
            item = json.loads(data)
            if offset is not None and item.get("zone_source") != "assumed" and item.get("time_utc_uncorrected"):
                t = datetime.fromisoformat(item["time_utc_uncorrected"][:-1]) + timedelta(milliseconds=offset)
                item["time_corrected"] = t.isoformat(timespec="milliseconds") + "Z"
                item["uncertainty_ms"] = uncertainty
            items.append(item)
        for item in items:
            item.pop("unmapped", None)
        return {"items": items, "next_cursor": str(cursor + limit) if len(found) > limit else None}

    @app.get("/api/v1/events/{event_id}", dependencies=[Depends(role)])
    def get_event(event_id: str):
        return json.loads(find_event(event_id)[1][2])

    @app.get("/api/v1/events/{event_id}/raw")
    def get_raw(event_id: str, who: str = Depends(role)):
        path, (file_id, line, _) = find_event(event_id)
        raw, sha = rows(path, "SELECT raw, record_sha256 FROM raw_record WHERE file_id=? AND line=?",
                        [file_id, line])[0]
        if hashlib.sha256(raw).hexdigest() != sha:
            raise ApiError(409, "hash_mismatch", "Stored record does not match its hash.")
        with vault.open_db(path) as db:
            custody.append(db, who, "record.viewed", event_id, actor=who)
        return {"event_id": event_id, "file_id": file_id, "locator": f"line:{line}",
                "record_sha256": sha, "raw": raw.decode("utf-8", "replace"), "verified": True}

    @app.get("/api/v1/cases/{case_id}/coverage", dependencies=[Depends(role)])
    def coverage(path=Depends(case_path)):
        found = rows(path, """SELECT r.file_id, COUNT(*), COUNT(j.line),
              COUNT(e.line) FILTER (WHERE e.class_name <> 'Unmapped'),
              COUNT(e.line) FILTER (WHERE e.class_name = 'Unmapped'),
              MIN(e.time_utc), MAX(e.time_utc)
            FROM raw_record r LEFT JOIN event e USING (file_id, line)
            LEFT JOIN reject j USING (file_id, line) GROUP BY r.file_id""")
        keys = ("file_id", "read", "rejected", "mapped", "unmapped", "first", "last")
        return {"items": [dict(zip(keys, r)) for r in found], "next_cursor": None}

    def work_all(path, file_ids, who):
        for file_id in file_ids:
            try:
                ingest.parse_file(path, file_id, who)
            except Exception as e:
                failures[file_id] = str(e)
            finally:
                running.discard(file_id)

    @app.post("/api/v1/cases/{case_id}/parse", status_code=202)
    def parse_all(tasks: BackgroundTasks, path=Depends(case_path), who: str = Depends(examiner)):
        queued = [f for f in ingest.pending(path) if f not in running]
        running.update(queued)
        for file_id in queued:
            failures.pop(file_id, None)
        tasks.add_task(work_all, path, queued, who)
        return {"queued": queued}

    @app.get("/api/v1/cases/{case_id}/progress", dependencies=[Depends(role)])
    def progress(path=Depends(case_path)):
        waiting = ingest.pending(path)
        return {"active": len(running.intersection(waiting)), "not_parsed": len(waiting),
                "errors": {f: failures[f] for f in waiting if f in failures}}

    @app.get("/api/v1/cases/{case_id}/sources", dependencies=[Depends(role)])
    def sources(path=Depends(case_path)):
        span = rows(path, "SELECT MIN(time_utc), MAX(time_utc) FROM event")
        if not span or not span[0][0]:
            return {"bucket": None, "items": [], "next_cursor": None}
        first, last = (datetime.fromisoformat(t[:19]) for t in span[0])
        for bucket, width, step in (("minute", 16, 60), ("hour", 13, 3600), ("day", 10, 86400)):
            count = int((last - first).total_seconds() // step) + 2
            if count <= 500:
                break
        axis = [] if count > 5000 else list(dict.fromkeys(
            (first + timedelta(seconds=step * i)).isoformat()[:width] for i in range(count)
            if (first + timedelta(seconds=step * i)).isoformat()[:width] <= last.isoformat()[:width]))
        items = {}
        for source, host, key, n, low, high in rows(path, f"""SELECT source_type, host,
                substr(time_utc, 1, {width}), COUNT(*), MIN(time_utc), MAX(time_utc)
                FROM event WHERE time_utc IS NOT NULL GROUP BY 1, 2, 3 ORDER BY 1, 2, 3"""):
            item = items.setdefault((source, host), {"source_type": source, "host": host,
                                    "events": 0, "first": low, "last": high, "counts": {}})
            item["events"] += n
            item["first"], item["last"] = min(item["first"], low), max(item["last"], high)
            item["counts"][key] = n
        for item in items.values():  # empty buckets stay visible as silence
            found = item.pop("counts")
            item["rate"] = [found.get(k, 0) for k in axis]
        return {"bucket": bucket, "items": list(items.values()), "next_cursor": None}

    @app.post("/api/v1/cases/{case_id}/timefix")
    def timefix(path=Depends(case_path), who: str = Depends(examiner)):
        try:
            return apply.run(path, who)
        except (ValueError, duckdb.Error) as e:
            raise ApiError(409, "cannot_reconcile", str(e))

    def stored(path):
        if not rows(path, "SELECT 1 FROM information_schema.tables WHERE table_name='timefix'"):
            return {"reference": None, "offsets": [], "conflicts": []}
        return json.loads(rows(path, "SELECT data FROM timefix")[0][0])

    @app.get("/api/v1/cases/{case_id}/offsets", dependencies=[Depends(role)])
    def offsets(path=Depends(case_path)):
        return {"items": stored(path)["offsets"], "next_cursor": None}

    @app.get("/api/v1/cases/{case_id}/conflicts", dependencies=[Depends(role)])
    def conflicts(path=Depends(case_path)):
        return {"items": stored(path)["conflicts"], "next_cursor": None}
