"""API v1, Phase 0 routes. Thin layer over engine.vault."""
import json, os, secrets, tempfile, uuid
from pathlib import Path
from fastapi import Depends, FastAPI, File, Form, Header, Query, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from api import events
from engine import vault

app = FastAPI(title="Ghatnakram", version="0.1.0")
FILE_COLS = ("file_id", "case_id", "name", "size_bytes", "sha256", "source_type",
             "host", "declared_tz", "acquired_how", "received_at")

def data_dir():
    return Path(os.getenv("DATA_DIR", "data"))

class ApiError(Exception):
    def __init__(self, status, code, message, details=None):
        self.status, self.body = status, {"error": {"code": code, "message": message,
                                                    "details": details or {}}}

@app.exception_handler(ApiError)
def on_api_error(_: Request, e: ApiError):
    return JSONResponse(e.body, e.status)

@app.exception_handler(RequestValidationError)
def on_invalid(_: Request, e: RequestValidationError):
    fields = [".".join(map(str, x["loc"])) for x in e.errors()]
    return on_api_error(_, ApiError(422, "validation_error", "Invalid request.", {"fields": fields}))

def role(authorization: str = Header("")):
    for name in ("examiner", "viewer"):
        token = os.getenv(f"{name.upper()}_TOKEN")
        if token and secrets.compare_digest(authorization.encode(), f"Bearer {token}".encode()):
            return name
    raise ApiError(401, "unauthorized", "Missing or wrong token.")

def examiner(r: str = Depends(role)):
    if r != "examiner":
        raise ApiError(403, "forbidden", "Examiner role required.")
    return os.getenv("EXAMINER_NAME", "examiner")

def case_path(case_id: str):
    try:
        path = data_dir() / str(uuid.UUID(case_id))  # blocks path tricks
    except ValueError:
        path = None
    if not path or not (path / "case.db").is_file():
        raise ApiError(404, "case_not_found", "No such case.")
    return path

def read_case(path):
    with vault.open_db(path) as db:
        row = db.execute("SELECT * FROM case_info").fetchone()
        count = db.execute("SELECT COUNT(*) FROM evidence_file").fetchone()[0]
    keys = ("case_id", "title", "examiner", "created_at", "window_start", "window_end")
    return dict(zip(keys, row), file_count=count, event_count=0)

def read_files(path, where="", args=()):
    with vault.open_db(path) as db:
        rows = db.execute(f"SELECT {','.join(FILE_COLS)} FROM evidence_file {where} "
                          "ORDER BY received_at, file_id", args).fetchall()
    return [dict(zip(FILE_COLS, r)) for r in rows]

@app.get("/health")
@app.get("/version")
def health():
    return {"status": "ok", "api": app.version, "engine": "0.1.0", "schema": None}

class NewCase(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    examiner: str = Field(min_length=1, max_length=100)

@app.post("/api/v1/cases", status_code=201)
def create_case(body: NewCase, _: str = Depends(examiner)):
    return read_case(vault.create_case(data_dir(), body.title, body.examiner))

@app.get("/api/v1/cases", dependencies=[Depends(role)])
def list_cases(limit: int = Query(100, ge=1, le=1000), cursor: str = ""):
    ids = sorted(p.parent.name for p in data_dir().glob("*/case.db"))
    ids = [i for i in ids if i > cursor]
    return {"items": [read_case(data_dir() / i) for i in ids[:limit]],
            "next_cursor": ids[limit - 1] if len(ids) > limit else None}

@app.get("/api/v1/cases/{case_id}", dependencies=[Depends(role)])
def get_case(path: Path = Depends(case_path)):
    return read_case(path)

@app.post("/api/v1/cases/{case_id}/files", status_code=201)
def upload(path: Path = Depends(case_path), who: str = Depends(examiner),
           file: UploadFile = File(), source_type: str = Form(), host: str = Form("unknown"),
           declared_tz: str = Form("unknown"), acquired_how: str = Form("unknown"),
           log_year: str = Form("")):
    if log_year and not (log_year.isdigit() and 1970 <= int(log_year) <= 2100):
        raise ApiError(422, "validation_error", "log_year must be a year.")
    if source_type not in vault.SOURCE_TYPES:
        raise ApiError(415, "unsupported_source", "Unknown source type.")
    if file.size > int(os.getenv("MAX_UPLOAD_BYTES", 2 * 1024**3)):
        raise ApiError(413, "file_too_large", "File exceeds the upload limit.")
    name = Path(file.filename or "").name
    if name in ("", ".", "..") or "\0" in name or len(name.encode()) > 255:
        name = "upload.bin"
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp) / name
        with source.open("wb") as out:
            while chunk := file.file.read(1 << 20):
                out.write(chunk)
        try:
            info = vault.add_file(path, source, source_type, who, host, declared_tz, acquired_how, log_year)
        except vault.DuplicateFile:
            raise ApiError(409, "duplicate_file", "This file is already in the vault.")
    return read_files(path, "WHERE file_id=?", (info["file_id"],))[0]

@app.get("/api/v1/cases/{case_id}/files", dependencies=[Depends(role)])
def list_files(path: Path = Depends(case_path)):
    return {"items": read_files(path), "next_cursor": None}

@app.get("/api/v1/cases/{case_id}/manifest", dependencies=[Depends(role)])
def get_manifest(path: Path = Depends(case_path)):
    return vault.manifest(path)

@app.post("/api/v1/cases/{case_id}/verify")
def verify(path: Path = Depends(case_path), who: str = Depends(examiner)):
    return vault.verify(path, who)

@app.get("/api/v1/cases/{case_id}/custody", dependencies=[Depends(role)])
def get_custody(path: Path = Depends(case_path), limit: int = Query(100, ge=1, le=1000),
                cursor: int = 0):
    with vault.open_db(path) as db:
        cur = db.execute("SELECT * FROM custody WHERE seq>? ORDER BY seq LIMIT ?", (cursor, limit + 1))
        cols = [c[0] for c in cur.description]
        rows = [dict(zip(cols, r)) for r in cur]
    for r in rows:
        r["detail"] = json.loads(r["detail"])
    more = len(rows) > limit
    return {"items": rows[:limit], "next_cursor": str(rows[limit - 1]["seq"]) if more else None}

events.register(app, ApiError, role, examiner, case_path, data_dir)
