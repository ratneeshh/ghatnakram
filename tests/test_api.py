import os, shutil, tempfile, unittest
from fastapi.testclient import TestClient
from api.main import app

class ApiTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        os.environ.update(DATA_DIR=tmp, EXAMINER_TOKEN="ex", VIEWER_TOKEN="vw")
        self.c = TestClient(app)
        self.ex = {"Authorization": "Bearer ex"}
        self.vw = {"Authorization": "Bearer vw"}

    def test_flow(self):
        body = {"title": "synthetic", "examiner": "tester"}
        self.assertEqual(self.c.post("/api/v1/cases", json=body).status_code, 401)
        self.assertEqual(self.c.post("/api/v1/cases", json=body, headers=self.vw).status_code, 403)
        cid = self.c.post("/api/v1/cases", json=body, headers=self.ex).json()["case_id"]
        url = f"/api/v1/cases/{cid}"
        send = lambda: self.c.post(f"{url}/files", headers=self.ex, data={"source_type": "syslog"},
                                   files={"file": ("../synthetic_a.log", b"synthetic\n")})
        self.assertEqual(send().json()["name"], "synthetic_a.log")
        self.assertEqual(send().json()["error"]["code"], "duplicate_file")
        self.assertEqual(len(self.c.get(f"{url}/manifest", headers=self.vw).json()["files"]), 1)
        self.assertTrue(self.c.post(f"{url}/verify", headers=self.ex).json()["valid"])
        page = self.c.get(f"{url}/custody?limit=2", headers=self.vw).json()
        self.assertEqual((len(page["items"]), page["next_cursor"]), (2, "2"))
        self.assertEqual(self.c.get("/api/v1/cases/nope", headers=self.ex).status_code, 404)

    def test_parse_and_read_events(self):
        cid = self.c.post("/api/v1/cases", json={"title": "s", "examiner": "t"}, headers=self.ex).json()["case_id"]
        url = f"/api/v1/cases/{cid}"
        line = b'{"Channel":"Other","EventID":1,"Hostname":"synthetic-host"}'
        fid = self.c.post(f"{url}/files", headers=self.ex, data={"source_type": "winjson"},
                          files={"file": ("synthetic.json", line)}).json()["file_id"]
        job = self.c.post(f"/api/v1/files/{fid}/parse", headers=self.ex).json()
        self.assertEqual(self.c.get(f"/api/v1/jobs/{job['job_id']}", headers=self.vw).json()["state"], "succeeded")
        (event,) = self.c.get(f"{url}/events?host=synthetic-host", headers=self.vw).json()["items"]
        self.assertEqual(self.c.get(f"{url}/events?mapped=true", headers=self.vw).json()["items"], [])
        raw = self.c.get(f"/api/v1/events/{event['event_id']}/raw", headers=self.vw).json()
        self.assertEqual(raw["raw"], line.decode())

    def test_parse_all_resumes_and_reports_sources(self):
        cid = self.c.post("/api/v1/cases", json={"title": "s", "examiner": "t"}, headers=self.ex).json()["case_id"]
        url = f"/api/v1/cases/{cid}"
        for kind, data in (("netflow", b"synthetic\n"), ("winjson", (
                b'{"Channel":"Other","EventTime":"2001-02-03 04:00:00","Hostname":"h"}\n'
                b'{"Channel":"Other","EventTime":"2001-02-03 04:02:00","Hostname":"h"}\n'))):
            self.c.post(f"{url}/files", headers=self.ex, data={"source_type": kind},
                        files={"file": (f"synthetic_{kind}", data)})
        self.assertEqual(len(self.c.post(f"{url}/parse", headers=self.ex).json()["queued"]), 2)
        left = self.c.get(f"{url}/progress", headers=self.vw).json()
        self.assertEqual((left["active"], left["not_parsed"], len(left["errors"])), (0, 1, 1))
        self.assertEqual(len(self.c.post(f"{url}/parse", headers=self.ex).json()["queued"]), 1)
        (source,) = self.c.get(f"{url}/sources", headers=self.vw).json()["items"]
        self.assertEqual((source["events"], source["rate"]), (2, [1, 0, 1]))
