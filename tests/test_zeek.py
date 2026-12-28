import unittest

from engine.normalize import mapping
from engine.parsers.winjson import _decode

M = mapping.load("mappings/zeek.yaml")

def run(line, name):
    return mapping.normalize(_decode(1, line), M, "file-1", "0" * 64, None, name)

class ZeekTest(unittest.TestCase):
    def test_conn_stream_from_file_name_or_record(self):
        dotted = b'{"ts":0.5,"id.orig_h":"a","id.orig_p":1,"id.resp_h":"b","id.resp_p":2}'
        e = run(dotted, "conn.log").event
        self.assertEqual((e["class_name"], e["stream_from"]), ("Network Activity", "file name"))
        self.assertEqual(e["time_utc_uncorrected"], "1970-01-01T00:00:00.500Z")
        self.assertEqual((e["src.ip"], e["dst.port"]), ("a", 2))
        under = b'{"@stream":"conn","ts":1,"id_orig_h":"a"}'
        self.assertEqual(run(under, "x.log").event["src.ip"], "a")

    def test_dns_other_streams_and_bad_time(self):
        dns = run(b'{"ts":1,"query":"q","answers":["1.2.3.4"]}', "dns.log").event
        self.assertEqual(dns["dns.answers"], ["1.2.3.4"])
        self.assertEqual(run(b'{"ts":1}', "weird.log").status, "unmapped")
        self.assertEqual(run(b'{"ts":1e99}', "conn.log").status, "rejected")

    def test_http_and_files(self):
        http = run(b'{"ts":1,"host":"web.example","status_code":403}', "http.log").event
        self.assertEqual((http["http.host"], http["http.status"]), ("web.example", 403))
        self.assertNotIn("host", http)
        files = run(b'{"ts":1,"md5":"AB","sha1":"CD","is_orig":false}', "files.log").event
        self.assertEqual(files["file.hashes"], {"md5": "ab", "sha1": "cd"})
        self.assertIs(files["file.from_originator"], False)

    def test_smb_files(self):
        e = run(b'{"ts":1,"path":"\\\\\\\\h\\\\s","name":"a","action":"SMB::FILE_OPEN",'
                b'"times_created":0.5}', "smb_files.log").event
        self.assertEqual(e["file.path"], "\\\\h\\s\\a")
        self.assertEqual(e["file.created"], "1970-01-01T00:00:00.500Z")
        self.assertIsNone(e["file.modified"])
