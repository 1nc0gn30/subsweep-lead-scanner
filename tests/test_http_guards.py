"""Loopback + traversal + input guards for the SubSweep recon server.

Live-server tests run on ephemeral ports (never :8090): Host allowlisting,
trusted-origin CORS echo, 1 MiB body caps, malformed-input 400s, static
traversal rejection, and neutral security banners.
"""
import http.client
import json
import threading
import unittest

from subsweep_lead_scanner import ui_server as US
from subsweep_lead_scanner.ui_server import create_ui_server

GUARD_PORT = 18233


def _raw(method, target, host="127.0.0.1", origin=None, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", GUARD_PORT, timeout=10.0)
    hdrs = {"Host": host}
    if origin is not None:
        hdrs["Origin"] = origin
    data = None
    if body is not None:
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        hdrs["Content-Type"] = "application/json"
        hdrs["Content-Length"] = str(len(data))
    try:
        conn.request(method, target, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        headers = dict(resp.getheaders())
        status = resp.status
    except (BrokenPipeError, ConnectionResetError, http.client.HTTPException, OSError) as e:
        status, payload, headers = "TRANSPORT-REFUSED", b"", {"x-refused": str(e)}
    conn.close()
    return status, headers, payload


class TestReconHelpers(unittest.TestCase):
    def test_trusted_hosts(self):
        self.assertTrue(US._is_trusted_host("127.0.0.1:18233"))
        self.assertTrue(US._is_trusted_host("localhost"))
        self.assertTrue(US._is_trusted_host("[::1]:18233"))
        self.assertFalse(US._is_trusted_host("evil.example"))
        self.assertFalse(US._is_trusted_host("8.8.8.8"))
        self.assertFalse(US._is_trusted_host(""))
        self.assertFalse(US._is_trusted_host(None))

    def test_safe_rel(self):
        self.assertEqual(US._safe_rel("/index.html"), "index.html")
        self.assertEqual(US._safe_rel("/"), "")
        self.assertEqual(US._safe_rel("/../../etc/passwd"), "")
        self.assertEqual(US._safe_rel("/%2e%2e/%2e%2e/etc/passwd"), "")
        self.assertEqual(US._safe_rel("/C:/Windows/win.ini"), "")

    def test_clamp_timeout(self):
        self.assertEqual(US._clamp_timeout("5", 1.0), 5.0)
        self.assertEqual(US._clamp_timeout(9999, 1.0), 30.0)
        self.assertEqual(US._clamp_timeout(0, 5.0), 0.5)
        with self.assertRaises(US._BadInput):
            US._clamp_timeout("lots", 1.0)

    def test_clamp_ports(self):
        self.assertEqual(US._clamp_ports([80, "443", "xx", 99999]), [80, 443])
        self.assertEqual(US._clamp_ports(None), None)
        self.assertEqual(len(US._clamp_ports(list(range(1, 500)))), 64)


class TestReconLiveGuards(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = create_ui_server(host="127.0.0.1", port=GUARD_PORT, public_dir="/tmp")
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def test_evil_host_403(self):
        status, _, _ = _raw("GET", "/health", host="evil.example")
        self.assertEqual(status, 403)
        status, _, _ = _raw("POST", "/api/tech", host="8.8.8.8", body="{}")
        self.assertEqual(status, 403)

    def test_evil_origin_post_403(self):
        status, _, _ = _raw("POST", "/api/tech", origin="https://evil.example",
                            body=json.dumps({"target": "example.com"}))
        self.assertEqual(status, 403)

    def test_local_origin_post_ok(self):
        status, _, payload = _raw("POST", "/api/export-json", origin="http://127.0.0.1:8090",
                                  body=json.dumps({"data": {"probe": "guard"}}))
        self.assertEqual(status, 200)
        self.assertIn("probe", payload.decode())

    def test_oversized_body_413(self):
        # Server refuses without reading the body; a transport refusal
        # mid-send is equally valid proof of rejection.
        status, _, _ = _raw("POST", "/api/tech", body='{"target": "' + "x" * 1_100_000 + '"}')
        self.assertIn(status, (413, "TRANSPORT-REFUSED"))

    def test_malformed_and_nondict_400(self):
        status, _, _ = _raw("POST", "/api/tech", body="{nope")
        self.assertEqual(status, 400)
        status, _, _ = _raw("POST", "/api/tech", body="[1,2]")
        self.assertEqual(status, 400)

    def test_bad_timeout_400(self):
        status, _, _ = _raw("POST", "/api/tech",
                            body=json.dumps({"target": "example.com", "timeout": "lots"}))
        self.assertEqual(status, 400)

    def test_static_traversal_safe(self):
        status, _, payload = _raw("GET", "/../../etc/passwd")
        self.assertIn(status, (403, 404))
        self.assertNotIn(b"root:", payload)
        status, _, payload = _raw("GET", "/%2e%2e/%2e%2e/etc/passwd")
        self.assertIn(status, (403, 404))
        self.assertNotIn(b"root:", payload)

    def test_banner_and_security_headers(self):
        status, headers, _ = _raw("GET", "/api/mcp/config")
        self.assertEqual(status, 200)
        self.assertTrue(headers.get("Server", "").startswith("SubSweep"))
        self.assertEqual(headers.get("Access-Control-Allow-Origin"), "http://127.0.0.1")
        self.assertEqual(headers.get("Vary"), "Origin")
        self.assertIn("nosniff", headers.get("X-Content-Type-Options", ""))
        self.assertIn("frame-ancestors", headers.get("Content-Security-Policy", ""))

    def test_trusted_origin_echoed(self):
        _, headers, _ = _raw("GET", "/health", origin="http://localhost:3000")
        self.assertEqual(headers.get("Access-Control-Allow-Origin"), "http://localhost:3000")


if __name__ == "__main__":
    unittest.main()
