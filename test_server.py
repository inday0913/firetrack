import base64
import http.cookiejar
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, Request, build_opener
from unittest.mock import patch

import server


class FiretrackApiTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "firetrack.sqlite3"
        self.upload_path = Path(self.temp_dir.name) / "uploads"
        self.db_patch = patch.object(server, "DB_PATH", self.db_path)
        self.upload_patch = patch.object(server, "UPLOAD_DIR", self.upload_path)
        self.db_patch.start()
        self.upload_patch.start()
        server.initialize_database()
        self.httpd = server.ThreadingHTTPServer(("127.0.0.1", 0), server.FiretrackHandler)
        self.base_url = f"http://127.0.0.1:{self.httpd.server_port}"
        self.host_patch = patch.dict(os.environ, {"FIRETRACK_ALLOWED_HOSTS": f"127.0.0.1:{self.httpd.server_port}"})
        self.host_patch.start()
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.opener = build_opener(HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=3)
        self.host_patch.stop()
        self.upload_patch.stop()
        self.db_patch.stop()
        self.temp_dir.cleanup()

    def request(self, path, method="GET", body=None, headers=None):
        data = None if body is None else json.dumps(body).encode("utf-8")
        request_headers = {"Origin": self.base_url}
        request_headers.update(headers or {})
        request = Request(f"{self.base_url}{path}", data=data, headers=request_headers, method=method)
        try:
            with self.opener.open(request, timeout=5) as response:
                content = response.read()
                try:
                    return response.status, json.loads(content), response.headers
                except (json.JSONDecodeError, UnicodeDecodeError):
                    return response.status, content, response.headers
        except HTTPError as error:
            content = error.read()
            return error.code, json.loads(content), error.headers

    @staticmethod
    def report_payload(key="123e4567-e89b-12d3-a456-426614174000"):
        return {
            "idempotency_key": key,
            "title": "Smoke reported near the station",
            "fire_type": "Building",
            "description": "Smoke is visible from the street.",
            "address": "10 Main Street",
            "landmark": "Near the station",
            "contact": "resident@example.test",
            "latitude": 51.5007,
            "longitude": -0.1246,
            "accuracy_m": 25,
            "captured_at": "2026-12-13T16:00:00Z",
            "evidence": [],
        }

    def sign_in(self, role="authorized_verifier"):
        server.create_admin("reviewer", "strong-development-password", role)
        status, response, _ = self.request(
            "/api/login",
            "POST",
            {"username": "reviewer", "password": "strong-development-password"},
        )
        self.assertEqual(status, 200)
        return response["csrf"]

    def test_report_is_idempotent_and_public_tracking_omits_private_fields(self):
        payload = self.report_payload()
        status, first, _ = self.request(
            "/api/reports",
            "POST",
            payload,
            {"Idempotency-Key": payload["idempotency_key"]},
        )
        self.assertEqual(status, 201)
        self.assertEqual(first["report"]["status"], "Submitted")

        payload["title"] = "Changed title on retry"
        status, retry, _ = self.request(
            "/api/reports",
            "POST",
            payload,
            {"Idempotency-Key": payload["idempotency_key"]},
        )
        self.assertEqual(status, 200)
        self.assertTrue(retry["duplicate_submission"])
        self.assertEqual(retry["report"]["reference"], first["report"]["reference"])

        status, tracking, _ = self.request(f"/api/track?reference={first['report']['reference']}")
        self.assertEqual(status, 200)
        self.assertEqual(tracking["report"]["status"], "Submitted")
        self.assertNotIn("title", tracking["report"])
        self.assertNotIn("contact", tracking["report"])
        self.assertNotIn("address", tracking["report"])

        self.sign_in("system_admin")
        status, incident_map, _ = self.request("/api/map")
        self.assertEqual(status, 200)
        self.assertEqual(incident_map["reports"][0]["reference"], first["report"]["reference"])
        self.assertNotIn("contact", incident_map["reports"][0])

    def test_coordinates_are_validated_and_map_is_private(self):
        payload = self.report_payload()
        payload["longitude"] = None
        status, result, _ = self.request("/api/reports", "POST", payload)
        self.assertEqual(status, 400)
        self.assertIn("Both latitude and longitude", result["error"])

        status, _, _ = self.request("/api/map")
        self.assertEqual(status, 401)

    def test_reviewer_can_verify_but_cannot_manage_response_status(self):
        payload = self.report_payload()
        self.request("/api/reports", "POST", payload)
        csrf = self.sign_in()
        headers = {"X-CSRF-Token": csrf}

        status, under_review, _ = self.request(
            "/api/reports/FIRE-2026-0001/status",
            "PATCH",
            {"status": "Under Verification"},
            headers,
        )
        self.assertEqual(status, 200)
        self.assertEqual(under_review["report"]["status"], "Under Verification")

        status, rejected, _ = self.request(
            "/api/reports/FIRE-2026-0001/status",
            "PATCH",
            {"status": "Rejected", "reason": "Could not verify the reported location."},
            headers,
        )
        self.assertEqual(status, 200)
        self.assertEqual(rejected["report"]["status"], "Rejected")

        status, result, _ = self.request(
            "/api/reports/FIRE-2026-0001/status",
            "PATCH",
            {"status": "Responding"},
            headers,
        )
        self.assertEqual(status, 403)
        self.assertIn("role", result["error"])

    def test_evidence_is_validated_and_only_available_to_authenticated_users(self):
        image_bytes = b"\x89PNG\r\n\x1a\n" + b"test-image"
        payload = self.report_payload()
        payload["evidence"] = [{
            "name": "evidence.png",
            "type": "image/png",
            "data": "data:image/png;base64," + base64.b64encode(image_bytes).decode("ascii"),
        }]
        status, result, _ = self.request("/api/reports", "POST", payload)
        self.assertEqual(status, 201)
        with server.database() as connection:
            evidence_id = connection.execute("SELECT id FROM evidence").fetchone()["id"]

        evidence_path = f"/api/evidence/{result['report']['reference']}/{evidence_id}"
        status, _, _ = self.request(evidence_path)
        self.assertEqual(status, 401)

        self.sign_in()
        status, content, headers = self.request(evidence_path)
        self.assertEqual(status, 200)
        self.assertEqual(content, image_bytes)
        self.assertIn("attachment", headers["Content-Disposition"])

    def test_static_server_never_exposes_backend_or_database_files(self):
        status, body, _ = self.request("/server.py")
        self.assertEqual(status, 404)
        self.assertEqual(body["error"], "Page not found.")

    def test_logout_revokes_the_session_without_leaving_request_data_on_connection(self):
        csrf = self.sign_in()
        status, response, _ = self.request("/api/logout", "POST", headers={"X-CSRF-Token": csrf})
        self.assertEqual(status, 200)
        self.assertTrue(response["ok"])
        status, response, _ = self.request("/api/admin/reports")
        self.assertEqual(status, 401)


if __name__ == "__main__":
    unittest.main()
