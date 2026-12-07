"""Tests for cyberlab v2. Standard library only:

    cd v2 && python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import getpass
import base64
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.cookies import SimpleCookie
from pathlib import Path
from unittest import mock

V2 = Path(__file__).resolve().parent.parent
REPO_ROOT = V2.parent
sys.path.insert(0, str(V2))

from cyberlab import report, targets  # noqa: E402
from cyberlab.challenges import REGISTRY  # noqa: E402
from cyberlab.challenges.web_upload import _PNG_SAMPLE  # noqa: E402
from cyberlab.webapp import create_session_token, make_server  # noqa: E402
from cyberlab.workspace import Workspace  # noqa: E402

INJECTIONS = ["admin' --", "' OR 1=1 --", "' OR '1'='1' --"]

# (password, salt): output of `openssl passwd -1 -salt <salt> <password>`
MD5_CRYPT_VECTORS = {
    ("summer2024", "abcdefgh"): "$1$abcdefgh$dy9sBzz.huLOtK3738d3E1",
    ("p", "Ab./xy01"): "$1$Ab./xy01$leif1IgEDxK/6Uoih9AAT.",
    ("Summer2024!", "zz9.Q/aa"): "$1$zz9.Q/aa$W2a6fZUU2glOEzZ2Jh3eU1",
    ("a much longer password over sixteen chars", "saltsalt"): "$1$saltsalt$ZIImOoXBiby9AhSl/xoLK/",
    ("dragon", "x"): "$1$x$h71p6lLs.cctm.4kk6uKE.",
}


def post_login(port: int, username: str, password: str = "x"):
    """POST /login; return (status, body) without raising on 4xx/5xx."""
    data = urllib.parse.urlencode({"username": username, "password": password}).encode()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/login", data=data, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def accepting(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
            return True
    except OSError:
        return False


def get_path(port: int, path: str):
    status, body, _ = get_path_with_headers(port, path)
    return status, body


def get_path_with_headers(port: int, path: str, headers=None):
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", headers=headers or {},
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, response.read().decode(), response.headers
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode(), error.headers


def post_upload(port: int, path: str, filename: str, media_type: str, contents: bytes):
    boundary = "cyberlab-test-boundary"
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
        f"Content-Type: {media_type}\r\n\r\n"
    ).encode() + contents + f"\r\n--{boundary}--\r\n".encode()
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, response.read().decode(), response.headers
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode(), error.headers


def forge_session_role(token: str, role: str, *, unsigned: bool) -> str:
    header_part, payload_part, signature = token.split(".")
    header = json.loads(base64.urlsafe_b64decode(
        header_part + "=" * (-len(header_part) % 4),
    ))
    claims = json.loads(base64.urlsafe_b64decode(
        payload_part + "=" * (-len(payload_part) % 4),
    ))
    if unsigned:
        header["alg"] = "none"
        signature = ""
    claims["role"] = role
    def encode(value):
        return base64.urlsafe_b64encode(
            json.dumps(value, separators=(",", ":")).encode(),
        ).rstrip(b"=").decode()

    return f"{encode(header)}.{encode(claims)}.{signature}"


class TempHome(unittest.TestCase):
    def setUp(self) -> None:
        self.home = Path(tempfile.mkdtemp(prefix="cyberlab-test-"))
        self.addCleanup(shutil.rmtree, self.home, True)


class TestWorkspace(TempHome):
    def test_flag_is_stable_across_reloads(self):
        flag = Workspace(self.home).flag("web-sqli")
        self.assertRegex(flag, r"^FLAG\{[0-9a-f]{20}\}$")
        self.assertEqual(Workspace(self.home).flag("web-sqli"), flag)

    def test_flags_differ_per_student_and_challenge(self):
        other = Path(tempfile.mkdtemp(prefix="cyberlab-test-"))
        self.addCleanup(shutil.rmtree, other, True)
        ws = Workspace(self.home)
        self.assertNotEqual(ws.flag("web-sqli"), Workspace(other).flag("web-sqli"))
        self.assertNotEqual(ws.flag("web-sqli"), ws.flag("something-else"))

    def test_matches_flag(self):
        ws = Workspace(self.home)
        self.assertTrue(ws.matches_flag("web-sqli", "  " + ws.flag("web-sqli") + "\n"))
        self.assertFalse(ws.matches_flag("web-sqli", "FLAG{wrong}"))
        self.assertFalse(ws.matches_flag("web-sqli", ""))


class TestWebapp(TempHome):
    def setUp(self) -> None:
        super().setUp()
        self.ws = Workspace(self.home)
        self.server = make_server(0, self.ws)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def test_listens_on_loopback_only(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")

    def test_login_form(self):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/login", timeout=5) as r:
            self.assertIn('name="username"', r.read().decode())

    def test_wrong_password_is_rejected(self):
        status, body = post_login(self.port, "admin", "guess")
        self.assertEqual(status, 401)
        self.assertNotIn("FLAG{", body)

    def test_staff_login_works_but_has_no_flag(self):
        status, body = post_login(self.port, "alice", "wonderland")
        self.assertEqual(status, 200)
        self.assertIn("Welcome back, alice", body)
        self.assertNotIn("FLAG{", body)

    def test_reflected_xss_page_explains_impact_and_defenses(self):
        query = urllib.parse.urlencode({"q": "<script>alert(1)</script>"})
        with urllib.request.urlopen(
                f"http://127.0.0.1:{self.port}/search?{query}", timeout=5) as response:
            body = response.read().decode()
        self.assertIn(self.ws.flag("web-xss"), body)
        self.assertIn("Why it matters in practice", body)
        self.assertIn("How to defend", body)

    def test_idor_returns_another_record_only_on_the_vulnerable_route(self):
        status, body = get_path(self.port, "/account?id=100")
        self.assertEqual(status, 200)
        self.assertIn(self.ws.flag("web-idor"), body)
        self.assertIn("AP Cybersecurity alignment", body)

        status, body = get_path(self.port, "/secure/account?id=100")
        self.assertEqual(status, 403)
        self.assertNotIn(self.ws.flag("web-idor"), body)
        self.assertIn("object", body.lower())

    def test_unsigned_session_role_can_be_forged_but_secure_route_rejects_it(self):
        status, _, headers = get_path_with_headers(self.port, "/session")
        self.assertEqual(status, 200)
        cookie = SimpleCookie(headers["Set-Cookie"])
        self.assertTrue(cookie["nw_auth"]["httponly"])
        original = cookie["nw_auth"].value
        forged = forge_session_role(original, "admin", unsigned=True)

        status, body, _ = get_path_with_headers(
            self.port, "/session", {"Cookie": "nw_auth=" + forged},
        )
        self.assertEqual(status, 200)
        self.assertIn(self.ws.flag("web-session"), body)
        self.assertIn("Why it matters in practice", body)
        self.assertIn("JWT payload", body)

        status, body, _ = get_path_with_headers(
            self.port, "/secure/session", {"Cookie": "nw_auth=" + forged},
        )
        self.assertEqual(status, 401)
        self.assertNotIn(self.ws.flag("web-session"), body)
        self.assertIn("signature", body.lower())

    def test_signed_session_rejects_changed_claim_and_expired_tokens(self):
        status, _, headers = get_path_with_headers(self.port, "/secure/session")
        self.assertEqual(status, 200)
        cookie = SimpleCookie(headers["Set-Cookie"])
        token = cookie["nw_auth"].value
        status, body, _ = get_path_with_headers(
            self.port, "/secure/session", {"Cookie": "nw_auth=" + token},
        )
        self.assertEqual(status, 200)
        self.assertNotIn(self.ws.flag("web-session"), body)

        tampered = forge_session_role(token, "admin", unsigned=False)
        status, body, _ = get_path_with_headers(
            self.port, "/secure/session", {"Cookie": "nw_auth=" + tampered},
        )
        self.assertEqual(status, 401)
        self.assertNotIn(self.ws.flag("web-session"), body)

        expired = create_session_token(
            "staff", self.ws, signed=True, expires_at=int(time.time()) - 1,
        )
        status, body, _ = get_path_with_headers(
            self.port, "/secure/session", {"Cookie": "nw_auth=" + expired},
        )
        self.assertEqual(status, 401)
        self.assertNotIn(self.ws.flag("web-session"), body)

    def test_invalid_session_cookie_is_rejected_without_server_error(self):
        for path in ("/session", "/secure/session"):
            with self.subTest(path=path):
                status, body, _ = get_path_with_headers(
                    self.port, path, {"Cookie": "nw_auth=not-a-jwt"},
                )
                self.assertEqual(status, 401)
                self.assertNotIn("Traceback", body)

    def test_double_extension_upload_is_public_inline_but_safe_route_rejects_it(self):
        contents = b"<!doctype html><p>Synthetic upload only</p>"
        status, body, headers = post_upload(
            self.port, "/upload", "avatar.jpg.html", "image/jpeg", contents,
        )
        self.assertEqual(status, 201)
        self.assertIn(self.ws.flag("web-upload"), body)
        self.assertRegex(headers["Location"], r"^/uploads/[0-9a-f]{32}$")
        upload_path = headers["Location"]
        status, served, headers = get_path_with_headers(self.port, upload_path)
        self.assertEqual(status, 200)
        self.assertEqual(headers.get_content_type(), "text/html")
        self.assertIn("Synthetic upload only", served)

        status, body, _ = post_upload(
            self.port, "/secure/upload", "avatar.jpg.html", "image/jpeg", contents,
        )
        self.assertEqual(status, 415)
        self.assertNotIn(self.ws.flag("web-upload"), body)
        self.assertIn("extension", body.lower())

    def test_safe_upload_requires_matching_type_and_image_signature(self):
        valid_png = _PNG_SAMPLE
        status, body, _ = post_upload(
            self.port, "/secure/upload", "avatar.png", "image/png", valid_png,
        )
        self.assertEqual(status, 201)
        self.assertIn("outside the public web directory", body)
        private_files = list((self.home / "web-upload" / "private").iterdir())
        self.assertEqual(len(private_files), 1)
        status, _, _ = get_path_with_headers(
            self.port, "/uploads/" + private_files[0].name,
        )
        self.assertEqual(status, 404)

        for filename, media_type, contents in (
            ("avatar.png", "image/jpeg", valid_png),
            ("avatar.png", "image/png", b"<!doctype html>"),
            ("../avatar.png", "image/png", valid_png),
        ):
            with self.subTest(filename=filename, media_type=media_type):
                status, body, _ = post_upload(
                    self.port, "/secure/upload", filename, media_type, contents,
                )
                self.assertEqual(status, 415)
                self.assertIn("rejected", body.lower())

    def test_upload_rejects_oversize_and_malformed_requests(self):
        too_big = b"x" * (1_048_577)
        status, body, _ = post_upload(
            self.port, "/upload", "large.jpg.html", "image/jpeg", too_big,
        )
        self.assertEqual(status, 413)
        self.assertNotIn(self.ws.flag("web-upload"), body)

        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/upload",
            data=b"not multipart",
            headers={"Content-Type": "text/plain"},
        )
        try:
            urllib.request.urlopen(request, timeout=5)
        except urllib.error.HTTPError as error:
            self.assertEqual(error.code, 400)
            self.assertIn("multipart", error.read().decode().lower())
        else:
            self.fail("non-multipart upload was accepted")

    def test_sql_injection_logs_in_as_admin(self):
        for payload in INJECTIONS:
            with self.subTest(payload=payload):
                status, body = post_login(self.port, payload)
                self.assertEqual(status, 200)
                self.assertIn(self.ws.flag("web-sqli"), body)
                self.assertIn("Why it matters in practice", body)
                self.assertIn("How to defend", body)

    def test_quote_shows_a_database_error(self):
        status, body = post_login(self.port, "'")
        self.assertEqual(status, 500)
        self.assertIn("Database error", body)


class TestCli(TempHome):
    """End to end, the way a student runs it: separate processes."""

    def setUp(self) -> None:
        super().setUp()
        self.env = dict(os.environ, CYBERLAB_HOME=str(self.home), PYTHONPATH=str(V2))
        self.addCleanup(self.cyberlab, "stop")

    def cyberlab(self, *args: str, stdin: str = ""):
        return subprocess.run([sys.executable, "-m", "cyberlab", *args], input=stdin,
                              env=self.env, cwd=REPO_ROOT, capture_output=True, text=True, timeout=30)

    def start(self) -> int:
        r = self.cyberlab("start", "web-sqli")
        self.assertEqual(r.returncode, 0, r.stderr)
        return int(re.search(r"http://127\.0\.0\.1:(\d+)/login", r.stdout).group(1))

    def test_solve_web_sqli_end_to_end(self):
        port = self.start()
        status, body = post_login(port, "admin' --")
        flag = re.search(r"FLAG\{[0-9a-f]+\}", body).group(0)

        wrong = self.cyberlab("submit", "web-sqli", "FLAG{nope}")
        self.assertEqual(wrong.returncode, 1)
        self.assertIn("Not quite", wrong.stdout)

        right = self.cyberlab("submit", "web-sqli", flag)
        self.assertEqual(right.returncode, 0, right.stdout)
        self.assertIn("Correct", right.stdout)
        self.assertIn("Why it matters in practice", right.stdout)
        self.assertIn("How to defend", right.stdout)
        self.assertIn("parameterized queries", right.stdout.lower())
        self.assertIn("[x] web-sqli", self.cyberlab("list").stdout)

    @unittest.skipUnless(os.name == "posix", "target process lifecycle is Linux-only")
    def test_solve_web_idor_end_to_end(self):
        started = self.cyberlab("start", "web-idor")
        self.assertEqual(started.returncode, 0, started.stderr)
        port = int(re.search(r"http://127\.0\.0\.1:(\d+)/account", started.stdout).group(1))
        status, body = get_path(port, "/account?id=100")
        self.assertEqual(status, 200)
        flag = re.search(r"FLAG\{[0-9a-f]+\}", body).group(0)

        solved = self.cyberlab("submit", "web-idor", flag)
        self.assertEqual(solved.returncode, 0, solved.stdout)
        self.assertIn("AP Cybersecurity alignment", solved.stdout)
        self.assertIn("Mitigate Risk", solved.stdout)

    @unittest.skipUnless(os.name == "posix", "target process lifecycle is Linux-only")
    def test_solve_web_session_end_to_end(self):
        started = self.cyberlab("start", "web-session")
        self.assertEqual(started.returncode, 0, started.stderr)
        port = int(re.search(r"http://127\.0\.0\.1:(\d+)/session", started.stdout).group(1))
        status, _, headers = get_path_with_headers(port, "/session")
        self.assertEqual(status, 200)
        token = SimpleCookie(headers["Set-Cookie"])["nw_auth"].value
        forged = forge_session_role(token, "admin", unsigned=True)

        status, body, _ = get_path_with_headers(
            port, "/session", {"Cookie": "nw_auth=" + forged},
        )
        self.assertEqual(status, 200)
        flag = re.search(r"FLAG\{[0-9a-f]+\}", body).group(0)
        solved = self.cyberlab("submit", "web-session", flag)
        self.assertEqual(solved.returncode, 0, solved.stdout)
        self.assertIn("AP Cybersecurity alignment", solved.stdout)
        self.assertIn("signature", solved.stdout.lower())

    @unittest.skipUnless(os.name == "posix", "target process lifecycle is Linux-only")
    def test_solve_web_upload_end_to_end(self):
        started = self.cyberlab("start", "web-upload")
        self.assertEqual(started.returncode, 0, started.stderr)
        port = int(re.search(r"http://127\.0\.0\.1:(\d+)/upload", started.stdout).group(1))
        workspace = Workspace(self.home)
        sample = workspace.home / "web-upload" / "avatar.html"
        status, body, headers = post_upload(
            port, "/upload", "avatar.jpg.html", "image/jpeg", sample.read_bytes(),
        )
        self.assertEqual(status, 201)
        self.assertIn(workspace.flag("web-upload"), body)
        status, _, _ = get_path_with_headers(port, headers["Location"])
        self.assertEqual(status, 200)
        status, _, _ = post_upload(
            port, "/secure/upload", "avatar.jpg.html", "image/jpeg", sample.read_bytes(),
        )
        self.assertEqual(status, 415)

        solved = self.cyberlab("submit", "web-upload", workspace.flag("web-upload"))
        self.assertEqual(solved.returncode, 0, solved.stdout)
        self.assertIn("AP Cybersecurity alignment", solved.stdout)
        self.assertIn("extension", solved.stdout.lower())

    def test_learn_replays_the_debrief_without_starting_a_target(self):
        result = self.cyberlab("learn", "web-sqli")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("The vulnerability", result.stdout)
        self.assertIn("https://en.wikipedia.org/wiki/SQL_injection", result.stdout)
        self.assertIn("What you learned", result.stdout)
        self.assertIn("Why this was possible", result.stdout)
        self.assertIn("What this exercise shows about apps and systems", result.stdout)
        self.assertIn("Why it matters in practice", result.stdout)
        self.assertIn("Research more", result.stdout)
        self.assertIn("https://portswigger.net/web-security/sql-injection", result.stdout)
        self.assertIn("Try these commands", result.stdout)
        self.assertIn("How to defend", result.stdout)
        self.assertFalse(Workspace(self.home).state["targets"])

    def test_php_postmortem_has_after_lesson_paths_and_sources(self):
        result = self.cyberlab("learn", "php-core-lifecycle")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("After the lesson", result.stdout)
        self.assertIn("Beginner:", result.stdout)
        self.assertIn("Advanced:", result.stdout)
        self.assertIn("https://en.wikipedia.org/wiki/Dangling_pointer", result.stdout)
        self.assertIn("https://cwe.mitre.org/data/definitions/416.html", result.stdout)
        self.assertIn("CVE-2026-109618", result.stdout)
        self.assertFalse(Workspace(self.home).state["targets"])

    def test_php_postmortem_learning_page_includes_follow_up_when_solved(self):
        result = self.cyberlab("submit", "php-core-lifecycle", "REQUEST-B")
        self.assertEqual(result.returncode, 0, result.stdout)
        page = (self.home / "learn.html").read_text(encoding="utf-8")
        self.assertIn("<h3>After the lesson</h3>", page)
        self.assertIn("Portfolio:", page)
        self.assertIn("https://github.com/php/php-src/security/advisories/", page)

    def test_learn_page_shows_solved_challenges_and_hides_unsolved_answers(self):
        page = self.home / "learn.html"
        empty = self.cyberlab("learn", "--no-open")
        self.assertEqual(empty.returncode, 0, empty.stderr)
        self.assertIn("Nothing solved yet", page.read_text(encoding="utf-8"))

        flag = Workspace(self.home).flag("web-sqli")
        solved = self.cyberlab("submit", "web-sqli", flag)
        self.assertEqual(solved.returncode, 0, solved.stdout)
        self.assertIn("learning page", solved.stdout)
        text = page.read_text(encoding="utf-8")
        self.assertIn("Vulnerability:</strong> SQL injection", text)
        self.assertIn('href="https://en.wikipedia.org/wiki/SQL_injection"', text)
        self.assertIn("Why this was possible", text)
        self.assertIn("The application joined user input directly into SQL text", text)
        self.assertIn("What this exercise shows about apps and systems", text)
        self.assertIn(REGISTRY["web-sqli"].software_lesson, text)
        self.assertIn("Research more", text)
        self.assertIn('href="https://portswigger.net/web-security/sql-injection"', text)
        self.assertIn("How to defend", text)
        # Unsolved challenges appear by title only, without the vulnerability name.
        self.assertIn("web-xss", text)
        self.assertNotIn(REGISTRY["web-xss"].vulnerability, text)

    def test_log_forensics_challenge_accepts_evidence_and_shows_ap_alignment(self):
        started = self.cyberlab("start", "web-log-forensics")
        self.assertEqual(started.returncode, 0, started.stderr)
        self.assertIn("access.log", started.stdout)

        challenge = REGISTRY["web-log-forensics"]
        answer = challenge._answer(Workspace(self.home))
        solved = self.cyberlab("submit", "web-log-forensics", answer)
        self.assertEqual(solved.returncode, 0, solved.stdout)
        self.assertIn("AP Cybersecurity alignment", solved.stdout)
        self.assertIn("Detect Attacks", solved.stdout)

    @unittest.skipUnless(os.name == "posix", "target process lifecycle is Linux-only")
    def test_start_twice_reuses_the_running_target(self):
        self.assertEqual(self.start(), self.start())

    @unittest.skipUnless(os.name == "posix", "target process lifecycle is Linux-only")
    def test_stop_stops_the_target(self):
        port = self.start()
        r = self.cyberlab("stop")
        self.assertIn("Stopped: webapp", r.stdout)
        deadline = time.monotonic() + 5
        while accepting(port) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertFalse(accepting(port), "web app still listening after stop")
        self.assertIn("Nothing was running", self.cyberlab("stop").stdout)

    def test_hints_come_one_at_a_time(self):
        first = self.cyberlab("hint", "web-sqli").stdout
        self.assertIn("Hint 1/", first)
        self.assertNotIn("Hint 2/", first)
        self.assertIn("Hint 2/", self.cyberlab("hint", "web-sqli").stdout)

    def test_unknown_challenge_suggests_close_match(self):
        r = self.cyberlab("start", "web-sqlx")
        self.assertEqual(r.returncode, 2)
        self.assertIn("web-sqli", r.stderr)

    def test_reset_deletes_the_workspace(self):
        self.start()
        r = self.cyberlab("reset", "--yes")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse((self.home / ".state.json").exists())


class TestReport(TempHome):
    def test_fresh_workspace(self):
        data = report.build(Workspace(self.home), name="Alex P")
        self.assertEqual((data["student"], data["solved"], data["total"]), ("Alex P", 0, len(REGISTRY)))
        self.assertTrue(all(not c["solved"] and c["hints_used"] == 0 for c in data["challenges"]))

    def test_solved_and_hints_are_reported(self):
        ws = Workspace(self.home)
        ws.record_hint("web-sqli", 99)  # more than exist: capped
        ws.mark_solved("web-sqli")
        row = next(c for c in report.build(ws)["challenges"] if c["id"] == "web-sqli")
        self.assertTrue(row["solved"] and row["solved_at"])
        self.assertEqual(row["hints_used"], row["hints_total"])
        self.assertIn("Solved 1 of", report.as_text(report.build(ws)))

    def test_default_name_is_the_login_name(self):
        self.assertEqual(report.build(Workspace(self.home))["student"], getpass.getuser())

    def test_workspace_id_is_stable_and_hides_the_secret(self):
        ws = Workspace(self.home)
        wid = report.workspace_id(ws)
        self.assertRegex(wid, r"^[0-9a-f]{10}$")
        self.assertEqual(report.workspace_id(Workspace(self.home)), wid)
        other = Path(tempfile.mkdtemp(prefix="cyberlab-test-"))
        self.addCleanup(shutil.rmtree, other, True)
        self.assertNotEqual(report.workspace_id(Workspace(other)), wid)
        data = report.build(ws)
        for text in (report.as_text(data), report.as_json(data)):
            self.assertNotIn(ws.state["secret"], text)
            self.assertNotIn(ws.state["secret"][:10], text)
            self.assertNotIn(ws.flag("web-sqli"), text)

    def test_cli_report_text_json_and_file(self):
        env = dict(os.environ, CYBERLAB_HOME=str(self.home), PYTHONPATH=str(V2))

        def run(*args):
            return subprocess.run([sys.executable, "-m", "cyberlab", "report", *args], env=env,
                                  cwd=V2, capture_output=True, text=True, timeout=30)

        r = run("--name", "Alex P")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Student:    Alex P", r.stdout)
        self.assertIn("web-sqli", r.stdout)
        self.assertNotIn("--name", r.stderr)

        out = self.home / "alex.json"
        r = run("--name", "Alex P", "--json", "-o", str(out))
        self.assertIn(f"Saved your report to {out}", r.stdout)
        self.assertEqual(json.loads(out.read_text())["student"], "Alex P")

        self.assertIn("--name", run().stderr)  # no name given: says how to set one


class TestChallengeDebriefs(TempHome):
    def test_every_challenge_has_a_practical_debrief_and_commands(self):
        ws = Workspace(self.home)
        for challenge in REGISTRY.values():
            with self.subTest(challenge=challenge.id):
                self.assertTrue(challenge.vulnerability.strip())
                self.assertTrue(challenge.root_cause.strip())
                self.assertTrue(challenge.software_lesson.strip())
                self.assertTrue(challenge.wiki.startswith("https://en.wikipedia.org/wiki/"))
                self.assertGreaterEqual(len(challenge.research), 2)
                for label, url in challenge.research:
                    self.assertTrue(label.strip())
                    self.assertTrue(url.startswith("https://"), url)
                self.assertTrue(challenge.learned.strip())
                self.assertTrue(challenge.real_world.strip())
                self.assertTrue(challenge.defend)
                self.assertTrue(challenge.snippets(ws))
                self.assertTrue(challenge.ap_unit)
                self.assertTrue(challenge.ap_topic)
                self.assertTrue(challenge.ap_skill)

    def test_web_log_answer_requires_the_correct_ip_and_evidence_line(self):
        challenge = REGISTRY["web-log-forensics"]
        ws = Workspace(self.home)
        details = challenge.setup(ws)
        self.assertIn("line number", details)
        answer = challenge._answer(ws)
        self.assertTrue(challenge.check(ws, answer))
        ip, line = answer.split(":")
        self.assertTrue(challenge.check(ws, f"{ip} line {line}"))
        self.assertFalse(challenge.check(ws, f"{ip}:{int(line) - 1}"))
        self.assertFalse(challenge.check(ws, "192.0.2.1:7"))
        # The start text must not give the line away.
        self.assertNotIn(f":{line}", details)
        log = (self.home / "web-log-forensics" / "access.log").read_text(encoding="utf-8").splitlines()
        self.assertIn("..%2f..%2fetc%2fpasswd", log[int(line) - 1])
        self.assertTrue(log[int(line) - 1].startswith(ip + " "))
        # It really is the first traversal: nothing earlier looks like one.
        for earlier in log[:int(line) - 1]:
            self.assertNotIn("..", earlier)
            self.assertNotIn("%2f", earlier)
        # The taught grep finds it: its first match is the evidence line.
        import re, shlex as _shlex
        cmd = _shlex.split(challenge.snippets(ws)[0][1])
        self.assertEqual(cmd[:2], ["grep", "-niE"])
        hits = [i for i, l in enumerate(log, 1) if re.search(cmd[2], l, re.I)]
        self.assertEqual(hits[0], int(line))
        # Hints don't give the line away either.
        self.assertFalse(any(f"line {line}" in h for h in challenge.hints))

    def test_log_challenges_start_with_grep_commands_for_their_generated_files(self):
        ws = Workspace(self.home)
        expected_logs = {
            "web-log-forensics": self.home / "web-log-forensics" / "access.log",
            "log-ssh-brute": self.home / "log-ssh-brute" / "auth.log",
            "log-web-scan": self.home / "log-web-scan" / "access.log",
            "log-sudo-esc": self.home / "log-sudo-esc" / "auth.log",
        }
        for challenge_id, log_path in expected_logs.items():
            with self.subTest(challenge=challenge_id):
                details = REGISTRY[challenge_id].setup(ws)
                self.assertIn("grep", details)
                self.assertIn(str(log_path), details)


class TestPHPPostmortem(TempHome):
    def setUp(self) -> None:
        super().setUp()
        self.ws = Workspace(self.home)
        self.challenge = REGISTRY["php-core-lifecycle"]

    def test_setup_requires_php_cli_without_creating_a_target(self):
        with mock.patch(
            "cyberlab.challenges.php_core_lifecycle.shutil.which",
            return_value=None,
        ):
            with self.assertRaisesRegex(RuntimeError, "PHP CLI is required"):
                self.challenge.setup(self.ws)

        self.assertFalse((self.home / "php-core-lifecycle").exists())
        self.assertFalse(self.ws.state["targets"])

    def test_setup_starts_loopback_site_and_copies_the_router(self):
        with mock.patch(
            "cyberlab.challenges.php_core_lifecycle.shutil.which",
            return_value="php",
        ), mock.patch(
            "cyberlab.challenges.php_core_lifecycle.targets.start",
            return_value=8093,
        ) as start:
            details = self.challenge.setup(self.ws)

        start.assert_called_once_with(self.ws, "phplifecycle")
        self.assertIn("Target: http://127.0.0.1:8093/", details)
        self.assertIn("does not reproduce a CVE", details)
        copied = self.home / "php-core-lifecycle" / "lifecycle_demo.php"
        self.assertEqual(
            copied.read_text(encoding="utf-8"),
            (V2 / "php-lesson" / "lifecycle_demo.php").read_text(encoding="utf-8"),
        )
        self.assertFalse(self.ws.state["targets"])

    def test_setup_reports_server_start_errors(self):
        with mock.patch(
            "cyberlab.challenges.php_core_lifecycle.shutil.which",
            return_value="php",
        ), mock.patch(
            "cyberlab.challenges.php_core_lifecycle.targets.start",
            side_effect=RuntimeError("server failed"),
        ):
            with self.assertRaisesRegex(RuntimeError, "server failed"):
                self.challenge.setup(self.ws)

    def test_php_server_command_is_loopback_only_and_uses_no_php_ini(self):
        from cyberlab import php_lifecycle_server

        router = self.ws.path("php-core-lifecycle", "lifecycle_demo.php")
        router.write_text("<?php\n", encoding="utf-8")
        server = mock.Mock()
        server.poll.return_value = 0
        server.wait.return_value = 0
        with mock.patch(
            "cyberlab.php_lifecycle_server.shutil.which",
            return_value="/usr/bin/php",
        ), mock.patch(
            "cyberlab.php_lifecycle_server.subprocess.Popen",
            return_value=server,
        ) as popen, mock.patch("cyberlab.php_lifecycle_server.signal.signal"):
            self.assertEqual(php_lifecycle_server._serve(8093, self.home), 0)

        command = popen.call_args.args[0]
        self.assertEqual(command[0], "/usr/bin/php")
        self.assertIn("-n", command)
        self.assertIn("allow_url_fopen=0", command)
        self.assertEqual(command[command.index("-S") + 1], "127.0.0.1:8093")
        self.assertEqual(popen.call_args.kwargs["stdin"], subprocess.DEVNULL)

    def test_answer_accepts_the_later_conceptual_request(self):
        self.assertTrue(self.challenge.check(self.ws, "REQUEST-B"))
        self.assertTrue(self.challenge.check(self.ws, "second request"))
        self.assertFalse(self.challenge.check(self.ws, "REQUEST-A"))

    def test_snippets_use_the_current_loopback_port_and_scenarios(self):
        with mock.patch(
            "cyberlab.challenges.php_core_lifecycle.targets.port_of",
            return_value=8093,
        ):
            snippets = self.challenge.snippets(self.ws)
        commands = [command for _, command in snippets]
        self.assertIn("curl -s http://127.0.0.1:8093/scenario/unreset", commands)
        self.assertIn("curl -s http://127.0.0.1:8093/scenario/fixed", commands)

    @unittest.skipUnless(
        shutil.which("php") and Path("/proc/self").exists(),
        "requires PHP CLI and Linux /proc",
    )
    def test_php_site_compares_scenarios_and_stops_cleanly(self):
        self.addCleanup(targets.stop_all, self.ws)
        details = self.challenge.setup(self.ws)
        match = re.search(r"http://127\.0\.0\.1:(\d+)/", details)
        self.assertIsNotNone(match)
        port = int(match.group(1))

        status, home = get_path(port, "/")
        self.assertEqual(status, 200)
        self.assertIn("/scenario/unreset", home)
        status, unreset = get_path(port, "/scenario/unreset")
        self.assertEqual(status, 200)
        self.assertIn("Request B observes leftover state: yes", unreset)
        status, fixed = get_path(port, "/scenario/fixed")
        self.assertEqual(status, 200)
        self.assertIn("Request B observes leftover state: no", fixed)

        self.assertEqual(targets.stop_all(self.ws), ["phplifecycle"])
        deadline = time.monotonic() + 5
        while accepting(port) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertFalse(accepting(port), "PHP loopback server survived cyberlab stop")


import struct  # noqa: E402

from cyberlab import pcap  # noqa: E402
from cyberlab.challenges import REGISTRY as _REG  # noqa: E402


def read_pcap(path):
    """Minimal pcap reader: list of dicts with src/dst ip, proto, ports, flags,
    dns query name, and tcp payload. Enough to prove a challenge's answer is in
    the capture without any third-party library."""
    data = Path(path).read_bytes()
    assert struct.unpack("<I", data[:4])[0] == 0xA1B2C3D4, "bad pcap magic"
    out, off = [], 24
    while off < len(data):
        incl = struct.unpack("<I", data[off + 8:off + 12])[0]
        frame = data[off + 16:off + 16 + incl]
        off += 16 + incl
        assert frame[12:14] == b"\x08\x00", "not IPv4"
        ihl = (frame[14] & 0x0F) * 4
        proto = frame[23]
        src = ".".join(str(b) for b in frame[26:30])
        dst = ".".join(str(b) for b in frame[30:34])
        l4 = 14 + ihl
        rec = {"src": src, "dst": dst, "proto": proto,
               "sport": struct.unpack("!H", frame[l4:l4 + 2])[0],
               "dport": struct.unpack("!H", frame[l4 + 2:l4 + 4])[0],
               "flags": 0, "dns": None, "payload": b""}
        if proto == pcap.PROTO_UDP and rec["dport"] == 53:
            q, i = [], l4 + 8 + 12  # skip UDP(8) + DNS header(12)
            while frame[i]:
                n = frame[i]; q.append(frame[i + 1:i + 1 + n].decode()); i += 1 + n
            rec["dns"] = ".".join(q)
        elif proto == pcap.PROTO_TCP:
            rec["flags"] = frame[l4 + 13]
            dataofs = (frame[l4 + 12] >> 4) * 4
            rec["payload"] = frame[l4 + dataofs:]
        out.append(rec)
    return out


class TestPcap(unittest.TestCase):
    def test_roundtrip(self):
        path = Path(tempfile.mkdtemp(prefix="cyberlab-test-")) / "c.pcap"
        self.addCleanup(shutil.rmtree, path.parent, True)
        pcap.write_pcap(str(path), [
            pcap.udp_dns(0.0, "10.0.0.5", "8.8.8.8", 5000, "google.com"),
            pcap.tcp_syn(0.1, "10.0.0.9", "10.0.0.5", 5001, 22),
            pcap.tcp_data(0.2, "10.0.0.5", "10.0.0.6", 5002, 80, "password=hunter2"),
        ])
        recs = read_pcap(path)
        self.assertEqual(recs[0]["dns"], "google.com")
        self.assertTrue(recs[1]["flags"] & pcap.SYN and not recs[1]["flags"] & pcap.ACK)
        self.assertIn(b"password=hunter2", recs[2]["payload"])


class TestNetworkChallenges(TempHome):
    def test_registered(self):
        for cid in ("net-http-creds", "net-port-scan", "net-dns-tunnel"):
            self.assertIn(cid, _REG)

    def test_http_creds_password_is_in_the_capture(self):
        ws = Workspace(self.home)
        c = _REG["net-http-creds"]
        out = c.setup(ws)
        path = out.split("Capture:", 1)[1].split("\n", 1)[0].strip()
        payloads = b"".join(r["payload"] for r in read_pcap(path))
        self.assertIn(c._password(ws).encode(), payloads)
        self.assertTrue(c.check(ws, c._password(ws)))
        self.assertTrue(c.check(ws, "  " + c._password(ws) + "\n"))
        self.assertFalse(c.check(ws, "N0rth-000000"))

    def test_port_scan_source_is_the_busiest_syn_sender(self):
        ws = Workspace(self.home)
        c = _REG["net-port-scan"]
        path = c.setup(ws).split("Capture:", 1)[1].split("\n", 1)[0].strip()
        from collections import defaultdict
        ports = defaultdict(set)
        for r in read_pcap(path):
            if r["proto"] == pcap.PROTO_TCP and r["flags"] & pcap.SYN and not r["flags"] & pcap.ACK:
                ports[r["src"]].add(r["dport"])
        busiest = max(ports, key=lambda ip: len(ports[ip]))
        self.assertEqual(busiest, c._scanner_ip(ws))
        self.assertTrue(c.check(ws, c._scanner_ip(ws)))
        self.assertFalse(c.check(ws, "10.0.0.1"))

    def test_dns_tunnel_domain_is_the_most_queried(self):
        ws = Workspace(self.home)
        c = _REG["net-dns-tunnel"]
        path = c.setup(ws).split("Capture:", 1)[1].split("\n", 1)[0].strip()
        from collections import Counter
        registered = Counter()
        for r in read_pcap(path):
            if r["dns"]:
                registered[".".join(r["dns"].split(".")[-2:])] += 1
        self.assertEqual(registered.most_common(1)[0][0], c._domain(ws))
        self.assertTrue(c.check(ws, c._domain(ws).upper() + "."))
        self.assertFalse(c.check(ws, "google.com"))


class TestLogChallenges(TempHome):
    """Each log challenge: the answer must be findable in the generated log,
    the way a student would grep for it."""

    def _log_path(self, cid):
        out = REGISTRY[cid].setup(Workspace(self.home))
        return Path(out.split("Log:", 1)[1].split("\n", 1)[0].strip())

    def test_ssh_brute_ip_is_the_busiest_failed_source(self):
        from collections import Counter
        c = REGISTRY["log-ssh-brute"]
        text = self._log_path("log-ssh-brute").read_text()
        fails = Counter(re.findall(r"Failed password .*? from ([0-9.]+)", text))
        self.assertEqual(fails.most_common(1)[0][0], c._attacker_ip(Workspace(self.home)))
        # and that IP eventually logs in
        self.assertIn(f"Accepted password for root from {c._attacker_ip(Workspace(self.home))}", text)
        self.assertTrue(c.check(Workspace(self.home), c._attacker_ip(Workspace(self.home))))
        self.assertFalse(c.check(Workspace(self.home), "10.0.0.20"))

    def test_web_scan_secret_path_is_the_only_scanner_200(self):
        c = REGISTRY["log-web-scan"]
        text = self._log_path("log-web-scan").read_text()
        hits = re.findall(r'curl.*', text)  # scanner lines use curl UA
        got200 = [re.search(r'"GET (\S+) HTTP/1.1" 200', ln) for ln in text.splitlines() if "curl" in ln]
        paths = [m.group(1) for m in got200 if m]
        self.assertEqual(paths, [c._secret_path(Workspace(self.home))])
        self.assertTrue(c.check(Workspace(self.home), c._secret_path(Workspace(self.home))))
        self.assertTrue(c.check(Workspace(self.home), c._secret_path(Workspace(self.home)).rstrip("/")))
        self.assertFalse(c.check(Workspace(self.home), "/admin"))

    def test_sudo_esc_user_is_the_non_admin_who_got_root(self):
        c = REGISTRY["log-sudo-esc"]
        text = self._log_path("log-sudo-esc").read_text()
        culprit = c._culprit(Workspace(self.home))
        self.assertRegex(text, rf"sudo: {culprit} : .*COMMAND=/bin/bash")
        self.assertIn(f"session opened for user root by {culprit}", text)
        for admin in ("alice", "dsingh"):
            self.assertNotRegex(text, rf"sudo: {admin} : .*COMMAND=/bin/bash")
        self.assertTrue(c.check(Workspace(self.home), culprit.upper()))
        self.assertFalse(c.check(Workspace(self.home), "alice"))


@unittest.skipUnless(Path("/proc/self").exists(), "needs /proc (Linux) to tell processes apart")
class TestStopIsSafe(TempHome):
    def test_stop_never_kills_an_unrelated_process(self):
        sleeper = subprocess.Popen(["sleep", "30"])

        def stop_sleeper():
            if sleeper.poll() is None:
                sleeper.kill()
            sleeper.wait()

        self.addCleanup(stop_sleeper)
        ws = Workspace(self.home)
        ws.state["targets"]["webapp"] = {"pid": sleeper.pid, "port": 1}  # e.g. a reused pid
        ws.save()
        self.assertEqual(targets.stop_all(ws), [])
        self.assertIsNone(sleeper.poll(), "stop killed a process that wasn't ours")


class TestDictJohn(TempHome):
    """Logic tests for the John the Ripper dictionary-attack challenge."""

    def _paths(self, ws, details):
        lines = details.splitlines()
        hash_path = lines[0].split("Hash file: ", 1)[1].strip()
        word_path = lines[1].split("Wordlist:  ", 1)[1].strip()
        return hash_path, word_path

    def test_setup_writes_wordlist_and_hash(self):
        ws = Workspace(self.home)
        c = REGISTRY["dict-john"]
        details = c.setup(ws)
        hash_path, word_path = self._paths(ws, details)
        self.assertTrue(Path(hash_path).exists(), hash_path)
        self.assertTrue(Path(word_path).exists(), word_path)

        # The password is in the wordlist.
        words = Path(word_path).read_text().split()
        pw = c._password(ws)
        self.assertIn(pw, words)

        # Every account is represented, and its hash matches one word in the list.
        hashes = dict(line.split(":", 1) for line in Path(hash_path).read_text().splitlines())
        self.assertEqual(set(hashes), {"admin", "alice", "bob"})
        self.assertEqual(hashes["admin"], c._hash(ws))
        for user in hashes:
            self.assertIn(c._user_password(ws, user), words)
            self.assertEqual(hashes[user], c._hash(ws, user))

    def test_setup_quotes_paths_in_commands(self):
        ws = Workspace(self.home / "student files")
        c = REGISTRY["dict-john"]
        details = c.setup(ws)
        hash_path, word_path = self._paths(ws, details)
        commands = [shlex.split(line.strip()) for line in details.splitlines()
                    if line.strip().startswith("john ")]

        # No --format: Ubuntu's John (the core build) has no raw-md5 and detects $1$ itself.
        self.assertEqual(commands[0], ["john", f"--wordlist={word_path}", hash_path])
        self.assertEqual(commands[1], ["john", "--show", hash_path])

    def test_md5_crypt_matches_openssl(self):
        from cyberlab.challenges.dict_john import md5_crypt
        # Each expected value is the output of: openssl passwd -1 -salt <salt> <password>
        for (pw, salt), expected in MD5_CRYPT_VECTORS.items():
            with self.subTest(pw=pw):
                self.assertEqual(md5_crypt(pw, salt), expected)

    def test_check_accepts_correct_and_rejects_wrong(self):
        ws = Workspace(self.home)
        c = REGISTRY["dict-john"]
        pw = c._password(ws)
        self.assertTrue(c.check(ws, pw))
        self.assertTrue(c.check(ws, "  " + pw + "\n"))
        self.assertFalse(c.check(ws, "wrongpassword"))
        self.assertFalse(c.check(ws, ""))


class TestHttpAuth(TempHome):
    """Logic tests for the dictionary-attack login target (separate from web-sqli)."""

    def setUp(self):
        super().setUp()
        self.ws = Workspace(self.home)
        import cyberlab.httpauth as _ha

        self.server = _ha.make_server(0, self.ws)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def test_listens_on_loopback_only(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")

    def test_login_form(self):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/login", timeout=5) as r:
            self.assertIn('name="username"', r.read().decode())

    def test_wrong_password_is_rejected(self):
        # 200 with the failure text, not 401: Hydra's http-post-form needs that.
        status, body = post_login(self.port, "admin", "guess")
        self.assertEqual(status, 200)
        self.assertIn("Invalid username or password", body)
        self.assertNotIn("FLAG{", body)

    def test_correct_password_shows_the_flag(self):
        _, pw = __import__("cyberlab.httpauth", fromlist=["make_credentials"]).make_credentials(self.ws)
        status, body = post_login(self.port, "admin", pw)
        self.assertEqual(status, 200)
        self.assertIn(self.ws.flag("dict-hydra"), body)
        self.assertIn("Welcome back, admin", body)
        # hydra's F= test: if the success page contains the failure text, hydra
        # treats the right password as wrong and reports 0 valid passwords.
        self.assertNotIn("Invalid username or password", body)
        self.assertIn("Why it matters in practice", body)
        self.assertIn("How to defend", body)


class TestDictHydra(TempHome):
    """Logic tests for the Hydra dictionary-attack challenge."""

    def test_password_matches_httpauth_target(self):
        # dict-hydra and httpauth must derive the same password so Hydra's
        # recovered password is the answer this challenge expects.
        import cyberlab.httpauth as ha

        ws = Workspace(self.home)
        _, pw = ha.make_credentials(ws)
        c = REGISTRY["dict-hydra"]
        self.assertEqual(c._password(ws), pw)

    def test_setup_quotes_form_and_wordlist_for_the_shell(self):
        ws = Workspace(self.home / "student files")
        c = REGISTRY["dict-hydra"]
        with mock.patch("cyberlab.challenges.dict_hydra.targets.start", return_value=8091) as start:
            details = c.setup(ws)

        command = next(line.strip() for line in details.splitlines()
                       if line.strip().startswith("hydra "))
        args = shlex.split(command)
        form = "/login:username=^USER^&password=^PASS^:F=Invalid username or password"
        module_index = args.index("http-post-form")

        start.assert_called_once_with(ws, "httpauth")
        self.assertEqual(args[args.index("-P") + 1], str(ws.path("dict-hydra", "wordlist.txt")))
        self.assertEqual(args[module_index + 1], form)
        self.assertEqual(module_index + 2, len(args))
        self.assertIn("grep -c 'POST /login'", details)
        self.assertIn(str(ws.home / "logs" / "httpauth.log"), details)

    def test_check_accepts_correct_and_rejects_wrong(self):
        ws = Workspace(self.home)
        c = REGISTRY["dict-hydra"]
        pw = c._password(ws)
        self.assertTrue(c.check(ws, pw))
        self.assertTrue(c.check(ws, "  " + pw + "\n"))
        self.assertFalse(c.check(ws, "wrongpassword"))
        self.assertFalse(c.check(ws, ""))


class TestWebDirs(TempHome):
    """Logic tests for the webdirs target (separate from webapp and httpauth)."""

    def setUp(self):
        super().setUp()
        import cyberlab.webdirs as _wd

        self.ws = Workspace(self.home)
        self.server = _wd.make_server(0, self.ws)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def test_listens_on_loopback_only(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")

    def test_public_pages_return_200(self):
        for path in ("/", "/about"):
            status, body = self._get(path)
            self.assertEqual(status, 200, path)

    def test_admin_is_forbidden(self):
        status, body = self._get("/admin")
        self.assertEqual(status, 403)
        self.assertNotIn(self.ws.flag("web-gobuster"), body)

    def test_unlinked_directory_exposes_backup_not_flag_on_listing(self):
        from cyberlab import wordlists

        leftover = wordlists.hidden_directory(self.ws)
        status, body = self._get("/" + leftover)
        self.assertEqual(status, 200)
        self.assertIn("db-backup.sql", body)
        self.assertIn("Why it matters in practice", body)
        self.assertIn("How to defend", body)
        self.assertNotIn(self.ws.flag("web-gobuster"), body)

        status, body = self._get("/" + leftover + "/db-backup.sql")
        self.assertEqual(status, 200)
        self.assertIn(self.ws.flag("web-gobuster"), body)

    def test_unknown_path_is_404(self):
        status, _ = self._get("/no-such-dir")
        self.assertEqual(status, 404)

    def _get(self, path):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{self.port}{path}", timeout=5) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()


class TestWebGobuster(TempHome):
    """Logic tests for the gobuster directory-enumeration challenge."""

    def test_setup_writes_wordlist_with_hidden_dir(self):
        ws = Workspace(self.home)
        c = REGISTRY["web-gobuster"]
        with mock.patch("cyberlab.challenges.web_gobuster.targets.start", return_value=8092):
            details = c.setup(ws)
        wl_line = [l for l in details.splitlines() if l.startswith("Wordlist:")][0]
        wl_path = wl_line.split("Wordlist:", 1)[1].strip()
        self.assertTrue(Path(wl_path).exists(), wl_path)
        words = Path(wl_path).read_text().split()
        self.assertIn("admin", words)
        self.assertTrue(len(words) > 3, "wordlist should include decoys")

    def test_check_accepts_flag_and_rejects_wrong(self):
        ws = Workspace(self.home)
        c = REGISTRY["web-gobuster"]
        flag = ws.flag("web-gobuster")
        self.assertTrue(c.check(ws, flag))
        self.assertTrue(c.check(ws, "  " + flag + "\n"))
        self.assertFalse(c.check(ws, "FLAG{nope}"))
        self.assertFalse(c.check(ws, ""))


class TestNetNmap(TempHome):
    """Logic tests for the nmap service-detection challenge."""

    def test_setup_and_check_use_the_started_port(self):
        ws = Workspace(self.home)
        c = REGISTRY["net-nmap"]
        with mock.patch("cyberlab.challenges.net_nmap.targets.start", return_value=9000):
            details = c.setup(ws)
        base = 9000
        self.assertIn(f"{base}-{base + 99}", details)
        self.assertTrue(c.check(ws, ws.flag("net-nmap")))
        self.assertTrue(c.check(ws, "  " + ws.flag("net-nmap") + "\n"))
        self.assertFalse(c.check(ws, "1,2,3"))
        self.assertFalse(c.check(ws, ""))


if __name__ == "__main__":
    unittest.main()
