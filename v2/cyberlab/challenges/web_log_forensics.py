"""web-log-forensics: cite the first directory-traversal attempt in a log.

setup() writes a synthetic access log of ordinary traffic. One address does a
little reconnaissance, then requests ../../etc/passwd (URL-encoded) and
/etc/shadow. Where that first traversal lands differs per student, so the
answer, IP:line, has to come from the student's own log.
"""

from __future__ import annotations

import random
import shlex
from datetime import datetime, timedelta
from typing import List, Tuple

from cyberlab.challenges import Challenge, register
from cyberlab.workspace import Workspace

VISITORS = ["203.0.113.12", "203.0.113.18", "198.51.100.23", "198.51.100.40", "203.0.113.77"]
PAGES = [("/", 512), ("/products", 891), ("/products?id=4", 655), ("/search?q=tea", 340),
         ("/about", 288), ("/contact", 301), ("/static/site.css", 1204), ("/static/logo.png", 5310),
         ("/cart", 422), ("/products?id=11", 702)]
TOTAL_LINES = 48


class WebLogForensics(Challenge):
    def _attacker_ip(self, ws: Workspace) -> str:
        octet = 10 + int(ws.derive("web-log-forensics:source", 4), 16) % 240
        return f"192.0.2.{octet}"

    def _evidence_line(self, ws: Workspace) -> int:
        """1-based line number of the first traversal request (between 9 and 38)."""
        return 9 + int(ws.derive("web-log-forensics:line", 4), 16) % 30

    def _lines(self, ws: Workspace) -> List[str]:
        attacker = self._attacker_ip(ws)
        evidence = self._evidence_line(ws)
        rng = random.Random(int(ws.derive("web-log-forensics:traffic", 8), 16))
        # The attacker's requests, by line number: two probes, then the traversals.
        planned = {
            evidence - 4: (attacker, "/robots.txt", 200, 64),
            evidence - 2: (attacker, "/favicon.ico", 404, 128),
            evidence: (attacker, "/download?file=..%2f..%2fetc%2fpasswd", 400, 72),
            evidence + 1: (attacker, "/download?file=..%2f..%2f..%2fetc%2fshadow", 400, 72),
        }
        when = datetime(2026, 11, 13, 9, 14, 2)
        lines = []
        for n in range(1, TOTAL_LINES + 1):
            if n in planned:
                ip, path, status, size = planned[n]
            else:
                ip = rng.choice(VISITORS)
                path, size = rng.choice(PAGES)
                status = 200
            lines.append(f'{ip} - - [{when:%d/%b/%Y:%H:%M:%S} +0000] '
                         f'"GET {path} HTTP/1.1" {status} {size}')
            when += timedelta(seconds=rng.randint(1, 6))
        return lines

    def setup(self, ws: Workspace) -> str:
        path = ws.path("web-log-forensics", "access.log")
        path.write_text("\n".join(self._lines(ws)) + "\n", encoding="utf-8")
        log = shlex.quote(str(path))
        return (
            f"Access log: {path}\n"
            "Try this grep command to find traversal indicators with line numbers:\n"
            f"  grep -niE '(\\.\\./|\\.\\.%2f|%2e%2e|etc(/|%2f)passwd)' {log}\n"
            "Identify the source IP making the first directory-traversal request and "
            "cite its line number. Submit as IP:LINE, for example 198.51.100.4:12\n"
            "The log is synthetic; the request is evidence to analyze, not a live attack."
        )

    def _answer(self, ws: Workspace) -> str:
        return f"{self._attacker_ip(ws)}:{self._evidence_line(ws)}"

    def check(self, ws: Workspace, answer: str) -> bool:
        normalized = answer.strip().lower().replace(" line ", ":").replace(" ", "")
        return normalized == self._answer(ws)

    def snippets(self, ws: Workspace) -> List[Tuple[str, str]]:
        log = shlex.quote(str(ws.home / "web-log-forensics" / "access.log"))
        n = self._evidence_line(ws)
        return [
            ("Find traversal indicators and keep their line numbers. Attackers URL-encode "
             "the slash (%2f) or the dots (%2e), so search for every spelling",
             f"grep -niE '(\\.\\./|\\.\\.%2f|%2e%2e|etc(/|%2f)passwd)' {log}"),
            ("Show the cited evidence line with the lines around it",
             f"sed -n '{n - 4},{n + 1}p' {log} | nl -ba -v{n - 4}"),
            ("Count requests by source address to compare activity",
             f"awk '{{print $1}}' {log} | sort | uniq -c | sort -rn"),
        ]


register(WebLogForensics(
    id="web-log-forensics",
    title="Web access-log forensics",
    track="logs",
    difficulty="easy",
    goal=("Investigate a synthetic web access log. Identify the source IP making the "
          "first directory-traversal request and cite its exact line number."),
    hints=[
        "Use grep -n to find requests containing ../ or its URL-encoded forms (..%2f, "
        "%2e%2e), or a sensitive path such as etc/passwd (the / may be encoded as %2f too).",
        "Compare the source IP on suspicious lines with nearby ordinary requests.",
        "grep -n prints each match's line number first: '<line>:192.0.2.9 - - ...' shows "
        "the matching line number before the log entry. "
        "Take the earliest match and submit its IP and line number as IP:LINE.",
    ],
    tools=["grep", "awk", "sed"],
    vulnerability="Directory (path) traversal",
    root_cause=("The synthetic log records a traversal attempt aimed at a sensitive file, "
                "but its HTTP 400 response means this request was rejected. In a vulnerable "
                "file handler, the root cause would be accepting a user-supplied path "
                "without resolving and confining it to an allowed directory."),
    software_lesson=("This exercise shows both how unsafe path handling can threaten files "
                     "and how incident responders must separate an attempted attack from "
                     "a successful one. Validate paths against an allowed base and use "
                     "status codes plus application and host evidence to establish impact."),
    wiki="https://en.wikipedia.org/wiki/Path_traversal_attack",
    research=[
        ("PortSwigger: path traversal",
         "https://portswigger.net/web-security/file-path-traversal"),
        ("OWASP: path traversal",
         "https://owasp.org/www-community/attacks/Path_Traversal"),
    ],
    learned=("You used a specific access-log entry as evidence: one line contains an "
             "encoded traversal sequence (..%2f is ../) aimed at /etc/passwd. The same "
             "address probed robots.txt just before, which is typical reconnaissance. The source IP "
             "and request line together support the finding; a 400 response shows this "
             "request was rejected, not that data was successfully read."),
    real_world=("Web logs help responders distinguish probing from successful access and "
                "reconstruct timelines. A suspicious request alone is an indicator to "
                "investigate, not proof of compromise; correlate status codes, application "
                "logs and file or endpoint telemetry."),
    defend=[
        "Resolve requested files against an allowed base directory and reject paths that "
        "escape it; prefer fixed resource identifiers over user-supplied file paths.",
        "Record request IDs and relevant outcomes so responders can correlate web and "
        "application events.",
        "Preserve logs with access controls and reliable timestamps, and define retention "
        "before an incident occurs.",
        "Use detection and blocking controls as additional layers, not a replacement for "
        "safe path handling.",
    ],
    ap_unit="Unit 5",
    ap_topic="5.6 Detecting Attacks on Data and Applications",
    ap_skill=["Detect Attacks", "Analyze Risk", "Mitigate Risk"],
))
