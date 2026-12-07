"""PHP core request-lifecycle postmortem with a safe loopback-only demo."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import List, Tuple

from cyberlab import targets
from cyberlab.challenges import Challenge, register
from cyberlab.workspace import Workspace

_SITE = Path(__file__).resolve().parents[2] / "php-lesson" / "lifecycle_demo.php"


class PhpCoreLifecycle(Challenge):
    def setup(self, ws: Workspace) -> str:
        php = shutil.which("php")
        if php is None:
            raise RuntimeError(
                "PHP CLI is required. On Linux Mint, install it with "
                "'sudo apt install php-cli', then run 'sh php-lesson/setup.sh'."
            )

        script = ws.path(self.id, "lifecycle_demo.php")
        script.write_text(_SITE.read_text(encoding="utf-8"), encoding="utf-8")
        port = targets.start(ws, "phplifecycle")

        return (
            f"Target: http://127.0.0.1:{port}/\n"
            f"PHP CLI: {php}\n"
            "Compare /scenario/unreset with /scenario/fixed.\n"
            "The demo binds only to 127.0.0.1 and uses ordinary strings; it does not "
            "reproduce a CVE or carry state across real HTTP requests."
        )

    def check(self, ws: Workspace, answer: str) -> bool:
        normalized = " ".join(answer.lower().replace("-", " ").split())
        return ws.matches_flag(self.id, answer) or normalized in {"request b", "second request"}

    def snippets(self, ws: Workspace) -> List[Tuple[str, str]]:
        url = f"http://127.0.0.1:{targets.port_of(ws, 'phplifecycle')}"
        return [
            ("Open the PHP lifecycle lesson", f"curl -i {url}/"),
            ("Observe the conceptual state without a boundary reset",
             f"curl -s {url}/scenario/unreset"),
            ("Compare with the corrected reset at the boundary",
             f"curl -s {url}/scenario/fixed"),
            ("Check the installed PHP CLI version", "php --version"),
        ]


register(PhpCoreLifecycle(
    id="php-core-lifecycle",
    title="PHP request-lifecycle security postmortem",
    track="web",
    difficulty="medium",
    goal=("Open both local PHP scenarios and compare the modeled request boundary. "
          "Identify which conceptual request observes the leftover marker when reset is "
          "omitted. Submit REQUEST-B."),
    hints=[
        "Open /scenario/unreset and /scenario/fixed on the printed 127.0.0.1 URL.",
        "Compare what request A stores with what request B observes in each page.",
        "Submit REQUEST-B. The app simulates both phases inside one page response using ordinary strings.",
    ],
    tools=["PHP CLI", "curl"],
    vulnerability="Use-after-free risk in PHP core request-state lifecycle",
    root_cause=("The October 2026 advisories describe exceptional request paths where internal "
                "state could remain invalid or stale across a worker's request boundary. "
                "This lesson's model represents that state only as ordinary strings."),
    software_lesson=("Resource ownership must be reset on every exit path, including fatal errors "
                     "and cleanup. A later request must never consume state owned by an earlier "
                     "request after its lifetime has ended."),
    wiki="https://en.wikipedia.org/wiki/Dangling_pointer",
    research=[
        ("PHP advisory: CVE-2026-109618",
         "https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w"),
        ("PHP advisory: CVE-2026-109619",
         "https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp"),
        ("PHP: October 2026 security releases",
         "https://www.php.net/archive/2026.php#2026-10-21-5"),
        ("MITRE CWE-416: Use After Free",
         "https://cwe.mitre.org/data/definitions/416.html"),
        ("PHP manual: Session upload progress",
         "https://www.php.net/manual/en/session.upload-progress.php"),
    ],
    learned=("You compared two conceptual request-lifecycle scenarios: without a reset, "
             "request B observes request A's marker; with the boundary reset, it does not. "
             "The PHP page simulates these phases inside one response using ordinary strings, "
             "not state that persists across actual HTTP requests, invalid memory, or an exploit."),
    real_world=("CVE-2026-109618 and CVE-2026-109619 were critical PHP core issues announced "
                "in October 2026. Their impact depended on runtime version, server interface, "
                "configuration and request lifecycle. The exercise distinguishes advisory "
                "evidence from a live test and does not claim that a local PHP CLI is exploitable."),
    defend=[
        "Upgrade to a PHP release containing the fixes and restart affected workers. The "
        "October upstream first-fixed releases were 8.2.35, 8.3.36, 8.4.27 and 8.5.12; "
        "later releases in those branches also contain the fixes.",
        "Check the operating-system vendor's security notice because distributions may "
        "backport fixes without changing PHP's upstream version string.",
        "Disabling session upload progress can reduce the specific CVE-2026-109619 path "
        "when the feature is unnecessary, but it does not fix every stale-state path.",
        "Treat configuration mitigations as temporary risk reduction, not a replacement "
        "for upgrading to a fixed release.",
    ],
    after_lesson=[
        "Beginner: explain in your own words why request B must not use state owned by request A.",
        "Practitioner: record your PHP CLI version and the vendor advisory you used to verify "
        "its patch status; do not rely on the version string alone.",
        "Advanced: compare the two advisories' producer, consumer, affected server interfaces "
        "and limits of the configuration mitigations.",
        "Portfolio: write a short incident note separating confirmed advisory facts, local "
        "simulation evidence and conclusions you cannot draw from this exercise.",
    ],
    ap_unit="Unit 5",
    ap_topic="5.1 Application and Data Vulnerabilities and Attacks; 5.5 Protecting Applications",
    ap_skill=["Analyze Risk", "Mitigate Risk", "Detect Attacks"],
))
