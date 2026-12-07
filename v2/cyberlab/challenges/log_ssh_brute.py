"""log-ssh-brute: find the IP that brute-forced SSH."""

from __future__ import annotations

import random
import shlex
from typing import List, Tuple

from cyberlab import logs
from cyberlab.challenges import Challenge, register
from cyberlab.workspace import Workspace

USERS = ["root", "admin", "ubuntu", "git", "postgres", "test", "oracle", "pi"]


class LogSshBrute(Challenge):
    def _attacker_ip(self, ws: Workspace) -> str:
        n = int(ws.derive("log-ssh-brute:ip", 4), 16) % 250 + 2
        return f"203.0.113.{n}"

    def setup(self, ws: Workspace) -> str:
        rng = random.Random(ws.derive("log-ssh-brute:seed"))
        attacker = self._attacker_ip(ws)
        lines = []
        # A bit of normal, successful logins from staff workstations.
        for _ in range(8):
            t = rng.uniform(0, 3600)
            ip = f"10.0.0.{rng.randint(20, 40)}"
            lines.append((t, f"{logs.syslog_time(t)} {logs.HOST} sshd[{rng.randint(1000, 9999)}]: "
                             f"Accepted password for alice from {ip} port {rng.randint(40000, 60000)} ssh2"))
        # The brute force: one IP, dozens of failures against many usernames...
        start = rng.uniform(1200, 2000)
        for i in range(60):
            t = start + i * rng.uniform(0.3, 1.2)
            user = rng.choice(USERS)
            tag = "Failed password for " + (user if user == "root" else f"invalid user {user}")
            lines.append((t, f"{logs.syslog_time(t)} {logs.HOST} sshd[{rng.randint(1000, 9999)}]: "
                             f"{tag} from {attacker} port {rng.randint(40000, 60000)} ssh2"))
        # ...and then it gets in.
        t = start + 60 * 1.2 + 1
        lines.append((t, f"{logs.syslog_time(t)} {logs.HOST} sshd[{rng.randint(1000, 9999)}]: "
                         f"Accepted password for root from {attacker} port {rng.randint(40000, 60000)} ssh2"))
        path = ws.path("log-ssh-brute", "auth.log")
        logs.write_log(path, lines)
        log = shlex.quote(str(path))
        return (f"Log: {path}\n"
                "Try these grep commands to compare failed and successful logins:\n"
                f"  grep -n 'Failed password' {log}\n"
                f"  grep 'Failed password' {log} | grep -oE 'from [0-9.]+' | sort | uniq -c | sort -rn | head\n"
                f"  grep -n 'Accepted password' {log}\n"
                "An attacker guessed an SSH password by trying over and over. "
                "Submit the IP address they came from.")

    def check(self, ws: Workspace, answer: str) -> bool:
        return answer.strip() == self._attacker_ip(ws)

    def snippets(self, ws: Workspace) -> List[Tuple[str, str]]:
        log = shlex.quote(str(ws.home / "log-ssh-brute" / "auth.log"))
        return [
            ("Pull out the failed SSH logins", f"grep 'Failed password' {log}"),
            ("Rank failed attempts by source IP",
             f"grep 'Failed password' {log} | grep -oE 'from [0-9.]+' | sort | uniq -c | sort -rn"),
            ("Confirm that source eventually got in", f"grep 'Accepted password' {log}"),
        ]


register(LogSshBrute(
    id="log-ssh-brute",
    title="SSH brute force in auth.log",
    track="logs",
    difficulty="easy",
    goal=("The SSH server's auth.log is full of login attempts. One IP tried many "
          "passwords until it got in. Submit that attacker's IP address."),
    hints=[
        "Failed logins look like 'Failed password ... from <IP>'. Pull those out with grep.",
        "Count the failures per source IP; one address dwarfs the rest.",
        "grep 'Failed password' auth.log | grep -oE 'from [0-9.]+' | sort | uniq -c | sort -rn | head",
    ],
    tools=["grep", "awk", "sort"],
    vulnerability="SSH password guessing (brute force) with no lockout",
    root_cause=("The synthetic scenario permits repeated password attempts and includes a "
                "guessable account password; one source eventually succeeds. The log is "
                "evidence of the scenario, not proof about a real server."),
    software_lesson=("This exercise shows how event records can reveal a sequence that "
                     "one line alone would miss: repeated failures followed by a success. "
                     "Authentication systems need layered protections, and incident "
                     "analysis should correlate source, account, time, and later activity."),
    wiki="https://en.wikipedia.org/wiki/Brute-force_attack",
    research=[
        ("MITRE ATT&CK: brute force",
         "https://attack.mitre.org/techniques/T1110/"),
        ("OpenSSH: sshd authentication configuration",
         "https://man.openbsd.org/sshd_config"),
    ],
    learned=("You separated failed from successful SSH logins and ranked failures by "
             "source address to find one host that guessed passwords repeatedly and then "
             "succeeded — the signature of a brute-force attack in auth.log."),
    real_world=("Exposed SSH is a constant target for password guessing. Auth logs are the "
                "primary evidence; a spike of failures from one source followed by an accept "
                "is strong, but not conclusive on its own — correlate with the account, time "
                "and later activity before calling it a compromise."),
    defend=[
        "Disable password auth in favour of keys, and never expose SSH broadly.",
        "Rate-limit and lock out repeated failures (fail2ban) and alert on failure spikes.",
        "Review a success that follows many failures from the same source as a likely breach.",
    ],
    ap_unit="Unit 5",
    ap_topic="5.6 Detecting Attacks on Data and Applications",
    ap_skill=["Detect Attacks", "Analyze Risk"],
))
