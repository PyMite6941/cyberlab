# cyberlab expansion roadmap

The v2 challenge range is the only supported application. Its core loop is:
start an isolated local target or create an exercise file, investigate it with
standard tools, then submit an answer for immediate feedback.

## Current baseline

- Sixteen challenges across web, network, password-audit and log-analysis tracks, with local
  HTTP targets or synthetic packet captures.
- Practical debriefs after successful submissions and through `cyberlab learn`,
  including reusable commands, defensive guidance and AP Cybersecurity mapping.
- Per-workspace flags, hints, progress, target lifecycle, and text/JSON reports.
- Python standard library runtime and offline tests.
- Optional Linux Mint 22.x offline tools pack.

## Recommended next steps

1. **Verify every lab with the bundled tools, automatically.** Several labs
   passed the unit tests but couldn't be solved with the real tools (no
   raw-md5 in Ubuntu's John, hydra's F= text on the success page, nmap -sV not
   recognising a made-up Server header, a taught grep that missed the encoded
   traversal). Add a CI job that installs the bundle on Ubuntu 24.04 and runs
   each challenge's taught commands end to end, then submits the result.
2. **Improve class operations:** a `cyberlab roster` command that combines
   students' `report --json` files into one table, difficulty filtering in
   `list`, and an optional teacher-signed report (an HMAC keyed by a class
   secret) so hand-ins can be checked. Until then, reports stay explicitly
   not tamper-proof.
3. **Harder variants of existing labs:** most labs are easy. Add medium/hard
   twins that remove the scaffolding: a blind SQL injection, an XSS behind a
   naive filter, a rule-based crack where the password isn't in the list as-is,
   and hydra against a login with a CSRF token.
4. **Close AP CED gaps:** Unit 3 (cleartext FTP/Telnet credentials, ARP
   spoofing evidence in a pcap), Unit 4 (a device hardening/audit lab:
   world-writable files, SUID binaries, default creds), Unit 5 (SSRF).
   Unit 2 (physical security) suits a log lab: badge-reader records showing
   tailgating.
5. **Expand deployment coverage only with tests:** retain Linux Mint as the
   supported baseline; add other platforms only after target start/stop,
   workspace paths, and installer behavior are verified there.

## Guardrails for new labs

- Keep vulnerable targets bound to `127.0.0.1`; never add real-world scanning
  or third-party network callbacks to the default experience.
- Use synthetic datasets and per-workspace answers; don't put real credentials
  or student data in the repository.
- Add unit tests for the checker and an end-to-end CLI test for each new
  challenge. Check that target shutdown and workspace cleanup work as expected.
- Add AP unit/topic/skill metadata to each challenge, cite concrete log or
  packet evidence in detection labs, and lead mitigations with application or
  identity controls before infrastructure controls.
- Keep optional tools clearly separated from the standard-library runtime and
  document any platform or school-policy requirements.

See [v2/DESIGN.md](v2/DESIGN.md) for the architecture and existing milestones.
