# PHP security postmortem lesson

This lesson examines the critical PHP core issues announced on
21 October 2026:

- **CVE-2026-109618:** request state could be left invalid when out-of-memory
  handling interrupted initialization or cleanup.
- **CVE-2026-109619:** request-owned global state could remain stale across
  requests handled by the same worker. Session upload progress is one
  documented path; this is not an authentication bypass.

The lesson is a postmortem and safe lifecycle simulation, not an exploit lab.
It starts the installed PHP CLI's built-in server bound only to `127.0.0.1`.
It will not start an affected PHP version, send exploit requests, or reproduce
memory corruption. Each page simulates two conceptual phases using ordinary
strings within one response; no state carries across actual HTTP requests.
Students compare the two scenarios, then use
`cyberlab submit php-core-lifecycle REQUEST-B` to open the debrief.

## Learning goals

Students should be able to:

1. Distinguish application authentication bugs from PHP runtime memory-safety
   vulnerabilities.
2. Explain how request-owned state can outlive a request in a persistent worker,
   and why cleanup and exceptional paths matter.
3. Use vendor advisories to identify affected and fixed release branches.
4. Explain that upgrading to a fixed release is the complete remediation;
   configuration changes only reduce exposure to specific paths.

## Lesson sequence

1. **Scope and vocabulary:** define request, worker, request-owned state, stale
   state, and use-after-free; read the localhost-only classroom boundary.
2. **Advisory reading:** students compare the two CVEs, affected versions,
   patch versions, and the difference between confirmed impact and mitigation.
3. **Request-lifecycle model:** open `/scenario/unreset` and `/scenario/fixed`
   on the local PHP demo. Compare the modeled request A marker, the boundary
   reset, and request B's observation. The simulation uses ordinary strings;
   it does not allocate, free, or access invalid memory.
4. **Evidence and impact:** annotate the advisory's producer/consumer model,
   identify which server conditions change reachability, and describe impact
   without attempting exploitation.
5. **Mitigation review:** verify the installed runtime version and package
   vendor's security status; separate the complete patched-release fix from
   narrower temporary configuration mitigations.
6. **Exit ticket:** explain why restarting workers after configuration changes
   matters and why a version string alone may not reveal vendor backports.

## Run the localhost exercise

From the repository root, start the v2 CLI and compare the two safe routes:

```bash
cd v2
sh php-lesson/setup.sh
./bin/cyberlab start php-core-lifecycle
read -r -p 'Local origin without the trailing slash: ' PHP_URL
curl -i "$PHP_URL/"
curl -s "$PHP_URL/scenario/unreset"
curl -s "$PHP_URL/scenario/fixed"
./bin/cyberlab hint php-core-lifecycle
./bin/cyberlab submit php-core-lifecycle REQUEST-B
./bin/cyberlab learn php-core-lifecycle
./bin/cyberlab stop
```

Paste only the printed `http://127.0.0.1:PORT` origin at the prompt. The
scenario pages are a safe comparison, not a way to test whether an installed
PHP version is vulnerable.

## Runtime setup

From `v2/`, run:

```bash
sh php-lesson/setup.sh
```

The helper requires PHP CLI and prints its version and SAPI. It does not install
packages. `cyberlab start php-core-lifecycle` launches the lesson server on
`127.0.0.1` only and prints its URL. On Linux Mint, install the CLI package if
needed:

```bash
sudo apt install php-cli
```

The official upstream first-fixed releases for the October advisories are
PHP 8.2.35, 8.3.36, 8.4.27, and 8.5.12. Later releases in those branches also
contain the fix. Distribution maintainers may backport security fixes while
keeping an older upstream version string, so verify the package changelog or
security notice rather than relying on the version string alone. Never install
an affected build for this lesson.

## Audience paths

- **New learners:** focus on the two-request timeline and explain the ownership
  boundary in plain language.
- **Practitioners:** verify the installed runtime against the operating-system
  vendor's advisory and distinguish a simulation from evidence of exposure.
- **Advanced learners:** compare the two advisories' producer/consumer paths,
  server interfaces, mitigations and residual risk.
- **Educators:** use the reflection prompts as an exit ticket or short written
  assessment. The activity can be completed without internet access after
  setup.

## References

- [PHP advisory: CVE-2026-109618 (GHSA-w8hw-w9fx-j79w)](https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w)
- [PHP advisory: CVE-2026-109619 (GHSA-6wmf-4rv5-p3rp)](https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp)
- [PHP announcement: October 2026 security releases](https://www.php.net/archive/2026.php#2026-10-21-5)
