# cyberlab

An offline cyber range for classroom learning, self-study, and security
practitioner development. The current standard is the v2 challenge-based range
in `v2/`; the old `src` cyberterminal is no longer used. Challenges use local
targets on `127.0.0.1` or synthetic evidence, then follow hands-on work with
plain-language explanations, defensive guidance, and research links.

The supported class environment is Linux Mint 22.x. The application uses
Python 3.10+ and the standard library. The optional offline tools pack is in
`v2/tools-pack/`.

## Quick start

On Linux Mint:

```sh
./install.sh
cyberlab list
cyberlab start web-sqli
cyberlab hint web-sqli
cyberlab submit web-sqli 'FLAG{...}'
cyberlab learn web-sqli
cyberlab stop
cyberlab report --name "Your Name" -o ~/Desktop/report.txt
```

`./install.sh` installs a per-user `cyberlab` command link; it does not install
system packages. For a local checkout, `./cyberlab.sh list` runs the same v2
CLI without setup. `cyberlab.bat` is a Windows launcher for the CLI, but target
hosting is supported only in the documented Linux environment. The PHP
postmortem challenge additionally requires PHP CLI; it starts a harmless
string-only demo bound to `127.0.0.1` and never uses an affected runtime or
exploit.

To install the optional tools pack on the class machines, use the bundled
offline archive and its installer. Read [v2/tools-pack/README.md](v2/tools-pack/README.md)
and follow school IT policy before installing or using security tools.
The [v2 setup guide](v2/README.md#optional-tools-for-lessons) lists optional
packages by exercise; ordinary log analysis uses built-in `grep`/`awk` tools.

## Download a ready-to-test class bundle

The [GitHub Releases page](https://github.com/PyMite6941/cyberlab/releases)
provides ZIP bundles for Linux Mint 22.x / Ubuntu 24.04 amd64. The class bundle contains
Cyberlab, the offline tools pack, package licenses, documentation, and tests.
After downloading the ZIP and `SHA256SUMS`, verify and test it before installing:

```sh
sha256sum -c --ignore-missing SHA256SUMS
unzip cyberlab-class-noble-amd64.zip
cd cyberlab-class-noble-amd64
./test.sh
./install.sh
```

The test runner uses Python 3 and local test fixtures; it does not install
packages. The install step requires administrator approval only if installing
the optional tools pack. `./install.sh --skip-tools` installs Cyberlab without
those tools. The bundle is intended for the documented Linux environment, not
Windows. Targets bind to `127.0.0.1`; only use the tools with Cyberlab's own
exercises and follow school IT policy. The ignored teacher guide and local
working files are not included in public downloads.

Each release also has `cyberlab-app-noble-amd64.zip` (Cyberlab alone, for
machines that already have the tools; its `./install.sh` skips the tools step)
and `cyberlab-tools-noble-amd64.tar.gz` (the offline tools pack on its own).
`SHA256SUMS` covers every file, so `--ignore-missing` checks just the ones you
downloaded.

## Challenges and progress

| ID | Track | Level | Practice |
|----|-------|-------|----------|
| `web-sqli` | web | easy | Learn SQL injection and parameterized-query defenses |
| `web-xss` | web | easy | Learn reflected XSS and safe output encoding |
| `web-idor` | web | easy | Learn object-level authorization checks |
| `web-gobuster` | web | medium | Find an exposed backup with directory enumeration |
| `net-http-creds` | network | easy | Recover credentials from a synthetic HTTP capture |
| `net-port-scan` | network | medium | Identify a scanner from synthetic packet traffic |
| `net-dns-tunnel` | network | hard | Find a suspicious DNS domain in a synthetic capture |
| `net-nmap` | network | medium | Identify forgotten local services with nmap |
| `dict-john` | passwords | easy | Audit weak local password hashes |
| `dict-hydra` | passwords | medium | Audit a deliberately weak local login |
| `web-log-forensics` | logs | easy | Cite directory-traversal evidence in a synthetic access log |
| `php-core-lifecycle` | web | medium | Analyze a safe model of PHP core request-state lifecycle |

Correct submissions show a practical debrief with lab-scoped commands,
defenses, and after-lesson reflection activities. Use `cyberlab learn <id>` to
revisit it later. The PHP postmortem includes progressive prompts for new
learners, educators, practitioners, and advanced readers.

Targets bind to loopback only. `cyberlab stop` stops running targets, and
`cyberlab reset` deletes the local workspace after confirmation. Reports are
student-generated progress summaries, not proof of work.

## Development

```sh
python3 -m unittest discover -s v2/tests -v
./cyberlab.sh --help
```

For expansion priorities and design constraints, see [EXPANSION.md](EXPANSION.md)
and [v2/DESIGN.md](v2/DESIGN.md).
