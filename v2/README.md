# cyberlab v2

An offline cyber range for learners, educators, and security practitioners.
`cyberlab` starts deliberately vulnerable targets **on your own machine**
(`127.0.0.1`) or creates synthetic evidence, then guides you through analysis,
defense, and a post-lesson review. Challenges build practical skills from
beginner foundations to expert-oriented evidence and remediation work.

- **Learners:** guided goals, progressive hints, answer checks, and plain-language debriefs.
- **Educators:** synthetic/local-only activities, course alignment, and follow-up prompts.
- **Practitioners:** realistic evidence formats, root-cause analysis, mitigations, and vetted references.

- **Runs on a stock Linux Mint** (Python 3.10+, standard library only). No internet.
- **Nothing leaves your machine.** Targets only listen on 127.0.0.1.
- **Your flags are yours.** Each workspace gets its own secret, so every
  student's flags are different.

The real tools come from the offline tools pack (`v2/tools-pack/`). Most web
labs also work with just Firefox and curl. The PHP postmortem needs PHP CLI
and starts a harmless demo server bound to `127.0.0.1`; it never runs an
affected PHP build.

## Set up (once)

Copy this `v2` folder to the machine (USB stick, shared folder, or `git clone`),
then:

```bash
cd v2
./setup.sh          # makes `cyberlab` a command
```

Open a new terminal if it asks you to. Until then, `./bin/cyberlab` works the same.

The PHP security-postmortem lesson has an extra PHP CLI prerequisite.
When using it, check the runtime with:

```bash
sh php-lesson/setup.sh
```

If PHP CLI is missing on Linux Mint, install it with `sudo apt install php-cli`.
The helper reports the installed version; check your distribution's security
updates for the October 2026 PHP fixes because vendors may backport patches
without changing the upstream version number. The lesson will not run a
vulnerable PHP runtime or expose its demo server beyond `127.0.0.1`.
See the [PHP postmortem lesson guide](php-lesson/README.md) for the learning
sequence, audience paths, and references.

## Optional tools for lessons

The synthetic log exercises print copyable `grep` commands when they start.
`grep`, `awk`, `sed`, `sort`, `uniq`, `cut`, and `head` are standard Linux
utilities, so log analysis needs no extra security-tool installation. Confirm
they are available with:

```bash
command -v grep awk sed sort uniq cut head
```

Install only the optional packages required by the lessons you plan to use
(Linux Mint / Ubuntu):

```bash
sudo apt update
sudo apt install curl                 # web requests and local service checks
sudo apt install nmap                 # net-nmap
sudo apt install tshark wireshark     # supplied packet captures
sudo apt install gobuster             # optional directory discovery
sudo apt install john                 # dict-john
sudo apt install hydra                # dict-hydra
```

For a classroom machine that needs every command-line dependency, including
the optional PHP CLI lesson, install them together:

```bash
sudo apt update
sudo apt install python3 curl nmap tshark wireshark gobuster john hydra netcat-openbsd php-cli
```

APT installs the selected packages' system dependencies automatically. Cyberlab
itself needs only Python 3.10+ and the standard library—no `pip install` step.
The offline tools pack bundles dependencies for its security tools, but not
Python or PHP CLI. `sqlmap` and `nikto` are included in that pack but are not
needed for the built-in exercises.

`php-cli` setup is documented above. If you have the offline class bundle or
tools pack, follow its matching installer instructions in
[`tools-pack/README.md`](tools-pack/README.md); the pack includes dependencies
and package licenses. Do not mix bundles for different distributions or CPU
architectures. All scanning/authentication exercises are limited to the
Cyberlab challenge and its loopback `127.0.0.1` target; packet-capture lessons
use supplied files, not live traffic.

## Use it

```bash
cyberlab list                      # challenges and your progress
cyberlab start web-sqli            # starts the target and shows the goal
cyberlab hint web-sqli             # one more hint each time
cyberlab submit web-sqli FLAG{...} # check your answer
cyberlab learn web-sqli             # review the lesson, commands and defenses
cyberlab start php-core-lifecycle   # loopback-only PHP lifecycle demo (requires PHP CLI)
cyberlab submit php-core-lifecycle REQUEST-B
cyberlab learn                     # HTML page of everything you've solved
cyberlab stop                      # stop every running target
cyberlab report --name "Your Name" -o ~/Desktop/report.txt   # progress to hand in
cyberlab reset                     # delete your workspace and progress
```

Example: `cyberlab start web-sqli` prints a URL like `http://127.0.0.1:8080/login`.
Open it in Firefox, or use curl or sqlmap, find the flag, and submit it.
After a correct answer, cyberlab names the vulnerability (with a link to its
Wikipedia article), explains what happened and why it matters in practice,
explains why the weakness or activity was possible and what it teaches about
building and operating software, gives lab-scoped commands to try, and lists
defenses. It also includes curated links for researching the topic further.
The same debrief and links appear on
challenge to your learning page, `~/cyberlab/learn.html`; `cyberlab learn`
opens it. Unsolved challenges appear there by title only. Run
`cyberlab learn <id>` any time to review that debrief. Start the challenge
first if its target or workspace files are not currently available.

Your progress, the targets' logs and any challenge files live in `~/cyberlab/`
(set `CYBERLAB_HOME` to use another folder).

## Challenges

| ID | Track | Level | What you do |
|----|-------|-------|-------------|
| `web-sqli` | web | easy | SQL injection: log in as admin without the password |
| `web-xss` | web | easy | Run JavaScript through a reflected search term |
| `web-idor` | web | easy | Access a record without an object-level permission check |
| `web-session` | web | easy | Forge an unsigned JWT role claim; compare signature verification |
| `web-upload` | web | medium | Bypass a double-extension upload check; compare private storage and validation |
| `php-core-lifecycle` | web | medium | Compare safe PHP request-lifecycle scenarios on localhost |
| `web-gobuster` | web | medium | Find a forgotten directory and its exposed backup |
| `net-http-creds` | network | easy | Recover a password sent in cleartext HTTP |
| `net-port-scan` | network | medium | Find the host port-scanning the server |
| `net-dns-tunnel` | network | hard | Spot the domain tunneling data over DNS |
| `net-nmap` | network | medium | Find forgotten services with nmap |
| `dict-john` | passwords | easy | Crack weak local password hashes with John the Ripper |
| `dict-hydra` | passwords | medium | Audit a local HTTP login with Hydra |
| `web-log-forensics` | logs | easy | Identify a traversal request and cite its access-log line |
| `log-ssh-brute` | logs | easy | Find the IP that brute-forced SSH in auth.log |
| `log-web-scan` | logs | medium | Find the hidden path a web scan uncovered |
| `log-sudo-esc` | logs | hard | Find the user who escalated to root via sudo |

More are coming: see [DESIGN.md](DESIGN.md).

### AP Cybersecurity alignment

| Challenge | Unit/topic | Skills practiced |
|-----------|------------|------------------|
| `dict-hydra` | Units 1, 4; 4.2 Authentication | Analyze Risk, Mitigate Risk, Detect Attacks |
| `dict-john` | Units 4–5; 4.2 Authentication, 5.2 Access Controls | Analyze Risk, Mitigate Risk |
| `net-http-creds` | Unit 3; 3.1 Network Vulnerabilities and Attacks | Analyze Risk, Detect Attacks |
| `net-nmap` | Unit 3; 3.1, 3.3 Segmentation, 3.4 Firewalls | Analyze Risk, Detect Attacks |
| `net-port-scan` | Unit 3; 3.1, 3.5 Detecting Network Attacks | Analyze Risk, Detect Attacks |
| `net-dns-tunnel` | Unit 3; 3.5 Detecting Network Attacks | Detect Attacks |
| `web-sqli` | Unit 5; 5.1 Application and Data Vulnerabilities and Attacks | Analyze Risk, Mitigate Risk, Detect Attacks |
| `web-xss` | Unit 5; 5.1 Application and Data Vulnerabilities and Attacks | Analyze Risk, Mitigate Risk, Detect Attacks |
| `web-idor` | Unit 5; 5.2 Managerial Controls and Access Controls | Analyze Risk, Mitigate Risk |
| `web-session` | Unit 4; 4.2 Authentication | Analyze Risk, Mitigate Risk, Detect Attacks |
| `web-upload` | Unit 5; 5.1 Application and Data Vulnerabilities and Attacks | Analyze Risk, Mitigate Risk, Detect Attacks |
| `web-gobuster` | Unit 5; 5.1 Application and Data Vulnerabilities and Attacks | Analyze Risk, Detect Attacks |
| `web-log-forensics` | Unit 5; 5.6 Detecting Attacks on Data and Applications | Detect Attacks, Analyze Risk, Mitigate Risk |
| `php-core-lifecycle` | Unit 5; 5.1 Application and Data Vulnerabilities and Attacks, 5.5 Protecting Applications | Analyze Risk, Mitigate Risk, Detect Attacks |

`cyberlab learn <id>` shows the challenge's alignment alongside its debrief.

## For the teacher

- **Collecting progress:** students run
  `cyberlab report --name "Their Name" -o ~/Desktop/report.txt` and hand in the
  file. It lists every challenge, when it was solved, and how many hints it took.
  Add `--json` for a machine-readable version if you want to combine a class's
  results.
- **What a report can show:** it's a summary, not proof. Everything lives on the
  student's machine, so a determined student could edit it. The **Workspace** ID
  is a hash of that student's secret: two students handing in the same ID worked
  in the same workspace. To be sure someone solved a challenge, ask them to show it.
- Flags come from a random secret in each student's `~/cyberlab/.state.json`,
  so copying a classmate's flag doesn't work. The secret is on the student's
  machine, so this is a deterrent, not proof of work.
- `cyberlab reset` gives a student a clean slate (new secret, new flags).

## Develop

```bash
cd v2 && python3 -m unittest discover -s tests -v
```

Adding a challenge: copy `cyberlab/challenges/web_sqli.py`, change the fields,
`setup()` and (if the answer isn't a flag) `check()`, then import it at the
bottom of `cyberlab/challenges/__init__.py`.
