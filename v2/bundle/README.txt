cyberlab class bundle (Linux Mint 22.x, offline)
================================================

Everything for the cyber class in one folder: the cyberlab practice range
and the security tools (nmap, tshark, Wireshark, hydra, sqlmap, John the
Ripper, nikto, gobuster, curl, netcat), plus the tests and their runner.
The installer and test runner do not need internet.

1. Verify the download from the folder containing SHA256SUMS:

       sha256sum -c --ignore-missing SHA256SUMS

2. Extract the ZIP, then enter its folder:

       unzip cyberlab-class-noble-amd64.zip
       cd cyberlab-class-noble-amd64

3. Before installing, run the bundled tests as your normal user:

       ./test.sh

4. Install (as your normal user, not with sudo):

       ./install.sh

The installer asks for your password to install the offline security tools.
Open a new terminal, then use `cyberlab list`. If the approved tools are
already installed, use `./install.sh --skip-tools`.
Reinstalling preserves the previous application copy as
`~/.local/share/cyberlab-app.previous`; remove that backup manually only after
you have verified the new installation.

The test runner uses Python 3 and only the local test fixtures; it does not
install packages or change your system. For platform limits and safety guidance,
read `cyberlab/README.md` and `tools/README.md`.

  cyberlab/   the practice range, documentation, and tests
  tools/      the offline tools pack; tools/licenses/ has each package's license
