Cyberlab app-only bundle (Linux Mint 22.x, Ubuntu 24.04, amd64)
==============================================================

This bundle contains the Cyberlab practice range, its documentation, and its
standard-library test suite. It does not contain the separate security tools
pack. Cyberlab targets are designed to listen on 127.0.0.1.

Requirements: Linux Mint 22.x or Ubuntu 24.04 amd64, Python 3.10 or newer,
and a normal user account. No Python packages or internet access are needed.

1. Verify the download from the folder containing SHA256SUMS:

       sha256sum -c --ignore-missing SHA256SUMS

2. Extract the ZIP and enter its folder:

       unzip cyberlab-app-noble-amd64.zip
       cd cyberlab-app-noble-amd64

3. Run the tests before installing:

       ./test.sh

4. Install Cyberlab for your user (do not run with sudo):

       ./install.sh

Open a new terminal if requested, then run `cyberlab list`. To use the app
without installing it, run `./cyberlab/bin/cyberlab list`.

Read `cyberlab/README.md` for challenge instructions, learning objectives,
post-exercise explanations, and further research links. The tests use local
fixtures and do not install packages or change system tools.

The archive contains only the Cyberlab application, documentation, tests,
and their installer. It excludes the ignored local teaching guide, Git data,
student workspaces, credentials, and the separate tools pack.
