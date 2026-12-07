"""Run the safe PHP lifecycle lesson on a loopback-only built-in server."""

from __future__ import annotations

import argparse
import shutil
import signal
import subprocess
import sys
from pathlib import Path

HOST = "127.0.0.1"


def _serve(port: int, home: Path) -> int:
    php = shutil.which("php")
    if php is None:
        raise RuntimeError("PHP CLI was not found; install the php-cli package.")

    docroot = home / "php-core-lifecycle"
    router = docroot / "lifecycle_demo.php"
    if not router.is_file():
        raise RuntimeError(f"PHP lesson router is missing: {router}")

    server = subprocess.Popen(
        [
            php, "-n", "-d", "allow_url_fopen=0", "-d", "display_errors=0",
            "-S", f"{HOST}:{port}", "-t", str(docroot), str(router),
        ],
        stdin=subprocess.DEVNULL,
    )

    def stop_server(signum: int, frame: object) -> None:
        del signum, frame
        if server.poll() is None:
            server.terminate()

    signal.signal(signal.SIGTERM, stop_server)
    signal.signal(signal.SIGINT, stop_server)
    try:
        return server.wait()
    finally:
        if server.poll() is None:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--home", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        return _serve(args.port, args.home)
    except (OSError, RuntimeError) as error:
        print(f"PHP lifecycle target: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
