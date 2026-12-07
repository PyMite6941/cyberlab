#!/bin/sh
set -eu

if ! command -v php >/dev/null 2>&1; then
    echo "PHP CLI is required for this lesson." >&2
    echo "On Linux Mint, install it with: sudo apt install php-cli" >&2
    exit 1
fi

php -n -r '
if (PHP_SAPI !== "cli") {
    fwrite(STDERR, "The PHP CLI SAPI is required.\n");
    exit(1);
}
printf("PHP CLI is available: %s\n", PHP_VERSION);
printf("October 2026 upstream fixed releases: 8.2.35, 8.3.36, 8.4.27, 8.5.12\n");
printf("Verify your distribution package includes the security fixes; vendors may backport them.\n");
'
