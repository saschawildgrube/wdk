#!/usr/bin/env bash
# Reset all error.log files under the vhost directory.
# Usage: sudo bash resetlog.sh
set -Eeuo pipefail

vhosts_root=/var/www/vhosts

printf 'Searching for error.log files under %s\n' "$vhosts_root"
printf 'Skipping directories whose names start with httpdoc and all their contents.\n'
 
# Do not traverse folders whose names start with httpdoc.
if find "$vhosts_root" -type d -name 'httpdoc*' -prune -o \
    -type f -name error.log -exec bash -c '
        set -Eeuo pipefail
        status=0
        for logfile in "$@"; do
            if echo "" > "$logfile"; then
                printf "Reset: %s\n" "$logfile"
            else
                printf "Failed to reset: %s\n" "$logfile" >&2
                status=1
            fi
        done
        exit "$status"
    ' bash {} +; then
    printf 'Scan complete. All found error.log files were reset.\n'
else
    printf 'Scan finished with errors. Some files could not be found or reset.\n' >&2
    exit 1
fi
