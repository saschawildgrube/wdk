#!/usr/bin/env bash
# Configure the server vhost's WDK shell directory system-wide (run as root).
# Usage: bash setup.sh
# New login shells load the configuration automatically. For the current shell:
# . /etc/profile.d/wdk-shell.sh
set -Eeuo pipefail

vhosts_root=/var/www/vhosts
profile_file=/etc/profile.d/wdk-shell.sh

if (( EUID != 0 )); then
    echo 'Run as root (sudo bash setup.sh).' >&2
    exit 1
fi

if [[ ! -d $vhosts_root ]]; then
    echo "Vhost directory not found: $vhosts_root" >&2
    exit 1
fi

shopt -s nullglob
vhosts=()
for candidate in "$vhosts_root"/*.server.*; do
    if [[ -d $candidate ]]; then
        vhosts+=("$candidate")
    fi
done

if (( ${#vhosts[@]} != 1 )); then
    echo "Expected exactly one .server. vhost in $vhosts_root; found ${#vhosts[@]}. PATH configuration unchanged." >&2
    exit 1
fi

# Do not traverse production-copy folders. Follow links for linked WDK installs.
# Capture find's status before parsing so an incomplete search cannot be accepted.
listing=$(find -L "${vhosts[0]}" -type d -name httpdocss-prod -prune -o \
    -type d -path '*/wdk/shell' -print)
shell_folders=()
while IFS= read -r candidate; do
    if [[ -n $candidate ]]; then
        shell_folders+=("$candidate")
    fi
done <<< "$listing"

if (( ${#shell_folders[@]} != 1 )); then
    echo "Expected exactly one wdk/shell folder in ${vhosts[0]}; found ${#shell_folders[@]}. PATH configuration unchanged." >&2
    exit 1
fi

shell_folder=${shell_folders[0]}
# These characters cannot safely be represented in the generated PATH assignment.
if [[ $shell_folder == *":"* || $shell_folder == *"'"* || $shell_folder == *$'\n'* ]]; then
    echo "Unsupported characters in shell directory: $shell_folder" >&2
    exit 1
fi

# POSIX syntax: /etc/profile.d files may also be loaded by shells other than Bash.
# Strip all previous server-vhost WDK shell entries, then append exactly one.
configuration=$(cat <<'PROFILE'
# Managed by WDK shell/setup.sh. Re-running setup replaces this file.
_wdk_remaining=${PATH-}
_wdk_clean=
_wdk_separator=
while :; do
    _wdk_entry=${_wdk_remaining%%:*}
    case "$_wdk_entry" in
        */*.server.*/wdk/shell|*/*.server.*/wdk/shell/)
            ;;
        *)
            _wdk_clean=${_wdk_clean}${_wdk_separator}${_wdk_entry}
            _wdk_separator=:
            ;;
    esac
    case "$_wdk_remaining" in
        *:*) _wdk_remaining=${_wdk_remaining#*:} ;;
        *) break ;;
    esac
done
PROFILE
)
configuration+=$'\n'
configuration+="PATH=\${_wdk_clean}\${_wdk_separator}'$shell_folder'"
configuration+=$'\nexport PATH\nunset _wdk_remaining _wdk_clean _wdk_separator _wdk_entry'

if [[ -f $profile_file ]] && [[ $(cat "$profile_file") == "$configuration" ]]; then
    echo "PATH configuration already up to date: $shell_folder"
else
    temporary_file=$(mktemp /etc/profile.d/.wdk-shell.XXXXXX)
    trap 'rm -f -- "$temporary_file"' EXIT
    printf '%s\n' "$configuration" > "$temporary_file"
    chmod 644 "$temporary_file"
    mv -f -- "$temporary_file" "$profile_file"
    trap - EXIT
    echo "PATH configuration updated: $shell_folder"
fi

echo "Open a new login shell, or run: . $profile_file"
