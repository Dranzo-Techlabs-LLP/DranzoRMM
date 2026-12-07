#!/usr/bin/env bash
# Builds a password-protected DranzoRMM agent installer for Mac and Windows.
#
#   scripts/installer/make-installer.sh --server https://rmm.example.com:8443 \
#       --ca ca.pem --trust trust.json [--token-file token.txt] [--out dist/installer]
#
# ca.pem and trust.json: dashboard > Enrollment > Download. The enrollment token is asked for when no
# --token-file is given. You then choose an installer password (twice). The token is stored only
# encrypted with that password (openssl enc: PBKDF2-SHA256, 200,000 rounds, AES-256-CBC), so the
# installer cannot enroll a computer without it. Share the password separately from the zip.
#
# Output: <out>/DranzoRMM-Installer.zip with folders "Mac" and "Windows".
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
server="" ca="" trust="" token_file="" out="$root/dist/installer" agents="$root/dist/agent"
while [ $# -gt 0 ]; do
    case "$1" in
        --server) server="$2"; shift 2 ;;
        --ca) ca="$2"; shift 2 ;;
        --trust) trust="$2"; shift 2 ;;
        --token-file) token_file="$2"; shift 2 ;;
        --out) out="$2"; shift 2 ;;
        --agents) agents="$2"; shift 2 ;;
        *) echo "unknown option $1" >&2; exit 2 ;;
    esac
done
case "$server" in https://*) ;; *) echo "--server must be https://host:port" >&2; exit 2 ;; esac
[ -f "$ca" ] && [ -f "$trust" ] || { echo "--ca and --trust files are required" >&2; exit 2; }
grep -q "BEGIN CERTIFICATE" "$ca" || { echo "$ca is not a PEM certificate" >&2; exit 2; }
for f in dranzo-agent-darwin-universal dranzo-agent-windows-amd64.exe dranzo-agent-windows-arm64.exe; do
    [ -f "$agents/$f" ] || { echo "missing $agents/$f (run scripts/build-agent.sh and scripts/build-agent.sh darwin/universal)" >&2; exit 2; }
done

if [ -n "$token_file" ]; then token="$(tr -d '[:space:]' < "$token_file")"; else read -r -s -p "Enrollment token (dz_enroll_...): " token; echo; fi
[[ "$token" =~ ^dz_enroll_[A-Za-z0-9_-]+$ ]] || { echo "That is not an enrollment token." >&2; exit 2; }

if [ -n "${DRANZO_INSTALLER_PASSWORD:-}" ]; then pw="$DRANZO_INSTALLER_PASSWORD"; else
    read -r -s -p "Choose an installer password (at least 8 characters): " pw; echo
    read -r -s -p "Type it again: " pw2; echo
    [ "$pw" = "$pw2" ] || { echo "The passwords do not match." >&2; exit 2; }
fi
[ ${#pw} -ge 8 ] || { echo "Use at least 8 characters." >&2; exit 2; }

stage="$(mktemp -d)"; trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/DranzoRMM-Installer/Mac" "$stage/DranzoRMM-Installer/Windows"
enc="$(printf '%s' "$token" | openssl enc -aes-256-cbc -salt -pbkdf2 -iter 200000 -md sha256 -a -A -pass fd:3 3<<<"$pw")"
for d in Mac Windows; do
    t="$stage/DranzoRMM-Installer/$d"
    printf '%s\n' "$enc" > "$t/token.enc"
    printf '%s\n' "$server" > "$t/server.txt"
    cp "$ca" "$t/ca.pem"; cp "$trust" "$t/trust.json"
done
cp "$here/Install DranzoRMM.command" "$agents/dranzo-agent-darwin-universal" "$stage/DranzoRMM-Installer/Mac/"
chmod 755 "$stage/DranzoRMM-Installer/Mac/Install DranzoRMM.command" "$stage/DranzoRMM-Installer/Mac/dranzo-agent-darwin-universal"
cp "$here/Install-DranzoRMM.cmd" "$here/Install-DranzoRMM.ps1" "$agents/dranzo-agent-windows-amd64.exe" "$agents/dranzo-agent-windows-arm64.exe" "$stage/DranzoRMM-Installer/Windows/"
printf '%s\r\n' "DranzoRMM agent installer" "" \
  "Mac: open the Mac folder, right-click 'Install DranzoRMM.command' > Open." \
  "     Enter the installer password, the employee's name and ID (or leave them blank)," \
  "     then your Mac login password." \
  "Windows: open the Windows folder, double-click Install-DranzoRMM.cmd, click Yes," \
  "     then enter the installer password and the employee's name and ID (or leave them blank)." \
  "" "Ask the person who sent this for the installer password." > "$stage/DranzoRMM-Installer/README.txt"
mkdir -p "$out"
rm -f "$out/DranzoRMM-Installer.zip"
(cd "$stage" && zip -qry "$out/DranzoRMM-Installer.zip" DranzoRMM-Installer)
echo "Built $out/DranzoRMM-Installer.zip for $server"
