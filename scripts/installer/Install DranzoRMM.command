#!/bin/bash
# DranzoRMM agent installer for macOS, built by scripts/installer/make-installer.sh.
# Double-click it in Finder (first time: right-click > Open). It asks for:
#   1. the installer password chosen when this installer was built (unlocks the enrollment token),
#   2. the employee's name and ID (optional; shown next to this Mac in the DranzoRMM dashboard), and
#   3. your Mac login password (sudo), because installing a background service needs it.
# Every step is printed; a copy is saved to ~/Desktop/DranzoInstall.txt (the token is redacted).
set -u
here="$(cd "$(dirname "$0")" && pwd)"
log="$HOME/Desktop/DranzoInstall.txt"
: > "$log"
say() { printf '%s\n' "$*" | sed -E 's/dz_enroll_[A-Za-z0-9_-]+/dz_enroll_<redacted>/g' | tee -a "$log"; }
fail() { say ""; say "FAILED: $*"; say "Details saved to $log"; echo; read -r -p "Press Return to close." _; exit 1; }

say "DranzoRMM agent installer ($(date '+%Y-%m-%d %H:%M'))"
say "macOS $(sw_vers -productVersion) on $(uname -m)"

for f in dranzo-agent-darwin-universal ca.pem trust.json token.enc server.txt; do
    [ -f "$here/$f" ] || fail "$f is missing next to this installer."
done
server="$(tr -d '[:space:]' < "$here/server.txt")"
case "$server" in https://*) ;; *) fail "server.txt does not hold an https:// address." ;; esac
say "Server: $server"

# 1. Installer password: decrypts the enrollment token (openssl enc -pbkdf2, AES-256-CBC, 200,000 rounds).
token=""
for attempt in 1 2 3; do
    read -r -s -p "Installer password: " pw; echo
    candidate="$(printf '%s\n' "$pw" | openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -md sha256 -a -A -pass stdin -in "$here/token.enc" 2>/dev/null || true)"
    pw=""
    if printf '%s' "$candidate" | grep -Eq '^dz_enroll_[A-Za-z0-9_-]+$'; then token="$candidate"; break; fi
    say "Wrong installer password."
done
[ -n "$token" ] || fail "Wrong installer password (3 attempts). Ask the person who sent you this installer."
say "Installer password accepted."

# Employee details (optional): shown next to this Mac in the dashboard. The agent checks them again.
read_employee_field() { # read_employee_field <prompt> <max> -> value on stdout
    local v
    for _ in 1 2 3; do
        read -r -p "$1 (leave blank to skip): " v
        v="$(printf '%s' "$v" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')"
        if [ "${#v}" -le "$2" ] && [[ "$v" != *'"'* ]] && ! [[ "$v" =~ [[:cntrl:]] ]]; then printf '%s' "$v"; return 0; fi
        echo "Use at most $2 characters, without double quotes." >&2
    done
    printf ''
}
say ""
say "Who will use this Mac? This is shown in DranzoRMM next to the computer. Your IT team can change it later."
emp_name="$(read_employee_field "Employee name" 100)"
emp_id="$(read_employee_field "Employee ID" 64)"
if [ -n "$emp_name$emp_id" ]; then say "Employee: ${emp_name:--} (ID ${emp_id:--})"; else say "Employee: not given"; fi

# Reachability before asking for more.
host="${server#https://}"; host="${host%%/*}"; port="${host##*:}"; [ "$port" = "$host" ] && port=443; host="${host%:*}"
nc -z -G 5 "$host" "$port" >/dev/null 2>&1 || fail "Cannot reach $host:$port. Check the network and that the server is running."
say "Server reachable ($host:$port)."

if [ -f "/Library/LaunchDaemons/com.dranzormm.agent.plist" ]; then
    fail "The DranzoRMM agent is already installed. To enroll again, first run: sudo /usr/local/bin/dranzo-agent uninstall"
fi

# 3. Mac login password (sudo) for the system install.
say ""
say "macOS will now ask for your Mac login password to install the DranzoRMM service."
sudo -v || fail "The Mac login password was not accepted."
xattr -d com.apple.quarantine "$here/dranzo-agent-darwin-universal" 2>/dev/null || true
sudo install -d -o root -g wheel -m 755 /usr/local/bin || fail "Could not create /usr/local/bin."
sudo install -o root -g wheel -m 755 "$here/dranzo-agent-darwin-universal" /usr/local/bin/dranzo-agent || fail "Could not copy the agent."
say "Agent: $(/usr/local/bin/dranzo-agent version)"
out="$(sudo env DRANZO_ENROLL_TOKEN="$token" DRANZO_EMPLOYEE_NAME="$emp_name" DRANZO_EMPLOYEE_ID="$emp_id" /usr/local/bin/dranzo-agent install --server "$server" --ca-file "$here/ca.pem" --trust-file "$here/trust.json" 2>&1)"; code=$?
token=""
say "$out"
[ $code -eq 0 ] || fail "The install command reported an error (see above)."

say ""
say "Waiting for the computer to enroll (up to 60 seconds)..."
for _ in $(seq 1 12); do
    sleep 5
    status="$(sudo /usr/local/bin/dranzo-agent status 2>&1)"
    if printf '%s' "$status" | grep -Eq 'Device ID: +[0-9a-fA-F-]{36}'; then
        say "$status"; say ""; say "SUCCESS: this Mac is enrolled and shows as online in DranzoRMM."
        echo; read -r -p "Press Return to close." _; exit 0
    fi
done
say "$status"
say "Last lines of the agent log:"
say "$(sudo tail -n 30 '/Library/Application Support/DranzoRMM/agent.log' 2>&1)"
fail "The service is installed but the computer has not enrolled yet."
