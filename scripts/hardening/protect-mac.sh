#!/bin/bash
# DranzoRMM basic protection for macOS: asks for a password before system changes and privileged commands.
#
#   bash protect-mac.sh status        shows the current settings, changes nothing (no password needed)
#   sudo bash protect-mac.sh apply    turns the protection on (previous values are saved for undo)
#   sudo bash protect-mac.sh undo     restores the saved previous values
#
# What apply does:
#   1. System Settings panes that change the whole Mac (network, sharing, energy, printing, software
#      update, startup disk, Time Machine) ask for an administrator's password every time, even when an
#      administrator is signed in.
#   2. sudo asks for the user's own password every time (no 5-minute grace period), so a script cannot
#      quietly reuse an earlier password to run privileged commands.
#   3. Gatekeeper stays on, so downloaded apps and scripts from unknown developers are checked first.
# Installer packages (.pkg) already ask for a password. macOS has no built-in way to ask for a password
# before ordinary scripts run; the strongest step there is to use a standard (non-administrator) account
# for daily work, so nothing can change the system without an administrator password.
set -u
mode="${1:-status}"
state="/Library/Application Support/DranzoRMM/Protect"
sudoers="/etc/sudoers.d/dranzo-protect"
rights=(system.preferences system.preferences.energysaver system.preferences.network system.preferences.printing
        system.preferences.sharing system.preferences.softwareupdate system.preferences.startupdisk system.preferences.timemachine)

right_shared() {  # prints true / false / unknown for one authorization right
    local v
    v="$(security authorizationdb read "$1" 2>/dev/null | plutil -extract shared raw -o - - 2>/dev/null)"
    printf '%s' "${v:-unknown}"
}

status() {
    echo ""
    echo "DranzoRMM protection status (macOS $(sw_vers -productVersion))"
    echo "------------------------------------------------"
    local all=1 s
    for r in "${rights[@]}"; do
        s="$(right_shared "$r")"
        if [ "$s" = "false" ]; then echo "[ON]   $r asks for an administrator password"
        else echo "[OFF]  $r (shared: $s)"; all=0; fi
    done
    if [ -f "$sudoers" ]; then echo "[ON]   sudo asks for the password every time"
    else echo "[OFF]  sudo remembers the password for a few minutes"; all=0; fi
    if spctl --status 2>/dev/null | grep -q "assessments enabled"; then echo "[ON]   Gatekeeper"
    else echo "[OFF]  Gatekeeper"; all=0; fi
    if dseditgroup -o checkmember -m "${SUDO_USER:-$USER}" admin >/dev/null 2>&1; then
        echo "[INFO] ${SUDO_USER:-$USER} is an administrator: app installs by drag-and-drop do not ask for a password."
        echo "       A standard account for daily work makes every install and system change ask an administrator."
    else
        echo "[ON]   ${SUDO_USER:-$USER} is a standard account: installs and system changes need an administrator password."
    fi
    echo ""
    if [ $all -eq 1 ]; then echo "Protection is fully on."; else echo "Protection is off or partly on. Run: sudo bash $0 apply"; fi
}

need_root() { [ "$(id -u)" -eq 0 ] || { echo "Run with sudo: sudo bash $0 $mode"; exit 1; }; }

case "$mode" in
status) status ;;
apply)
    need_root
    mkdir -p "$state" && chmod 700 "$state"
    for r in "${rights[@]}"; do
        [ -f "$state/$r.plist" ] || security authorizationdb read "$r" > "$state/$r.plist" 2>/dev/null
        tmp="$(mktemp)"
        if security authorizationdb read "$r" > "$tmp" 2>/dev/null && plutil -replace shared -bool false "$tmp" \
            && security authorizationdb write "$r" < "$tmp" >/dev/null 2>&1; then
            echo "set: $r asks for an administrator password"
        else
            echo "skipped: $r (not present on this macOS version)"
        fi
        rm -f "$tmp"
    done
    tmp="$(mktemp)"
    printf '# DranzoRMM protection: sudo asks for the password every time.\nDefaults timestamp_timeout=0\n' > "$tmp"
    if visudo -cf "$tmp" >/dev/null; then
        install -o root -g wheel -m 0440 "$tmp" "$sudoers" && echo "set: sudo asks for the password every time"
    else
        echo "skipped: sudo rule did not validate"
    fi
    rm -f "$tmp"
    spctl --status 2>/dev/null | grep -q "assessments enabled" && touch "$state/gatekeeper-was-on"
    spctl --master-enable 2>/dev/null && echo "set: Gatekeeper on"
    status
    ;;
undo)
    need_root
    [ -d "$state" ] || { echo "Nothing to undo: no saved settings in $state."; exit 1; }
    for r in "${rights[@]}"; do
        if [ -s "$state/$r.plist" ]; then security authorizationdb write "$r" < "$state/$r.plist" >/dev/null 2>&1 && echo "restored: $r"; fi
    done
    rm -f "$sudoers" && echo "removed: sudo rule"
    [ -f "$state/gatekeeper-was-on" ] || { spctl --master-disable 2>/dev/null; echo "Gatekeeper set back to off (macOS may ask you to confirm in System Settings)"; }
    rm -rf "$state"
    status
    ;;
*) echo "usage: bash $0 status | sudo bash $0 apply | sudo bash $0 undo"; exit 2 ;;
esac
