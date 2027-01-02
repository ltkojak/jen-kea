#!/bin/bash
# ─────────────────────────────────────────────────────────────────────────────
#  Jen - The Kea DHCP Management Console
#  Uninstaller
#  Copyright (C) 2026-2027 Matthew Thibodeau — GPLv3
# ─────────────────────────────────────────────────────────────────────────────

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

INSTALL_DIR="/opt/jen"
CONFIG_DIR="/etc/jen"
CONTENT_DIR="/var/lib/jen"          # v5.13.0 — uploads, DB backups, plugins
SERVICE_FILE="/etc/systemd/system/jen.service"
SUDOERS_FILE="/etc/sudoers.d/jen"
LAYOUT_FILE="/etc/jen-layout.conf"  # v5.67.0 (Q114) — absent = the defaults above, unchanged

# ── ANSI colors ──────────────────────────────────────────────────────────────
R='\033[0;31m'
G='\033[0;32m'
Y='\033[1;33m'
C='\033[0;36m'
B='\033[1m'
DIM='\033[2m'
NC='\033[0m'

ok()    { echo -e "  ${G}[  OK  ]${NC}  $*"; }
info()  { echo -e "  ${C}[ INFO ]${NC}  $*"; }
warn()  { echo -e "  ${Y}[ WARN ]${NC}  $*"; }
err()   { echo -e "  ${R}[ FAIL ]${NC}  $*"; }
fatal() { echo -e "  ${R}[FATAL ]${NC}  $*"; exit 1; }
blank() { echo ""; }
divider() { echo -e "  ${DIM}${R}$(printf '─%.0s' {1..54})${NC}"; }

# ── Root check ────────────────────────────────────────────────────────────────
[[ $EUID -eq 0 ]] || fatal "Must run as root — sudo ./uninstall.sh"

# ── Resolve layout (v5.67.0 Q114; via the ONE checker since v5.67.0-beta.5,
# Q117) ───────────────────────────────────────────────────────────────────────
# Delegates to jen-update-root.py --check-layout --for uninstall — the
# same validation install.sh itself uses (see that script's own comment
# above its _layout_checker), never a second bash copy of the same rules.
# This is destructive, so a missing checker, an invalid/untrusted
# $LAYOUT_FILE, or an unmarked and unrecognizable directory are all hard
# refusals here — never a silent fallback to the historical defaults.
#
# v5.67.0-beta.9 (Q121, item d) — which copy of the checker: the one BESIDE this
# script first (it ships in the same tarball, so it is always the version that
# understands --check-layout). The INSTALLED copy at /usr/local/sbin used to be
# preferred, and on a 5.66.0 box — or after a rollback to one — it rejects
# --check-layout with "unrecognized arguments", which stopped every uninstall
# there. The installed copy is now only used when this script has no copy
# beside it AND the installed one answers `--check-layout --help` (a copy that
# predates the mode does not).
INSTALLED_UPDATER="/usr/local/sbin/jen-update-root.py"
UPDATER_PY=""
if [[ -f "$SCRIPT_DIR/jen-update-root.py" ]]; then
    UPDATER_PY="$SCRIPT_DIR/jen-update-root.py"
elif [[ -f "$INSTALLED_UPDATER" ]] && python3 "$INSTALLED_UPDATER" --check-layout --help >/dev/null 2>&1; then
    UPDATER_PY="$INSTALLED_UPDATER"
fi
if [[ -z "$UPDATER_PY" ]]; then
    if [[ -f "$INSTALLED_UPDATER" ]]; then
        fatal "The installed $INSTALLED_UPDATER predates --check-layout and there is no jen-update-root.py beside this script — run uninstall.sh from the extracted release tarball (it carries its own copy), so this install's layout can be resolved safely for a destructive uninstall."
    fi
    fatal "jen-update-root.py not found beside this script or at $INSTALLED_UPDATER — cannot safely resolve this install's layout for a destructive uninstall."
fi
LAYOUT_OUT=$(python3 "$UPDATER_PY" --check-layout --for uninstall 2>&1) || fatal "$LAYOUT_OUT"
INSTALL_DIR=$(printf '%s\n' "$LAYOUT_OUT" | sed -n 's/^app_dir=//p')
CONFIG_DIR=$(printf '%s\n' "$LAYOUT_OUT" | sed -n 's/^config_dir=//p')
CONTENT_DIR=$(printf '%s\n' "$LAYOUT_OUT" | sed -n 's/^data_dir=//p')

# ── Banner ────────────────────────────────────────────────────────────────────
# v5.67.0 (Q113) — same fix as install.sh's show_banner(): `clear` exits
# non-zero when it can't resolve $TERM via terminfo, which kills this
# script under set -e in a context with no real terminal (CI).
clear 2>/dev/null || true
echo ""
echo -e "  ${R}╔══════════════════════════════════════════════════════╗${NC}"
echo -e "  ${R}║${NC}                                                      ${R}║${NC}"
echo -e "  ${R}║${NC}  ${B}\033[41m  J E N  \033[0m${NC}  ${B}The Kea DHCP Management Console${NC}         ${R}║${NC}"
echo -e "  ${R}║${NC}                                                      ${R}║${NC}"
echo -e "  ${R}║${NC}  ${DIM}Uninstaller${NC}                                          ${R}║${NC}"
echo -e "  ${R}║${NC}                                                      ${R}║${NC}"
echo -e "  ${R}╚══════════════════════════════════════════════════════╝${NC}"
echo ""

# ── Check installation exists ─────────────────────────────────────────────────
if [[ ! -d "$INSTALL_DIR" && ! -f "$SERVICE_FILE" ]]; then
    warn "Jen does not appear to be installed — nothing to remove."
    exit 0
fi

# ── Detect installed version ──────────────────────────────────────────────────
INSTALLED_VER="unknown"
for f in "$INSTALL_DIR/run.py" "$INSTALL_DIR/jen.py"; do
    if [[ -f "$f" ]]; then
        INSTALLED_VER=$(grep -m1 'JEN_VERSION' "$f" 2>/dev/null \
            | grep -oP '"[\d\.]+"' | tr -d '"' || echo "unknown")
        break
    fi
done

# ── What's installed ──────────────────────────────────────────────────────────
blank
echo -e "  ${B}${C}INSTALLED COMPONENTS${NC}"
divider
blank

[[ -d  "$INSTALL_DIR"        ]] && info "App files:       $INSTALL_DIR" \
                                 || info "App files:       ${DIM}not found${NC}"
[[ -f  "$SERVICE_FILE"       ]] && info "Systemd service: $SERVICE_FILE" \
                                 || info "Systemd service: ${DIM}not found${NC}"
[[ -f  "$SUDOERS_FILE"       ]] && info "Sudoers entry:   $SUDOERS_FILE" \
                                 || info "Sudoers entry:   ${DIM}not found${NC}"
blank

echo -e "  ${B}${C}PRESERVED BY DEFAULT${NC}"
divider
blank
info "Config file:   ${CONFIG_DIR}/jen.config"
info "SSL certs:     ${CONFIG_DIR}/ssl/"
info "SSH keys:      ${CONFIG_DIR}/ssh/"
info "User content:  ${CONTENT_DIR}/  ${DIM}(uploads, DB backups, plugins)${NC}"
info "Databases:     ${DIM}MariaDB/MySQL and Jen's database in it — no level below removes them (they are yours)${NC}"
blank
echo -e "  ${DIM}These are kept so you can reinstall without losing your setup.${NC}"
echo -e "  ${DIM}You can optionally remove them too — you'll be asked below.${NC}"
blank

# ── Service status ────────────────────────────────────────────────────────────
echo -e "  ${B}${C}CURRENT STATUS${NC}"
divider
blank
if systemctl is-active --quiet jen 2>/dev/null; then
    info "Jen v${INSTALLED_VER} is currently ${G}running${NC}"
else
    info "Jen v${INSTALLED_VER} is currently ${Y}stopped${NC}"
fi
blank

# ── Confirm removal ───────────────────────────────────────────────────────────
echo -e "  ${B}${R}CONFIRM UNINSTALL${NC}"
divider
blank
printf "  ${Y}  ▸${NC} Uninstall Jen v${INSTALLED_VER}? [y/N]: "
read -r CONFIRM
if [[ "${CONFIRM,,}" != "y" && "${CONFIRM,,}" != "yes" ]]; then
    info "Uninstall canceled."
    exit 0
fi

# ── Remove config too? ────────────────────────────────────────────────────────
blank
echo -e "  ${B}Config + data removal:${NC}"
blank
echo -e "    ${B}1)${NC}  Remove app only  ${DIM}(keep config, certs, keys, uploads, backups)${NC}  ${G}← recommended${NC}"
echo -e "    ${B}2)${NC}  Remove app + config  ${DIM}(keep certs, keys, uploads, backups)${NC}"
echo -e "    ${B}3)${NC}  Remove everything  ${R}(wipe all Jen data, uploads, and backups — irreversible)${NC}"
echo -e "  ${DIM}No level removes MariaDB or Jen's database: if the installer installed MariaDB for you, it is your database now.${NC}"
blank
printf "  ${Y}  ▸${NC} Choice [1]: "
read -r REMOVAL_LEVEL
REMOVAL_LEVEL="${REMOVAL_LEVEL:-1}"
blank

# Extra confirmation for full wipe
if [[ "$REMOVAL_LEVEL" == "3" ]]; then
    echo -e "  ${R}${B}WARNING: This permanently deletes all Jen data.${NC}"
    blank
    printf "  ${Y}  ▸${NC} Type ${B}DELETE${NC} to confirm full removal: "
    read -r DELETE_CONFIRM
    if [[ "$DELETE_CONFIRM" != "DELETE" ]]; then
        warn "Full removal canceled — downgrading to app-only removal."
        REMOVAL_LEVEL="1"
    fi
fi

blank
echo -e "  ${B}${C}REMOVING JEN${NC}"
divider
blank

# ── Stop and disable service ──────────────────────────────────────────────────
if systemctl is-active --quiet jen 2>/dev/null; then
    systemctl stop jen
    ok "Service stopped"
fi
if systemctl is-enabled --quiet jen 2>/dev/null; then
    systemctl disable jen
    ok "Service disabled"
fi

# ── Remove service file ───────────────────────────────────────────────────────
if [[ -f "$SERVICE_FILE" ]]; then
    rm -f "$SERVICE_FILE"
    systemctl daemon-reload
    ok "Removed systemd service"
fi

# ── Remove sudoers ────────────────────────────────────────────────────────────
if [[ -f "$SUDOERS_FILE" ]]; then
    rm -f "$SUDOERS_FILE"
    ok "Removed sudoers entry"
fi

# ── Remove the trigger path units ─────────────────────────────────────────────
# v7.1.0-beta.3 (Q213) — at EVERY level, as the sudoers entry they replaced: they are what lets the service
# user ask for a root run, and with the app gone nothing should be able to. (The two oneshot units and the
# updater stay at levels 1 and 2, as before; a reinstall puts the path units back.)
removed_path_units=0
for unit in jen-update.path jen-plugin-install.path; do
    systemctl disable --now "$unit" 2>/dev/null || true
    if [[ -f "/etc/systemd/system/$unit" ]]; then
        rm -f "/etc/systemd/system/$unit"
        removed_path_units=1
    fi
done
if [[ "$removed_path_units" == "1" ]]; then
    systemctl daemon-reload 2>/dev/null || true
    ok "Removed the trigger path units"
fi

# ── Remove app files ──────────────────────────────────────────────────────────
if [[ -d "$INSTALL_DIR" ]]; then
    rm -rf "$INSTALL_DIR"
    ok "Removed app directory  ${DIM}(${INSTALL_DIR})${NC}"
fi

# ── Level 2: remove config ────────────────────────────────────────────────────
if [[ "$REMOVAL_LEVEL" == "2" ]]; then
    if [[ -f "${CONFIG_DIR}/jen.config" ]]; then
        bak="${CONFIG_DIR}/jen.config.removed.$(date +%Y%m%d_%H%M%S)"
        cp "${CONFIG_DIR}/jen.config" "$bak"
        rm -f "${CONFIG_DIR}/jen.config"
        ok "Removed jen.config  ${DIM}(backup saved: ${bak})${NC}"
    fi
    ok "SSL certs, SSH keys, and backups preserved  ${DIM}(${CONFIG_DIR})${NC}"
fi

# ── Level 3: remove everything ────────────────────────────────────────────────
if [[ "$REMOVAL_LEVEL" == "3" ]]; then
    rm -rf "$CONFIG_DIR" "$CONTENT_DIR"
    ok "Removed all Jen data  ${DIM}(${CONFIG_DIR}, ${CONTENT_DIR})${NC}"
    if [[ -f "$LAYOUT_FILE" ]]; then
        rm -f "$LAYOUT_FILE"
        ok "Removed layout record  ${DIM}(${LAYOUT_FILE})${NC}"
    fi
    # v5.67.0-beta.9 (Q121, item d) — "everything" includes the root-privileged
    # self-updater and its two oneshot units, which this level used to leave
    # behind: a root-owned 0700 script and two unit files that name an
    # application that is no longer there. Nothing else here removes them
    # (levels 1 and 2 keep them, as they keep the config a reinstall expects).
    for unit in jen-update.service jen-plugin-install.service; do
        systemctl stop "$unit" 2>/dev/null || true
        if [[ -f "/etc/systemd/system/$unit" ]]; then
            rm -f "/etc/systemd/system/$unit"
            ok "Removed $unit"
        fi
    done
    if [[ -f "$INSTALLED_UPDATER" ]]; then
        rm -f "$INSTALLED_UPDATER"
        ok "Removed the root self-updater  ${DIM}(${INSTALLED_UPDATER})${NC}"
    fi
    systemctl daemon-reload 2>/dev/null || true
fi

# ── Done ──────────────────────────────────────────────────────────────────────
blank
echo -e "  ${R}╔══════════════════════════════════════════════════════╗${NC}"
echo -e "  ${R}║${NC}  ${B}Jen has been uninstalled.${NC}                             ${R}║${NC}"
echo -e "  ${R}╠══════════════════════════════════════════════════════╣${NC}"

case "$REMOVAL_LEVEL" in
    1)
        echo -e "  ${R}║${NC}  ${DIM}Config + keys preserved at: ${CONFIG_DIR}${NC}          ${R}║${NC}"
        echo -e "  ${R}║${NC}  ${DIM}To reinstall: sudo ./install.sh${NC}                    ${R}║${NC}"
        echo -e "  ${R}║${NC}  ${DIM}Your existing config will be detected automatically.${NC}${R}║${NC}" ;;
    2)
        echo -e "  ${R}║${NC}  ${DIM}SSL certs + SSH keys preserved at: ${CONFIG_DIR}${NC}   ${R}║${NC}"
        echo -e "  ${R}║${NC}  ${DIM}To reinstall: sudo ./install.sh${NC}                    ${R}║${NC}" ;;
    3)
        echo -e "  ${R}║${NC}  ${DIM}All Jen data has been removed.${NC}                     ${R}║${NC}"
        echo -e "  ${R}║${NC}  ${DIM}To reinstall: sudo ./install.sh (fresh setup)${NC}      ${R}║${NC}" ;;
esac

echo -e "  ${R}╚══════════════════════════════════════════════════════╝${NC}"
echo ""
