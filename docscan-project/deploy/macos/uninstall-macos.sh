#!/bin/bash
# DocScan for macOS - uninstall (the counterpart of uninstall.ps1).
#
#   sudo ./uninstall-macos.sh [--purge]          --purge: also the data (results, quarantine, macros, lists)
#   ./uninstall-macos.sh --user --prefix <dir>   (the test install of install-macos.sh --user)
set -uo pipefail

PURGE=0; USER_MODE=0; PREFIX=""
while [ $# -gt 0 ]; do
  case "$1" in
    --purge) PURGE=1; shift ;;
    --user) USER_MODE=1; shift ;;
    --prefix) PREFIX="$2"; shift 2 ;;
    *) echo "unknown option $1" >&2; exit 1 ;;
  esac
done
if [ "$USER_MODE" = 1 ]; then
  [ -n "$PREFIX" ] || { echo "--user needs --prefix" >&2; exit 1; }
  INSTALL="$PREFIX/DocScan"; DATA="$PREFIX/Application Support/DocScan"
  AGENTS="$HOME/Library/LaunchAgents"; DOMAIN="gui/$(id -u)"
else
  [ "$(id -u)" = 0 ] || { echo "run as root: sudo $0" >&2; exit 1; }
  INSTALL="${PREFIX:-/Library/DocScan}"
  DATA="${PREFIX:+$PREFIX/data}"; DATA="${DATA:-/Library/Application Support/DocScan}"
  AGENTS="/Library/LaunchDaemons"; DOMAIN="system"
fi

for l in ua.docscan.watcher ua.docscan.web ua.docscan.updater; do
  launchctl bootout "$DOMAIN/$l" 2>/dev/null && echo "service $l stopped"
  rm -f "$AGENTS/$l.plist"
done
if [ "$USER_MODE" = 0 ]; then
  security delete-certificate -c "DocScan Web 127.0.0.1" /Library/Keychains/System.keychain >/dev/null 2>&1 \
    && echo "web certificate removed from the System keychain"
  OSSEC=/Library/Ossec/etc/ossec.conf
  if [ -f "$OSSEC" ] && grep -q "<!-- DocScan begin -->" "$OSSEC"; then
    python3 - "$OSSEC" <<'PY'
import re, sys
p = sys.argv[1]
s = open(p, encoding="utf-8").read()
open(p, "w", encoding="utf-8").write(re.sub(r"\s*<!-- DocScan begin -->.*?<!-- DocScan end -->\n?", "\n", s, flags=re.S))
PY
    /Library/Ossec/bin/wazuh-control restart >/dev/null 2>&1
    echo "Wazuh agent: DocScan <localfile> removed"
  fi
fi
rm -rf "$INSTALL" && echo "program removed: $INSTALL"
if [ "$PURGE" = 1 ]; then
  rm -rf "$DATA" && echo "data removed: $DATA"
else
  echo "data kept: $DATA (--purge removes it)"
fi
