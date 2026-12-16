#!/bin/bash
# DocScan for macOS - install / update (the counterpart of install.ps1 on Windows).
#
#   sudo ./install-macos.sh [--watch /Users] [--rules <DocScan-rules-bundle.zip | URL>] [--detect-only]
#                           [--no-wazuh] [--no-web] [--web-port 8741] [--workers N]
#   ./install-macos.sh --user --prefix <dir> --watch <test dir>     (test: no root, everything under <dir>,
#                                                                     launchd agents of this user)
#
# What it does:
#   1) program -> /Library/DocScan (bin/yara, bin/yarac, lib/, watcher/, web/, updater/, VERSION.txt);
#      data   -> /Library/Application Support/DocScan (results, quarantine, macros, lists, critical, update, web),
#      root only (700);
#   2) rules: --rules <bundle> (signed yara-docscan-rules release, verified by docscan-updater) or the latest
#      GitHub release; an update keeps the installed rules when --rules is not given;
#   3) three launchd daemons (the Windows services): ua.docscan.watcher / .web / .updater - start with the
#      system, root, restarted after a failure, background priority;
#   4) web interface https://docscan.localhost/ (port 443 if free; system install only) and https://127.0.0.1:<port>/: certificate trusted in the System keychain, admin password;
#   5) Wazuh agent (/Library/Ossec): <localfile> json for results/docscan-results.json and docscan-updates.json.
# Full Disk Access cannot be granted by a script (macOS privacy, TCC): the installer says what to switch on.
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"      # the unpacked package (this script lies in it)
WATCH=()
RULES=""
DETECT_ONLY=0
NO_WAZUH=0
NO_WEB=0
WEB_PORT=8741
WORKERS=0
USER_MODE=0
PREFIX=""
RULES_URL="https://github.com/rifatismailov/yara-docscan-rules/releases/latest/download/DocScan-rules-bundle.zip"

die() { echo "ERROR: $*" >&2; exit 1; }
step() { echo "==> $*"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --watch) WATCH+=("$2"); shift 2 ;;
    --rules) RULES="$2"; shift 2 ;;
    --detect-only) DETECT_ONLY=1; shift ;;
    --no-wazuh) NO_WAZUH=1; shift ;;
    --no-web) NO_WEB=1; shift ;;
    --web-port) WEB_PORT="$2"; shift 2 ;;
    --workers) WORKERS="$2"; shift 2 ;;
    --user) USER_MODE=1; shift ;;
    --prefix) PREFIX="$2"; shift 2 ;;
    -h|--help) sed -n '2,22p' "$0"; exit 0 ;;
    *) die "unknown option $1 (--help)" ;;
  esac
done
[ ${#WATCH[@]} -gt 0 ] || WATCH=("/Users")

if [ "$USER_MODE" = 1 ]; then
  [ -n "$PREFIX" ] || die "--user needs --prefix <test folder>"
  INSTALL="$PREFIX/DocScan"
  DATA="$PREFIX/Application Support/DocScan"
  AGENTS="$HOME/Library/LaunchAgents"
  DOMAIN="gui/$(id -u)"
  NO_WAZUH=1
else
  [ "$(id -u)" = 0 ] || die "run as root: sudo $0 ..."
  INSTALL="${PREFIX:-/Library/DocScan}"
  DATA="${PREFIX:+$PREFIX/data}"
  DATA="${DATA:-/Library/Application Support/DocScan}"
  AGENTS="/Library/LaunchDaemons"
  DOMAIN="system"
fi
[ -x "$SRC/bin/yara" ] && [ -x "$SRC/watcher/docscan-watcher" ] || die "not a DocScan package: $SRC/bin/yara or watcher/ missing"
for p in "${WATCH[@]}"; do [ -d "$p" ] || die "--watch $p: no such folder"; done

LABELS=(ua.docscan.watcher ua.docscan.web ua.docscan.updater)
stop_services() {
  for l in "${LABELS[@]}"; do launchctl bootout "$DOMAIN/$l" 2>/dev/null || true; done
}

# --- 1. program + data ---
step "program -> $INSTALL, data -> $DATA"
stop_services
mkdir -p "$INSTALL"
if [ "$SRC" != "$INSTALL" ]; then
  # the program files of the package; the installed rules stay (an update never replaces them silently)
  for d in bin lib watcher web updater; do
    [ -d "$SRC/$d" ] || continue
    rm -rf "$INSTALL/$d"
    cp -R "$SRC/$d" "$INSTALL/$d"
  done
  for f in VERSION.txt install-macos.sh uninstall-macos.sh; do
    [ -f "$SRC/$f" ] && cp "$SRC/$f" "$INSTALL/$f"
  done
fi
for d in results quarantine macros lists critical update web; do mkdir -p "$DATA/$d"; done
# the black list was removed (v1.0.11): its files of an older install go
rm -f "$DATA"/lists/blacklist.json "$DATA"/lists/blacklist.json.sig "$DATA"/lists/blacklist.json.prev \
      "$DATA"/lists/blacklist.local.json "$DATA"/lists/blacklist.local.json.prev
if [ "$USER_MODE" = 0 ]; then
  chown -R root:wheel "$INSTALL" "$DATA"
  chmod 755 "$INSTALL"
  chmod 700 "$DATA"
fi
: >> "$DATA/results/docscan-results.json"
: >> "$DATA/results/docscan-updates.json"

# --- 2. rules ---
UPD="$INSTALL/updater/docscan-updater"
if [ -n "$RULES" ] || [ ! -f "$INSTALL/rules/VERSION.txt" ]; then
  src="${RULES:-$RULES_URL}"
  case "$src" in
    http://*|https://*)
      tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
      step "rules: downloading $src"
      curl -fsSL "$src" -o "$tmp/DocScan-rules-bundle.zip" || die "rules download failed: $src"
      src="$tmp/DocScan-rules-bundle.zip" ;;
  esac
  step "rules: $src (signature checked by docscan-updater)"
  "$UPD" -DataDir "$DATA" -InstallDir "$INSTALL" -InstallRules "$src" || die "the rules bundle was not installed"
else
  step "rules: kept $(head -1 "$INSTALL/rules/VERSION.txt")"
fi
CRIT="$INSTALL/rules/critical"
# files of an older version in clear (rules, quarantine, macro store) -> encrypted (services/pkg/dsenc)
"$UPD" -EncryptOld -InstallDir "$INSTALL" -DataDir "$DATA" || echo "WARNING: some old DocScan files are still in clear" >&2

# --- 3. launchd services ---
plist() { # label, program, args...
  local label="$1"; shift
  local f="$AGENTS/$label.plist"
  {
    echo '<?xml version="1.0" encoding="UTF-8"?>'
    echo '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">'
    echo '<plist version="1.0"><dict>'
    echo "  <key>Label</key><string>$label</string>"
    echo '  <key>ProgramArguments</key><array>'
    for a in "$@"; do
      a="${a//&/&amp;}"; a="${a//</&lt;}"; a="${a//>/&gt;}"
      echo "    <string>$a</string>"
    done
    echo '  </array>'
    echo '  <key>RunAtLoad</key><true/>'
    echo '  <key>KeepAlive</key><true/>'          # restarted after a failure (and after an exit)
    echo '  <key>ThrottleInterval</key><integer>10</integer>'
    echo '  <key>ProcessType</key><string>Background</string>'
    echo '  <key>LowPriorityIO</key><true/>'
    echo "  <key>StandardErrorPath</key><string>$DATA/results/$label.err</string>"
    echo '</dict></plist>'
  } > "$f"
  [ "$USER_MODE" = 1 ] || { chown root:wheel "$f"; chmod 644 "$f"; }
  launchctl bootstrap "$DOMAIN" "$f" || die "launchctl bootstrap $label failed"
}

mkdir -p "$AGENTS"
args=()
for p in "${WATCH[@]}"; do args+=(-WatchPath "$p"); done
args+=(-Yara "$INSTALL/bin/yara" -Yarac "$INSTALL/bin/yarac" -Rules "$INSTALL/rules/docscan-index.yar")
args+=(-OutDir "$DATA/results" -BackupDir "$DATA/quarantine" -MacroDir "$DATA/macros")
args+=(-Whitelist "$DATA/lists/whitelist.json")   # exceptions (+ whitelist.local.json next to it)
args+=(-Settings "$DATA/settings.json")
[ -d "$CRIT" ] && args+=(-CriticalRules "$CRIT" -CriticalOut "$DATA/critical/critical.json")
[ "$DETECT_ONLY" = 1 ] && args+=(-NoDisarm)
[ "$WORKERS" -gt 0 ] && args+=(-Workers "$WORKERS")
step "service ua.docscan.watcher (watching ${WATCH[*]})"
plist ua.docscan.watcher "$INSTALL/watcher/docscan-watcher" "${args[@]}"

# the updater runs only when it has something to do (updates.json mode / lists); here: always, it idles
step "service ua.docscan.updater"
plist ua.docscan.updater "$UPD" -DataDir "$DATA" -InstallDir "$INSTALL"

# --- 4. web interface ---
if [ "$NO_WEB" = 0 ]; then
  WEB="$INSTALL/web/docscan-web"
  step "web interface https://docscan.localhost/ (and https://127.0.0.1:$WEB_PORT/)"
  out="$("$WEB" -InitTLS -DataDir "$DATA" 2>&1 | tail -1)" || die "certificate: $out"
  if [ "$USER_MODE" = 0 ] && [ -f "$DATA/web/cert.cer" ]; then
    # trusted for https://docscan.localhost and https://127.0.0.1 (a leaf certificate, not a CA)
    security delete-certificate -c "DocScan Web 127.0.0.1" /Library/Keychains/System.keychain >/dev/null 2>&1 || true
    security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$DATA/web/cert.cer" \
      && echo "  certificate trusted in the System keychain" || echo "  WARNING: the certificate is not trusted (the browser will warn)"
  fi
  # the temporary password is only in web/initial-password.txt (root only), never in the output or the install log
  "$WEB" -InitAuth -DataDir "$DATA" -Listen "127.0.0.1:$WEB_PORT" >/dev/null 2>&1 || die "web: the admin password was not created"
  # port 443 (https://docscan.localhost/ without a port): only a root daemon can bind it; busy - docscan-web stays on $WEB_PORT
  NAME_LISTEN="127.0.0.1:443"
  [ "$USER_MODE" = 1 ] && NAME_LISTEN=""
  plist ua.docscan.web "$WEB" -DataDir "$DATA" -InstallDir "$INSTALL" -Listen "127.0.0.1:$WEB_PORT" "-NameListen=$NAME_LISTEN"
fi

# --- 5. Wazuh agent ---
OSSEC=/Library/Ossec/etc/ossec.conf
if [ "$NO_WAZUH" = 0 ] && [ -f "$OSSEC" ]; then
  step "Wazuh agent: $OSSEC"
  cp "$OSSEC" "$DATA/update/ossec.conf.$(date +%Y%m%d-%H%M%S).bak"
  # our block between markers, replaced on every install
  python3 - "$OSSEC" "$DATA/results" <<'PY'
import re, sys
p, res = sys.argv[1], sys.argv[2]
s = open(p, encoding="utf-8").read()
s = re.sub(r"\s*<!-- DocScan begin -->.*?<!-- DocScan end -->\n?", "\n", s, flags=re.S)
block = "  <!-- DocScan begin -->\n" + "".join(
    "  <localfile>\n    <log_format>json</log_format>\n    <location>%s/%s</location>\n  </localfile>\n" % (res, f)
    for f in ("docscan-results.json", "docscan-updates.json")) + "  <!-- DocScan end -->\n"
i = s.rfind("</ossec_config>")
if i < 0:
    sys.exit("ossec.conf has no </ossec_config>")
open(p, "w", encoding="utf-8").write(s[:i] + block + s[i:])
PY
  /Library/Ossec/bin/wazuh-control restart >/dev/null 2>&1 && echo "  agent restarted" || echo "  WARNING: restart the Wazuh agent by hand"
fi

# --- result ---
sleep 3
echo
echo "DocScan installed: $(head -1 "$INSTALL/VERSION.txt" 2>/dev/null)"
echo "  program:  $INSTALL"
echo "  data:     $DATA  (results/docscan-results.json, watcher.log, quarantine/)"
echo "  watching: ${WATCH[*]}  ($([ "$DETECT_ONLY" = 1 ] && echo "detection only" || echo "disarm enabled"))"
echo "  rules:    $(head -1 "$INSTALL/rules/VERSION.txt" 2>/dev/null)"
for l in "${LABELS[@]}"; do
  st="$(launchctl print "$DOMAIN/$l" 2>/dev/null | awk -F'= ' '/^\tstate/ {print $2; exit}')"
  echo "  service:  $l ${st:-not loaded}"
done
WEB_URL="$(head -1 "$DATA/web/url.txt" 2>/dev/null | tr -d '\r')"
[ "$NO_WEB" = 0 ] && echo "  web:      ${WEB_URL:-https://docscan.localhost:$WEB_PORT/} (also https://127.0.0.1:$WEB_PORT/; user admin; temporary password in $DATA/web/initial-password.txt)"
if [ "$USER_MODE" = 0 ]; then
  echo
  echo "  !! Full Disk Access: System Settings > Privacy & Security > Full Disk Access -> add"
  echo "     $INSTALL/watcher/docscan-watcher and $INSTALL/bin/yara - without it Desktop, Documents and"
  echo "     Downloads cannot be read (macOS privacy protection)."
  open "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles" 2>/dev/null || true
fi
