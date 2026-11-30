#!/bin/bash
# DocScan for macOS - build the package (the counterpart of build_package.ps1).
#
#   docscan-project/deploy/macos/build_package_macos.sh [out dir]      (default: ci-out/macos-package)
#
# Takes the yara / yarac of this repository (built: make) and builds the Go services for this Mac's architecture.
# Output: DocScan-<version>-macos-<arch>.tar.gz (for install-macos.sh, the curl one-liner) and an unsigned
# DocScan-<version>-macos-<arch>.pkg (double click: "Open Anyway" once in Privacy & Security; or
# sudo installer -pkg ... -target /), each with a .sha256.
# Without an Apple Developer ID the binaries carry an ad-hoc signature (needed on Apple Silicon). OpenSSL comes
# with the package (lib/), so a Mac without Homebrew runs yara too.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/../../.." && pwd)"
OUT="${1:-$REPO/ci-out/macos-package}"
ARCH="$(uname -m)"
SHA="$(git -C "$REPO" rev-parse --short=8 HEAD)"
VER="$(date +%Y%m%d)-$SHA"
NAME="DocScan-$VER-macos-$ARCH"
STAGE="$OUT/$NAME"

[ -x "$REPO/yara" ] && [ -x "$REPO/yarac" ] || { echo "build yara first (make)" >&2; exit 1; }
rm -rf "$STAGE"; mkdir -p "$STAGE"/{bin,lib,watcher,web,updater}

echo "==> yara, yarac + their libraries"
# the real binaries: yarac of an autotools build is a libtool wrapper script, the program is .libs/yarac
for b in yara yarac; do
  if file "$REPO/$b" | grep -q "Mach-O"; then cp "$REPO/$b" "$STAGE/bin/$b"; else cp "$REPO/.libs/$b" "$STAGE/bin/$b"; fi
done
# every non-system library (libyara, Homebrew OpenSSL) goes to lib/ and is loaded from there; the copied
# libraries are processed the same way (libyara needs libcrypto)
fix_deps() { # binary or library
  local f="$1" dep base
  for dep in $(otool -L "$f" | awk 'NR > 1 {print $1}' | { grep -vE '^(/usr/lib|/System|@)' || true; }); do
    base="$(basename "$dep")"
    if [ ! -f "$STAGE/lib/$base" ]; then
      # libyara of this build is not installed (/usr/local/lib): it is in .libs of the repository
      local from="$dep"
      [ -f "$from" ] || from="$REPO/.libs/$base"
      cp "$from" "$STAGE/lib/$base"
      chmod 644 "$STAGE/lib/$base"
      install_name_tool -id "@executable_path/../lib/$base" "$STAGE/lib/$base" 2>/dev/null
      fix_deps "$STAGE/lib/$base"
    fi
    install_name_tool -change "$dep" "@executable_path/../lib/$base" "$f" 2>/dev/null
  done
}
fix_deps "$STAGE/bin/yara"
fix_deps "$STAGE/bin/yarac"
# ad-hoc signatures (install_name_tool invalidates the linker's): Apple Silicon runs nothing unsigned
codesign -s - -f "$STAGE"/lib/*.dylib "$STAGE/bin/yara" "$STAGE/bin/yarac" 2>/dev/null
for b in yara yarac; do
  "$STAGE/bin/$b" --version >/dev/null || { echo "the packaged $b does not start" >&2; exit 1; }
done

echo "==> Go services (darwin/$ARCH)"
cd "$REPO/docscan-project/services"
go build -trimpath -ldflags="-s -w" -o "$STAGE/watcher/docscan-watcher" ./cmd/watcher
go build -trimpath -ldflags="-s -w" -o "$STAGE/web/docscan-web" ./cmd/web
go build -trimpath -ldflags="-s -w" -o "$STAGE/updater/docscan-updater" ./cmd/updater
codesign -s - -f "$STAGE/watcher/docscan-watcher" "$STAGE/web/docscan-web" "$STAGE/updater/docscan-updater" 2>/dev/null

cp "$REPO/docscan-project/deploy/macos/install-macos.sh" "$REPO/docscan-project/deploy/macos/uninstall-macos.sh" "$STAGE/"
chmod 755 "$STAGE"/*.sh
printf 'DocScan %s\nyara %s\nbuilt %s on %s (macOS %s)\n' "$VER" "$("$STAGE/bin/yara" --version)" \
  "$(date +%Y-%m-%dT%H:%M:%S)" "$(hostname -s)" "$(sw_vers -productVersion)" > "$STAGE/VERSION.txt"

echo "==> $NAME.tar.gz"
tar -czf "$OUT/$NAME.tar.gz" -C "$OUT" "$NAME"
shasum -a 256 "$OUT/$NAME.tar.gz" | awk '{print $1}' > "$OUT/$NAME.tar.gz.sha256"

echo "==> $NAME.pkg (unsigned)"
# the payload is the package itself in /Library/DocScan; postinstall runs install-macos.sh from there
SCRIPTS="$OUT/pkg-scripts"; rm -rf "$SCRIPTS"; mkdir -p "$SCRIPTS"
cat > "$SCRIPTS/postinstall" <<'POST'
#!/bin/bash
# runs as root after the files are in /Library/DocScan; the defaults: watch /Users, rules of the latest release
exec /Library/DocScan/install-macos.sh >> /var/log/docscan-install.log 2>&1
POST
chmod 755 "$SCRIPTS/postinstall"
pkgbuild --root "$STAGE" --install-location /Library/DocScan --scripts "$SCRIPTS" \
  --identifier ua.docscan.pkg --version "$VER" "$OUT/$NAME.pkg" >/dev/null
shasum -a 256 "$OUT/$NAME.pkg" | awk '{print $1}' > "$OUT/$NAME.pkg.sha256"
rm -rf "$SCRIPTS"

echo
ls -la "$OUT" | grep -E "\.(tar\.gz|pkg)" | awk '{print "  " $5 "  " $9}'
