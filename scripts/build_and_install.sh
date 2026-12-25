#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
STORAGE_PY="$PROJECT_DIR/.rust-storage/rust_storage.py"

APP_DST="/Applications/Arcway.app"
BIN_DST="$HOME/.local/bin/arcway"
MCP_CONFIG="$HOME/.gemini/antigravity/mcp_config.json"

BUILD_ONLY=0
REPLACE_LEGACY=0
AUTO_CONNECT=0
REGISTER_MCP=0

for arg in "$@"; do
  case "$arg" in
    --build-only) BUILD_ONLY=1 ;;
    --replace-legacy) REPLACE_LEGACY=1 ;;
    --connect) AUTO_CONNECT=1 ;;
    --register-mcp) REGISTER_MCP=1 ;;
    -h|--help)
      echo "Usage: $0 [--build-only] [--replace-legacy] [--register-mcp] [--connect]"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 1
      ;;
  esac
done

echo "==> [1/6] Building release binary ..."
cd "$PROJECT_DIR"
if [ -f "$STORAGE_PY" ]; then
  python3 -B "$STORAGE_PY" run --project "$PROJECT_DIR" -- cargo build --release
  BIN_SRC="$PROJECT_DIR/.rust-artifacts/target/release/arcway"
else
  cargo build --release
  BIN_SRC="$PROJECT_DIR/target/release/arcway"
fi

if [ ! -x "$BIN_SRC" ]; then
  echo "ERROR: release binary missing at $BIN_SRC" >&2
  exit 1
fi

ARCH_INFO="$(file "$BIN_SRC")"
echo "    Binary: $ARCH_INFO"

if [ "$BUILD_ONLY" -eq 1 ]; then
  ls -lh "$BIN_SRC"
  exit 0
fi

echo "==> [2/6] Staging & signing $APP_DST ..."
STAGE_DIR="${PROJECT_DIR}/.rust-artifacts"
[ -d "$STAGE_DIR" ] || STAGE_DIR="${PROJECT_DIR}/target"
STAGE_APP="$STAGE_DIR/Arcway.app"
rm -rf "$STAGE_APP"
mkdir -p "$STAGE_APP/Contents/MacOS" "$STAGE_APP/Contents/Resources"
cp -f "$BIN_SRC" "$STAGE_APP/Contents/MacOS/arcway"
chmod 755 "$STAGE_APP/Contents/MacOS/arcway"

if [ -f "$PROJECT_DIR/assets/AppIcon.icns" ]; then
  cp -f "$PROJECT_DIR/assets/AppIcon.icns" "$STAGE_APP/Contents/Resources/AppIcon.icns"
fi

cat > "$STAGE_APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>zh_CN</string>
  <key>CFBundleDisplayName</key>
  <string>Arcway</string>
  <key>CFBundleExecutable</key>
  <string>arcway</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundleIdentifier</key>
  <string>io.github.kingbright.arcway</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>Arcway</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>0.1.0</string>
  <key>CFBundleVersion</key>
  <string>1</string>
  <key>LSMinimumSystemVersion</key>
  <string>13.0</string>
  <key>LSUIElement</key>
  <true/>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
PLIST

codesign --force --deep --sign - "$STAGE_APP"
codesign --verify --strict --verbose=1 "$STAGE_APP"

echo "==> [3/6] Migrating existing local profiles & Keychain credentials ..."
"$STAGE_APP/Contents/MacOS/arcway" cli migrate

echo "==> [4/6] Stopping old processes cleanly (zero-backup pure replacement) ..."
"$STAGE_APP/Contents/MacOS/arcway" cli shutdown >/dev/null 2>&1 || true
pkill -x arcway >/dev/null 2>&1 || true

if [ "$REPLACE_LEGACY" -eq 1 ]; then
  if [ -x "$HOME/.local/bin/easyconnect-rs" ]; then
    "$HOME/.local/bin/easyconnect-rs" cli shutdown >/dev/null 2>&1 || true
  fi
  pkill -x easyconnect-rs >/dev/null 2>&1 || true
  pkill -x zju-connect >/dev/null 2>&1 || true
  pkill -x EZ4Connect >/dev/null 2>&1 || true
fi

for _ in $(seq 1 25); do
  alive=0
  pgrep -x arcway >/dev/null 2>&1 && alive=1
  if [ "$REPLACE_LEGACY" -eq 1 ]; then
    pgrep -x easyconnect-rs >/dev/null 2>&1 && alive=1
    pgrep -x zju-connect >/dev/null 2>&1 && alive=1
    pgrep -x EZ4Connect >/dev/null 2>&1 && alive=1
  fi
  [ "$alive" -eq 0 ] && break
  sleep 0.2
done

pkill -9 -x arcway >/dev/null 2>&1 || true
if [ "$REPLACE_LEGACY" -eq 1 ]; then
  pkill -9 -x easyconnect-rs >/dev/null 2>&1 || true
  pkill -9 -x zju-connect >/dev/null 2>&1 || true
  pkill -9 -x EZ4Connect >/dev/null 2>&1 || true
fi

if pgrep -x arcway >/dev/null 2>&1; then
  echo "ERROR: arcway still running!" >&2
  exit 1
fi
if [ "$REPLACE_LEGACY" -eq 1 ] && (pgrep -x easyconnect-rs >/dev/null 2>&1 || pgrep -x EZ4Connect >/dev/null 2>&1 || pgrep -x zju-connect >/dev/null 2>&1); then
  echo "ERROR: legacy process still running!" >&2
  exit 1
fi

rm -rf "$APP_DST"
mv "$STAGE_APP" "$APP_DST"
mkdir -p "$(dirname "$BIN_DST")"
rm -f "$BIN_DST"
ln -s "$APP_DST/Contents/MacOS/arcway" "$BIN_DST"

if [ "$REPLACE_LEGACY" -eq 1 ]; then
  rm -rf "/Applications/EasyConnectRS.app" "/Applications/EZ4Connect.app"
  rm -f "$HOME/.local/bin/easyconnect-rs" "$HOME/.local/bin/easyconnect-mcp"
  rm -rf "$HOME/.local/share/easyconnect-mcp"
fi

if [ "$REGISTER_MCP" -eq 1 ] && [ -f "$MCP_CONFIG" ]; then
  echo "==> [5/6] Updating MCP config ($MCP_CONFIG) ..."
  python3 - "$MCP_CONFIG" "$BIN_DST" "$REPLACE_LEGACY" <<'PY'
import json, pathlib, sys
cfg_path = pathlib.Path(sys.argv[1])
bin_path = sys.argv[2]
replace_legacy = sys.argv[3] == "1"
data = json.loads(cfg_path.read_text(encoding="utf-8"))
servers = data.setdefault("mcpServers", {})
if replace_legacy:
    servers.pop("easyconnect", None)
servers["arcway"] = {
    "command": bin_path,
    "args": ["--mcp-server"],
    "env": {}
}
tmp = cfg_path.with_suffix(".json.tmp")
tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
tmp.replace(cfg_path)
print("    MCP arcway ->", bin_path, "--mcp-server")
PY
else
  echo "==> [5/6] Skipping MCP registration (pass --register-mcp to configure)"
fi

echo "==> [6/6] Launching $APP_DST & verifying real binary path ..."
/usr/bin/open -g -a "$APP_DST"
for _ in $(seq 1 30); do
  if "$BIN_DST" cli status 2>/dev/null | grep -q '"pid"'; then
    break
  fi
  sleep 0.2
done

NEW_PID="$(pgrep -x arcway | head -n 1 || true)"
if [ -z "$NEW_PID" ]; then
  echo "ERROR: arcway failed to start!" >&2
  exit 1
fi
LSOF_TXT="$(lsof -p "$NEW_PID" 2>/dev/null | awk '$4=="txt" {print $0}')"
echo "    PID=$NEW_PID"
echo "$LSOF_TXT" | head -n 3
if echo "$LSOF_TXT" | grep -qi "deleted"; then
  echo "ERROR: detected deleted/ghost binary mapping!" >&2
  exit 1
fi
if ! echo "$LSOF_TXT" | grep -q "$APP_DST/Contents/MacOS/arcway"; then
  echo "ERROR: running binary does not map to $APP_DST/Contents/MacOS/arcway!" >&2
  exit 1
fi

if [ "$AUTO_CONNECT" -eq 1 ]; then
  echo "==> Connecting active VPN profile ..."
  "$BIN_DST" cli connect
fi

echo "==> Installed footprint:"
du -sh "$APP_DST"
ps -o pid,rss,%cpu,comm -p "$NEW_PID"
echo "==> Done!"
