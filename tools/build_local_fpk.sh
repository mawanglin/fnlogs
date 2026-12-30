#!/bin/bash
# 本地构建与打包 fnlogs 双架构 fpk（无需连接 NAS）：
#   1) 运行 go vet 与 go test -race
#   2) 交叉编译 linux/amd64 + linux/arm64（CGO_ENABLED=0，去符号）
#   3) 使用本机 fnpack 打包到 dist/fnlogs_<ver>_all.fpk
#   4) 校验 manifest 与包内关键文件，并按规则在 dist/ 仅保留最新 2 个版本
set -euo pipefail

export PATH="/config/go/bin:/config/.local/bin:$PATH"
export GOPATH="${GOPATH:-/config/gopath}"
export GOPROXY="${GOPROXY:-https://goproxy.cn,direct}"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VER="$(grep -m1 '^version=' "$ROOT/fpk/manifest" | cut -d= -f2 | tr -cd 'A-Za-z0-9._-')"
[ -n "$VER" ] || { echo "无法解析 fpk/manifest 版本号" >&2; exit 1; }
FNPACK="${FNPACK_BIN:-$(command -v fnpack || echo /config/.local/bin/fnpack)}"
[ -x "$FNPACK" ] || { echo "找不到可执行文件 fnpack：$FNPACK" >&2; exit 1; }

echo "[1/4] go vet & go test -race"
(cd "$ROOT/src" && go vet ./... && go test -race ./...)

echo "[2/4] build linux/amd64 & linux/arm64"
mkdir -p "$ROOT/fpk/app/bin"
(
  cd "$ROOT/src"
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "-s -w -buildid=" -o "$ROOT/fpk/app/bin/fnlogs" .
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags "-s -w -buildid=" -o "$ROOT/fpk/app/bin/fnlogs-arm64" .
)
chmod 755 "$ROOT/fpk/app/bin/fnlogs" "$ROOT/fpk/app/bin/fnlogs-arm64"
chmod 755 "$ROOT/fpk/cmd"/*

echo "[3/4] verify manifest & build fpk"
if command -v python3 >/dev/null 2>&1; then
  python3 "$ROOT/tools/check_manifest.py" "$ROOT/fpk"
elif [ -x /lsiopy/bin/python3 ]; then
  /lsiopy/bin/python3 "$ROOT/tools/check_manifest.py" "$ROOT/fpk"
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
cp -a "$ROOT/fpk/." "$STAGE/"
rm -f "$STAGE/fnlogs.fpk"

(cd "$STAGE" && "$FNPACK" build -d "$STAGE")
OUT_FPK="$ROOT/dist/fnlogs_${VER}_all.fpk"
mkdir -p "$ROOT/dist"
cp -f "$STAGE/fnlogs.fpk" "$OUT_FPK"

echo "[4/4] artifact summary & retention (keep latest 2 versions)"
ls -lh "$OUT_FPK"
sha256sum "$OUT_FPK"
tar -tzvf "$OUT_FPK" | grep -E 'manifest|cmd/main|app/ui/config|app\.tgz' || true

# 按版本保留规则：dist/ 默认仅保留最新 2 个 fpk 版本
mapfile -t ALL_FPKS < <(ls -t "$ROOT/dist"/fnlogs_*_all.fpk 2>/dev/null || true)
if [ "${#ALL_FPKS[@]}" -gt 2 ]; then
  for old in "${ALL_FPKS[@]:2}"; do
    echo "清理旧版产物: $old"
    rm -f "$old"
  done
fi
