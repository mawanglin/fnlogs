#!/bin/bash
# 一键构建日志中心 fpk
#   1) 同步源码到远端构建目录
#   2) 在 NAS 上运行 go vet / go test 并编译 linux/amd64 + linux/arm64（纯 Go，无需 CGO）
#   3) 用编译出的二进制补齐打包目录
#   4) 在 Linux 侧 /usr/local/bin/fnpack build（带开发者证书签名）
#   5) 产物落远端 dist/，再回填本地 dist/fnlogs_<ver>_all.fpk
set -euo pipefail

HOST="${FNLOGS_NAS_HOST:?请先设置 FNLOGS_NAS_HOST（NAS 地址）}"
PORT="${FNLOGS_NAS_PORT:-22}"
USER="${FNLOGS_NAS_USER:-admin}"
PW="${FNLOGS_NAS_PW:-}"
REPO="${FNLOGS_NAS_REPO:-/vol1/1000/Docker/Data/fnlogs-build}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VER="$(grep -m1 '^version=' "$ROOT/fpk/manifest" | cut -d= -f2 | tr -cd 'A-Za-z0-9._-')"
[ -n "$VER" ] || { echo "无法解析 fpk/manifest 版本号" >&2; exit 1; }
BUILD="$REPO/.build"

TMPDIR_LOCAL="$(mktemp -d)"
ASKPASS_SCRIPT=""
cleanup() {
  [ -n "$ASKPASS_SCRIPT" ] && rm -f "$ASKPASS_SCRIPT"
  rm -rf "$TMPDIR_LOCAL"
}
trap cleanup EXIT

SSH_ENV=()
SSH_OPTS=(-p "$PORT" -o StrictHostKeyChecking=accept-new)
SCP_OPTS=(-P "$PORT" -o StrictHostKeyChecking=accept-new)

if [ -n "$PW" ]; then
  # 通过临时 SSH_ASKPASS 脚本传递密码，绝不把密码放到命令行参数中暴露给进程表
  ASKPASS_SCRIPT="$(mktemp "$TMPDIR_LOCAL/askpass.XXXXXX")"
  chmod 700 "$ASKPASS_SCRIPT"
  cat > "$ASKPASS_SCRIPT" <<'EOF'
#!/bin/sh
printf '%s\n' "$FNLOGS_NAS_PW"
EOF
  SSH_ENV=(env "FNLOGS_NAS_PW=$PW" "SSH_ASKPASS=$ASKPASS_SCRIPT" "SSH_ASKPASS_REQUIRE=force" "DISPLAY=none")
fi

remote() { "${SSH_ENV[@]}" ssh "${SSH_OPTS[@]}" "$USER@$HOST" "$@"; }
send()   { "${SSH_ENV[@]}" scp -q "${SCP_OPTS[@]}" "$1" "$USER@$HOST:$2"; }
pull()   { "${SSH_ENV[@]}" scp -q "${SCP_OPTS[@]}" "$USER@$HOST:$1" "$2"; }

RTMP="$(remote "mktemp -d /tmp/fnlogs-build.XXXXXX")"
trap 'remote "rm -rf '\''$RTMP'\''" >/dev/null 2>&1 || true; cleanup' EXIT

echo "[1/5] sync source -> $REPO"
tar -czf "$TMPDIR_LOCAL/src.tgz" -C "$ROOT/src" .
send "$TMPDIR_LOCAL/src.tgz" "$RTMP/src.tgz"
send "$ROOT/tools/build_remote.sh" "$RTMP/build_remote.sh"
remote "mkdir -p '$REPO/src' '$BUILD/bin' && rm -rf '$REPO/src'/* && tar -xzf '$RTMP/src.tgz' -C '$REPO/src'"

echo "[2/5] vet + test + build amd64 + arm64"
remote "SRC='$REPO/src' OUT='$BUILD/bin' bash '$RTMP/build_remote.sh'" | tail -15

echo "[3/5] pull binaries"
mkdir -p "$ROOT/fpk/app/bin"
remote "cp -f '$BUILD/bin/fnlogs' '$RTMP/fnlogs-amd64' && cp -f '$BUILD/bin/fnlogs-arm64' '$RTMP/fnlogs-arm64'"
pull "$RTMP/fnlogs-amd64" "$ROOT/fpk/app/bin/fnlogs"
pull "$RTMP/fnlogs-arm64" "$ROOT/fpk/app/bin/fnlogs-arm64"
chmod 755 "$ROOT/fpk/app/bin/fnlogs" "$ROOT/fpk/app/bin/fnlogs-arm64"

echo "[4/5] package + sign in repo"
rm -f "$ROOT/fpk/fnlogs.fpk"
tar -czf "$TMPDIR_LOCAL/pkg.tgz" -C "$ROOT/fpk" --exclude=fnlogs.fpk .
send "$TMPDIR_LOCAL/pkg.tgz" "$RTMP/pkg.tgz"
remote "rm -rf '$BUILD/pkg' && mkdir -p '$BUILD/pkg' && tar -xzf '$RTMP/pkg.tgz' -C '$BUILD/pkg' && cd '$BUILD/pkg' && /usr/local/bin/fnpack build --key ~/.fnpack-sign/developer.key --cert ~/.fnpack-sign/developer.crt 2>&1 | tail -3"
remote "cd '$BUILD/pkg' && tar -tzvf fnlogs.fpk | grep -E 'cmd/main|bin/fnlogs' | head -4"

echo "[5/5] artifact -> repo dist + local dist"
remote "mkdir -p '$REPO/dist' && cp -f '$BUILD/pkg/fnlogs.fpk' '$REPO/dist/fnlogs_${VER}_all.fpk' && cp -f '$BUILD/pkg/fnlogs.fpk' '$RTMP/dist.fpk' && ls -l '$REPO/dist/fnlogs_${VER}_all.fpk'"
mkdir -p "$ROOT/dist"
pull "$RTMP/dist.fpk" "$ROOT/dist/fnlogs_${VER}_all.fpk"
ls -la "$ROOT/dist/fnlogs_${VER}_all.fpk"
