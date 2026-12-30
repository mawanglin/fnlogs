#!/bin/sh
# router-log-forward.sh —— 把路由器上「不走 syslog」的日志补进 syslog 转发管道
#
# 背景：GL.iNet / OpenWrt 的「日志」页面有多个标签，但它们的数据源不同：
#   系统日志   = logd 环形缓冲（syslog）      → 转发开关能带走      ✔
#   内核日志   = /dev/kmsg，logd 也会收        → 一般能带走          ✔
#   崩溃日志   = 崩溃处理程序自己写的文件       → 不会进 syslog       ✘
#   云平台日志 = gl-cloud 守护进程自己的文件    → 不会进 syslog       ✘
#   Nginx 日志 = /var/log/nginx/*.log 文件     → 不会进 syslog       ✘
#
# 本脚本把后三类的文件 tail 出来，用 `logger` 重新注入本机 syslog，
# 于是它们会顺着已经配好的 log_ip 转发到日志中心，不需要额外开端口/装依赖。
#
# 用法：
#   sh router-log-forward.sh --probe                # 只看这台机器上有哪些日志文件
#   sh router-log-forward.sh                        # 前台跑（调试）
#   nohup sh router-log-forward.sh >/dev/null 2>&1 &  # 后台跑
#
# 开机自启（OpenWrt/GL）：
#   echo '/root/router-log-forward.sh >/dev/null 2>&1 &' >> /etc/rc.local
#
# 只想补某几类：编辑下面的 GLOBS，或用环境变量覆盖
#   GLOBS="/var/log/nginx/*.log" sh router-log-forward.sh
#
# 说明：默认用 logger 注入 syslog（零依赖）。若机器上没有 logger，
# 可改用 HTTP 直投模式（需要 fnlogs 的地址与 token）：
#   MODE=http FNLOGS_URL=http://192.168.1.10:8622 FNLOGS_TOKEN=xxxx sh router-log-forward.sh

set -u

MODE="${MODE:-syslog}"
FNLOGS_URL="${FNLOGS_URL:-http://192.168.1.10:8622}"
FNLOGS_TOKEN="${FNLOGS_TOKEN:-}"
HOSTTAG="${HOSTTAG:-$(cat /proc/sys/kernel/hostname 2>/dev/null || echo router)}"

# 候选日志文件（通配符），不存在的会被自动跳过
GLOBS="${GLOBS:-/var/log/nginx/*.log /var/log/*.log /tmp/crashlog/*.log /tmp/log/*.log /tmp/*.log}"

# 按文件名给一个合理的 syslog 设施/级别；不匹配的用 daemon.info
prio_for() {
  case "$1" in
    *error*|*err*)  echo "daemon.err" ;;
    *crash*)        echo "daemon.crit" ;;
    *cloud*)        echo "daemon.notice" ;;
    *access*)       echo "local0.info" ;;
    *)              echo "daemon.info" ;;
  esac
}

expand() {
  for g in $GLOBS; do
    for f in $g; do
      [ -f "$f" ] && [ -r "$f" ] && echo "$f"
    done
  done
}

if [ "${1:-}" = "--probe" ]; then
  echo "主机: $HOSTTAG"
  echo "syslog 转发目标: $(uci get system.@system[0].log_ip 2>/dev/null || echo '未配置')"
  echo "转发协议: $(uci get system.@system[0].log_proto 2>/dev/null || echo udp)"
  echo "日志级别: $(uci get system.@system[0].log_level 2>/dev/null || echo 默认)"
  echo
  echo "本机可读的日志文件："
  found=0
  for f in $(expand); do
    printf '  %-46s %8s  %s\n' "$f" "$(wc -c <"$f" 2>/dev/null | tr -d ' ')" "→ $(prio_for "$f")"
    found=$((found + 1))
  done
  [ "$found" -eq 0 ] && echo "  (没找到，检查 GLOBS 或权限)"
  echo
  echo "当前 syslog 缓冲里最后 3 条（确认转发管道本身是通的）："
  logread 2>/dev/null | tail -3 | sed 's/^/  /'
  exit 0
fi

FILES="$(expand)"
if [ -z "$FILES" ]; then
  echo "没有可读的日志文件，先跑 --probe 看看" >&2
  exit 1
fi

post_syslog() { # $1=来源文件 $2=内容
  if command -v logger >/dev/null 2>&1; then
    logger -t "$(basename "$1")" -p "$(prio_for "$1")" -- "$2"
  else
    echo "缺少 logger，请改用 MODE=http" >&2
    return 1
  fi
}

url_safe() {
  # 只保留安全 URL 字符，避免特殊字符截断 query 参数
  printf '%s' "$1" | tr -cd 'A-Za-z0-9._-'
}

post_http() { # $1=来源文件 $2=内容
  sev=6
  case "$(prio_for "$1")" in
    *crit*) sev=2 ;;
    *err*)  sev=3 ;;
    *notice*) sev=5 ;;
  esac
  safe_host="$(url_safe "$HOSTTAG")"
  safe_app="$(url_safe "$(basename "$1")")"
  url="$FNLOGS_URL/api/ingest?host=$safe_host&app=$safe_app&severity=$sev"
  if command -v curl >/dev/null 2>&1; then
    # Token 通过 stdin config 传给 Header，避免出现在进程表和 URL 中
    {
      [ -n "$FNLOGS_TOKEN" ] && printf 'header = "X-Ingest-Token: %s"\n' "$FNLOGS_TOKEN"
    } | {
      cfg_tmp="$(mktemp /tmp/fnlogs-curl.XXXXXX 2>/dev/null || echo /tmp/fnlogs-curl.$$)"
      chmod 600 "$cfg_tmp" 2>/dev/null || true
      cat > "$cfg_tmp"
      printf '%s' "$2" | curl -s -m 5 -K "$cfg_tmp" -X POST \
        -H 'Content-Type: text/plain; charset=utf-8' \
        "$url" --data-binary @- >/dev/null 2>&1
      rm -f "$cfg_tmp"
    }
  else
    # busybox wget 兜底：写入 0600 临时文件再 POST，避免日志内容进命令行参数
    body_tmp="$(mktemp /tmp/fnlogs-body.XXXXXX 2>/dev/null || echo /tmp/fnlogs-body.$$)"
    chmod 600 "$body_tmp" 2>/dev/null || true
    printf '%s' "$2" > "$body_tmp"
    wget -q -O /dev/null \
      --header="X-Ingest-Token: $FNLOGS_TOKEN" \
      --header='Content-Type: text/plain; charset=utf-8' \
      --post-file="$body_tmp" \
      "$url" 2>/dev/null
    rm -f "$body_tmp"
  fi
}

send() {
  if [ "$MODE" = "http" ]; then post_http "$1" "$2"; else post_syslog "$1" "$2"; fi
}

CHILD_PIDS=""
cleanup() {
  for p in $CHILD_PIDS; do
    kill "$p" 2>/dev/null || true
  done
}
trap cleanup INT TERM EXIT

echo "补全转发启动：模式=$MODE 主机=$HOSTTAG"
printf '%s\n' "$FILES" | while IFS= read -r f; do
  [ -n "$f" ] && echo "  监视 $f  →  $(prio_for "$f")"
done

# 每个文件一个 tail -F（能自动跟住轮转），-n 0 表示只发新增，不重放历史
OLD_IFS="$IFS"
IFS='
'
for f in $FILES; do
  [ -n "$f" ] || continue
  (
    tail -F -n 0 "$f" 2>/dev/null | while IFS= read -r line; do
      [ -n "$line" ] || continue
      case "$line" in "==> "*) continue ;; esac
      send "$f" "$line"
    done
  ) &
  CHILD_PIDS="$CHILD_PIDS $!"
done
IFS="$OLD_IFS"

wait
