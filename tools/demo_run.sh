#!/bin/bash
# 起一个「演示实例」：独立目录 + 假数据 + 模拟 AI + 源码目录里的前端，用来截界面配图 / 测试新前端
set -e
export PATH="$HOME/go1.23/bin:$PATH"
export GOPATH="$HOME/go"
export GOPROXY="https://goproxy.cn,direct"
export GOTOOLCHAIN=local

DEMO="$HOME/fnl-demo"
cd "$HOME/fnl-src/src"
CGO_ENABLED=0 go build -trimpath -o "$HOME/fnl-src/bin/fnlogs-demo" .

# 模拟 AI（OpenAI 兼容，127.0.0.1:18080）+ 推送接收端（127.0.0.1:18081）
pgrep -f 'mock_ai_server.py' | xargs -r kill 2>/dev/null || true
sleep 0.5
setsid nohup python3 "$HOME/mock_ai_server.py" > /tmp/mock_ai.out 2>&1 < /dev/null &
sleep 1

pgrep -f 'fnl-src/bin/fnlogs-demo' | xargs -r kill 2>/dev/null || true
sleep 1
rm -rf "$DEMO"
mkdir -p "$DEMO/etc" "$DEMO/var"

cat > "$DEMO/etc/config.json" <<'JSON'
{
  "syslog_udp": false, "syslog_tcp": false, "syslog_port": 18514, "extra_ports": [],
  "http_ingest": true, "ingest_token": "demotoken", "anon_ingest": false,
  "tail_paths": [], "tail_syslog_format": true,
  "retention_days": 30, "max_db_mb": 8192, "reverse_dns": false,
  "web_user": "admin", "web_password": "demo12345", "web_direct_enable": true,
  "listen_ipv6": false, "push_min_interval_sec": 2,
  "ai_enable": true, "ai_base_url": "http://127.0.0.1:18080/v1", "ai_model": "deepseek-flash",
  "ai_api_key": "sk-mock-1234567890", "ai_timeout_sec": 30, "ai_auto_alert": false,
  "report_enable": false, "report_ai": true, "theme": "dark"
}
JSON

cd "$DEMO"
TRIM_PKGETC="$DEMO/etc" TRIM_PKGVAR="$DEMO/var" FNL_WEB_DIR="$HOME/fnl-src/src/web" \
  setsid nohup "$HOME/fnl-src/bin/fnlogs-demo" --port 18622 --log "$DEMO/run.log" >/dev/null 2>&1 < /dev/null &
sleep 4
echo -n "status: "; curl -s -u admin:demo12345 http://127.0.0.1:18622/api/status | head -c 120; echo

# 假日志
python3 "$HOME/demo_seed.py"
sleep 1

AUTH="admin:demo12345"
api() { curl -s -u "$AUTH" -H 'Content-Type: application/json' "$@"; }

# 三条演示规则（webhook 指向本机接收端，保证推送成功）
api -X POST http://127.0.0.1:18622/api/rules -d '{"name":"WAN 链路抖动","enabled":true,"host":"RT-Main","sev_max":4,"keyword":"link","exclude":"","merge_sec":5,"cooldown":300,"channel":"webhook","target":"http://127.0.0.1:18081/hook"}' >/dev/null
api -X POST http://127.0.0.1:18622/api/rules -d '{"name":"打印机卡纸 / 缺纸","enabled":true,"host":"Printer-2F","sev_max":3,"keyword":"paper","exclude":"completed","merge_sec":5,"cooldown":180,"channel":"webhook","target":"http://127.0.0.1:18081/hook"}' >/dev/null
api -X POST http://127.0.0.1:18622/api/rules -d '{"name":"SSH 登录失败","enabled":false,"host":"","sev_max":4,"keyword":"Failed password","exclude":"","merge_sec":60,"cooldown":300,"channel":"pushplus","target":""}' >/dev/null

# 触发几条告警（等合并窗口 5 秒后由引擎推送入库）
ING='http://127.0.0.1:18622/api/ingest?token=demotoken'
for msg in 'WAN link down: pppoe session terminated' 'WAN link up: 1000Mbps full-duplex'; do
  curl -s -X POST "$ING" -H 'Content-Type: application/json' -d "{\"host\":\"RT-Main\",\"ip\":\"192.168.1.3\",\"severity\":3,\"app\":\"wan\",\"msg\":\"$msg\"}" >/dev/null
done
curl -s -X POST "$ING" -H 'Content-Type: application/json' -d '{"host":"Printer-2F","ip":"192.168.1.55","severity":3,"app":"print","msg":"paper jam at tray 2"}' >/dev/null
sleep 9

# 让 AI 分析第一条告警（写入建议）
AID=$(api 'http://127.0.0.1:18622/api/alerts?limit=1' | python3 -c "import sys,json;d=json.load(sys.stdin);a=d.get('alerts') or [];print(a[0]['id'] if a else '')")
if [ -n "$AID" ]; then
  api -X POST http://127.0.0.1:18622/api/ai/analyze -d "{\"alert_id\":$AID}" >/dev/null || true
fi
echo "rules: $(api http://127.0.0.1:18622/api/rules | head -c 80)"
echo "alerts: $(api 'http://127.0.0.1:18622/api/alerts?limit=5' | python3 -c "import sys,json;d=json.load(sys.stdin);print(len(d.get('alerts') or []),'条')")"
