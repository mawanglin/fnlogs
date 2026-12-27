#!/bin/bash
# 在 demo_run.sh 之后做演示数据抛光：归档样本、真实内网 IP、几份报告
set -e
bash "$HOME/demo_run.sh"

# 5 个归档样本（最新 3 个直接显示，其余走「查看全部归档」弹窗）
mkdir -p "$HOME/fnl-demo/var/archive"
cd "$HOME/fnl-demo/var/archive"
rm -f fnlogs-2026121*-1200_*.log
for i in 1 2 3 4 5; do
  f="fnlogs-2026121${i}-1200_2026121${i}-1300.log"
  printf '<134>Dec 27 12:00:00 RT-Main kernel: demo archive %s\n' "$i" > "$f"
  touch -d "2026-12-0${i} 13:00:00" "$f"
done

# HTTP 写入的来源 IP 都是 127.0.0.1，演示环境把种子设备的 IP 改成内网地址
python3 - <<'PY'
import sqlite3
m = {'RT-Main': '192.168.1.1', 'SW-Core-01': '192.168.1.2', 'NAS-01': '192.168.1.10',
     'AP-Living': '192.168.1.11', 'AP-Office': '192.168.1.12', 'Cam-Garage': '192.168.1.31',
     'Cam-Door': '192.168.1.32', 'Printer-2F': '192.168.1.55'}
db = sqlite3.connect('/home/admin/fnl-demo/var/logs.db')
c = db.cursor()
for h, ip in m.items():
    c.execute('UPDATE devices SET ip=? WHERE host=? AND ip=?', (ip, h, '127.0.0.1'))
    c.execute('UPDATE logs SET ip=? WHERE host=? AND ip=?', (ip, h, '127.0.0.1'))
    c.execute('DELETE FROM host_canon WHERE host=? OR canon=?', (ip, h))
# 已写入的告警记录文案里也带着 127.0.0.1（来源设备 IP），一并换成内网地址
for aid, msg in c.execute('SELECT id, message FROM alerts').fetchall():
    m2 = msg
    for h, ip in m.items():
        m2 = m2.replace(h + '（127.0.0.1）', h + '（' + ip + '）')
    if m2 != msg:
        c.execute('UPDATE alerts SET message=? WHERE id=?', (m2, aid))
db.commit()
print('ip fixed:', c.execute('SELECT COUNT(*) FROM devices WHERE ip LIKE "192.168.%"').fetchone()[0], 'devices')
PY

AUTH="admin:demo12345"
api() { curl -s -u "$AUTH" -H 'Content-Type: application/json' "$@"; }
B='http://127.0.0.1:18622'

# 生成几份报告（日报 / 周报 / 设备报告 / 告警分析）
api -X POST "$B/api/reports" -d '{"action":"generate","kind":"daily"}' >/dev/null || true
api -X POST "$B/api/reports" -d '{"action":"generate","kind":"weekly"}' >/dev/null || true
api -X POST "$B/api/reports" -d '{"action":"generate","kind":"device","dev":"RT-Main@192.168.1.1"}' >/dev/null || true
api -X POST "$B/api/ai/analyze" -d '{"limit":8}' >/dev/null || true

# 刚触发的告警（合并窗口 / 队列延迟）可能晚于上面的 IP 修正落库，这里再扫一遍
sleep 2
python3 - <<'PY2'
import sqlite3
m = {'RT-Main': '192.168.1.1', 'SW-Core-01': '192.168.1.2', 'NAS-01': '192.168.1.10',
     'AP-Living': '192.168.1.11', 'AP-Office': '192.168.1.12', 'Cam-Garage': '192.168.1.31',
     'Cam-Door': '192.168.1.32', 'Printer-2F': '192.168.1.55'}
db = sqlite3.connect('/home/admin/fnl-demo/var/logs.db')
for aid, msg in db.execute('SELECT id, message FROM alerts').fetchall():
    m2 = msg
    for h, ip in m.items():
        m2 = m2.replace(h + '（127.0.0.1）', h + '（' + ip + '）').replace(h + '(127.0.0.1)', h + '(' + ip + ')')
    if m2 != msg:
        db.execute('UPDATE alerts SET message=? WHERE id=?', (m2, aid))
db.commit()
print('alerts ip fixed')
PY2

echo "reports: $(api "$B/api/reports?limit=10" | python3 -c "import sys,json;d=json.load(sys.stdin);print(len(d.get('reports') or []),'份')")"
echo "archives: $(ls "$HOME/fnl-demo/var/archive" | wc -l)"
