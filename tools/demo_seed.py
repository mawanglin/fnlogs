import json, random, time, urllib.request

URL = 'http://127.0.0.1:18622/api/ingest?token=demotoken'

devices = [
    ('RT-Main',      '192.168.1.1'),
    ('SW-Core-01',   '192.168.1.2'),
    ('NAS-01',       '192.168.1.10'),
    ('AP-Living',    '192.168.1.11'),
    ('AP-Office',    '192.168.1.12'),
    ('Cam-Garage',   '192.168.1.31'),
    ('Cam-Door',     '192.168.1.32'),
    ('Printer-2F',   '192.168.1.55'),
]

samples = {
    'RT-Main': [
        (5, 'dhcpd', 'DHCPACK on 192.168.1.66 to 3c:cd:5d:11:22:33 (iPhone)'),
        (6, 'dhcpd', 'DHCPDISCOVER from aa:bb:cc:dd:ee:ff via br-lan'),
        (6, 'dnsmasq', 'read /etc/hosts - 12 names'),
        (4, 'wan', 'WAN link up: 1000Mbps full-duplex'),
        (3, 'firewall', 'blocked inbound tcp/23 from 203.0.113.7'),
    ],
    'SW-Core-01': [
        (5, 'ifmgr', 'GigabitEthernet1/0/24 link up 1000M full'),
        (5, 'ifmgr', 'GigabitEthernet1/0/7 link down'),
        (6, 'stp', 'port 3 received tcn bpdu, topology change detected'),
        (4, 'poe', 'port 8 power budget exceeded, class 4 device rejected'),
        (2, 'psu', 'power supply 2 failure detected'),
    ],
    'NAS-01': [
        (5, 'smbd', 'connect to service share from 192.168.1.66'),
        (4, 'smartd', 'Device /dev/sdc: 2 Currently unreadable sectors'),
        (6, 'cron', 'job rsync-backup finished in 42s'),
        (3, 'btrfs', 'scrub: 1 block had csum mismatch, corrected'),
    ],
    'AP-Living': [
        (5, 'hostapd', 'wlan0: STA 3c:cd:5d:11:22:33 IEEE 802.11: authenticated'),
        (5, 'hostapd', 'wlan0: STA 3c:cd:5d:11:22:33 WPA: pairwise key handshake completed (RSN)'),
        (4, 'hostapd', 'wlan1: STA deauthenticated (reason 3)'),
        (3, 'wifi', 'channel utilization 87%, consider moving to 5GHz'),
    ],
    'AP-Office': [
        (5, 'hostapd', 'wlan0: STA 02:00:00:00:02:38 associated'),
        (6, 'wifi', 'beacon interval adjusted to 100ms'),
        (4, 'wifi', 'radar detected on channel 52, switching to 36'),
    ],
    'Cam-Garage': [
        (5, 'onvif', 'motion detected, recording started (clip 2026-12-05 21:14)'),
        (6, 'onvif', 'snapshot uploaded to /share/cam/garage/2114.jpg'),
        (3, 'net', 'rtsp session timeout, reconnecting'),
        (2, 'net', 'connection to NVR lost for 95s'),
    ],
    'Cam-Door': [
        (5, 'onvif', 'doorbell pressed, notify sent to app'),
        (6, 'onvif', 'IR mode on (lux 3)'),
        (4, 'net', 'SD card write speed low: 8MB/s'),
    ],
    'Printer-2F': [
        (5, 'print', 'job 42 queued from 192.168.1.66 (A4 duplex)'),
        (6, 'print', 'job 42 completed, 3 pages'),
        (2, 'print', 'toner low: 8% remaining'),
        (3, 'print', 'paper jam at tray 2'),
    ],
}

random.seed(20261205)
now = time.time()
rows = []
# 近 22 小时，每小时 30~60 条，晚间更密
for h in range(22, -1, -1):
    base = now - h * 3600
    density = 55 if 18 <= (time.localtime(base).tm_hour) <= 23 else 28
    for _ in range(random.randint(density // 2, density)):
        host, ip = random.choice(devices)
        sev, app, msg = random.choice(samples[host])
        ts = int((base + random.random() * 3400) * 1000)
        rows.append((ts, host, ip, sev, app, msg))

rows.sort()
ok = 0
for ts, host, ip, sev, app, msg in rows:
    body = json.dumps({'ts': ts, 'host': host, 'ip': ip, 'severity': sev, 'app': app, 'msg': msg}).encode()
    req = urllib.request.Request(URL, data=body, headers={'Content-Type': 'application/json'}, method='POST')
    try:
        urllib.request.urlopen(req, timeout=5).read()
        ok += 1
    except Exception as e:
        print('fail', e)
        break
print('seeded', ok)
