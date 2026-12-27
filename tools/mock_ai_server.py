import json, re
from http.server import BaseHTTPRequestHandler, HTTPServer

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def do_GET(self):
        # /v1/models（OpenAI 兼容列表）；错误 Key 返回 401 便于测试提示
        if self.path.rstrip('/').endswith('/models'):
            if self.headers.get('Authorization') != 'Bearer sk-mock-1234567890':
                raw = json.dumps({'error': {'message': 'invalid api key', 'type': 'authentication_error'}}).encode()
                self.send_response(401)
            else:
                raw = json.dumps({'object': 'list', 'data': [{'id': 'qwen2.5:7b'}, {'id': 'deepseek-chat'}, {'id': 'mock-model'}]}).encode()
                self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        n = int(self.headers.get('Content-Length', 0))
        body = json.loads(self.rfile.read(n) or b'{}')
        auth = self.headers.get('Authorization', '')
        msgs = body.get('messages', [])
        user = msgs[-1]['content'] if msgs else ''
        m = re.search(r'请只回复两个字母：OK', user)
        if m:
            reply = 'OK'
        elif '【用户选中的日志】' in user or '【本次未选择日志】' in user:
            reply = ('## 初步判断\n\n'
                     '选中的报错集中在 **核心路由** 的 WAN 口：短时间内链路反复 up/down，随后出现 DHCP 续租失败与防火墙拦截记录；'
                     '其余设备的零星警告多为链路抖动引发的连锁现象。\n\n'
                     '## 关键依据\n\n'
                     '- `wan`：WAN link down / up 交替出现，通常是物理链路松动或上游 PPPoE 会话不稳定。\n'
                     '- `dhcpd` / `dnsmasq`：续租请求超时与 WAN 断开时间吻合，属于结果而非原因。\n'
                     '- `firewall`：拦截来源为外网扫描，与本次故障无直接关系，可暂时忽略。\n\n'
                     '## 建议步骤\n\n'
                     '1. 检查光猫与路由器 WAN 口网线、水晶头及光功率，必要时更换网线复测。\n'
                     '2. 查看拨号日志：`logread | grep -i pppoe`，确认是否存在认证超时或对端无响应。\n'
                     '3. 若链路仍反复抖动，可先关闭该接口的 IPv6-PD 请求，减少重拨时的刷屏日志。\n'
                     '4. 观察 30 分钟；恢复稳定后，把该规则合并窗口调为 60 秒、冷却 5 分钟。\n\n'
                     '> 变更网络配置前请先备份，并结合实际环境谨慎操作。')
        elif '## 快速判断' in user:
            reply = ('## 快速判断\n\n'
                     '选中的告警与环境样本显示，问题集中在 **核心路由** 的 WAN 口：短时间链路抖动触发 PPPoE 重拨，'
                     '期间 DHCPv6-PD 前缀续租失败，属于上游会话不稳定引发的连锁报错。\n\n'
                     '## 可能原因\n\n'
                     '1. 光猫 / 路由器 WAN 口网线或接头接触不良，链路协商反复 up/down。\n'
                     '2. PPPoE 会话被对端终止后重拨，期间 IPv6 前缀请求失败。\n\n'
                     '## 处置建议\n\n'
                     '1. 检查并更换 WAN 口网线，确认光功率在正常范围。\n'
                     '2. 查看拨号日志 `logread | grep -i pppoe`，确认是否存在认证超时。\n'
                     '3. 观察 30 分钟；若仍反复，可暂时关闭 IPv6-PD 减少刷屏。')
        elif '## 总体判断' in user:
            reply = ('## 总体判断\n\n'
                     '系统整体运行平稳，日志量较前一日小幅上升；异常集中在核心路由的 WAN 链路抖动与打印机缺纸提示，'
                     '均为可快速处理的常见问题，未发现全局性故障。\n\n'
                     '## 重点问题\n\n'
                     '1. **核心路由 WAN 链路抖动**：`wan` 日志中 link down/up 交替出现，并伴随 PPPoE 重拨，'
                     '建议优先排查 WAN 口网线与光猫状态。\n'
                     '2. **打印机卡纸 / 缺纸**：`print` 出现 paper jam 与 toner low，建议更换耗材后复测。\n\n'
                     '## 建议关注\n\n'
                     '1. 连续观察 3 天 WAN 链路是否仍有抖动。\n'
                     '2. 对高频重复的报错配置 5 分钟阈值的告警规则，减少噪声。')
        else:
            reply = '## 总体判断\n\n模拟模型回复：已收到日志数据（%d 字符）。\n' % len(user)
        out = {
            'id': 'mock-1', 'object': 'chat.completion', 'model': body.get('model', 'mock'),
            'choices': [{'index': 0, 'message': {'role': 'assistant', 'content': reply}, 'finish_reason': 'stop'}],
            'usage': {'prompt_tokens': len(user) // 3, 'completion_tokens': len(reply) // 3, 'total_tokens': 0},
        }
        raw = json.dumps(out).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
        with open('/tmp/mock_ai.log', 'a') as f:
            f.write('AUTH=%s user_len=%d digest=%s\n' % (auth, len(user), user[:120].replace('\n', ' ')))

class _Sink(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def do_POST(self):
        n = int(self.headers.get('Content-Length', 0))
        self.rfile.read(n)
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(b'{"ok":true}')

from threading import Thread
Thread(target=lambda: HTTPServer(('127.0.0.1', 18081), _Sink).serve_forever(), daemon=True).start()
HTTPServer(('127.0.0.1', 18080), H).serve_forever()
