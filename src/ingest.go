package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxTCPConns       = 256
	maxSyslogLineSize = 256 * 1024
	tcpIdleTimeout    = 5 * time.Minute
	maxDNSCacheSize   = 4096
	maxDNSConcurrency = 16
)

// Ingestor 管理所有采集通道：syslog UDP / syslog TCP / HTTP 写入 / 日志文件 tail。
// 配置变更时整体重建监听，失败不会影响其它通道。
type Ingestor struct {
	store *Store
	hub   *Hub
	dns   *dnsCache

	mu       sync.Mutex
	closers  []io.Closer
	conns    map[net.Conn]struct{}
	tcpSem   chan struct{}
	status   map[string]string
	stopTail chan struct{}
	tailWG   sync.WaitGroup
}

func NewIngestor(s *Store, h *Hub) *Ingestor {
	return &Ingestor{
		store:  s,
		hub:    h,
		dns:    newDNSCache(),
		conns:  map[net.Conn]struct{}{},
		tcpSem: make(chan struct{}, maxTCPConns),
		status: map[string]string{},
	}
}

func (in *Ingestor) stopAllLocked() {
	for _, c := range in.closers {
		_ = c.Close()
	}
	in.closers = nil
	for c := range in.conns {
		_ = c.Close()
	}
	in.status = map[string]string{}
	if in.stopTail != nil {
		close(in.stopTail)
		in.tailWG.Wait()
		in.stopTail = nil
	}
}

// Close 停止所有采集监听、关闭活跃 TCP 连接并等待 tail 协程退出。
func (in *Ingestor) Close() {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.stopAllLocked()
}

// Apply 按配置重建所有监听。
func (in *Ingestor) Apply(cfg Config) {
	in.mu.Lock()
	defer in.mu.Unlock()

	in.stopAllLocked()

	ports := []int{}
	if cfg.SyslogPort > 0 {
		ports = append(ports, cfg.SyslogPort)
	}
	for _, p := range cfg.ExtraPorts {
		if p > 0 && p != cfg.SyslogPort {
			ports = append(ports, p)
		}
	}

	for _, port := range ports {
		if cfg.SyslogUDP {
			in.startUDP(port, cfg.ListenIPv6)
		}
		if cfg.SyslogTCP {
			in.startTCP(port, cfg.ListenIPv6)
		}
	}

	if len(cfg.TailPaths) > 0 {
		stop := make(chan struct{})
		in.stopTail = stop
		in.tailWG.Add(1)
		go in.tailLoop(cfg, stop)
		in.status["file"] = fmt.Sprintf("监视 %d 个路径", len(cfg.TailPaths))
	}
}

func (in *Ingestor) Status() map[string]string {
	in.mu.Lock()
	defer in.mu.Unlock()
	out := map[string]string{}
	for k, v := range in.status {
		out[k] = v
	}
	return out
}

// listenTarget 返回监听网络与地址。
// 默认（ipv6=false）强制用 tcp4/udp4 只监听 IPv4：Go 的 net.Listen("tcp", "0.0.0.0:port")
// 在支持 IPv4-mapped 的 Linux 上会创建 AF_INET6 双栈 socket（实际监听 [::]），
// 导致公网 IPv6 可直接访问；显式 "4" 后缀才能确保不绑定 IPv6。
// ipv6=true 时用 tcp/udp 通配地址，同时接受 IPv4 与 IPv6。
func listenTarget(base string, port int, ipv6 bool) (network, addr string) {
	if ipv6 {
		return base, fmt.Sprintf(":%d", port)
	}
	return base + "4", fmt.Sprintf("0.0.0.0:%d", port)
}

func (in *Ingestor) startUDP(port int, ipv6 bool) {
	network, addr := listenTarget("udp", port, ipv6)
	conn, err := net.ListenPacket(network, addr)
	if err != nil {
		in.status[fmt.Sprintf("udp/%d", port)] = "启动失败：" + err.Error()
		log.Printf("UDP %s (%s) 监听失败: %v", addr, network, err)
		return
	}
	in.closers = append(in.closers, conn)
	in.status[fmt.Sprintf("udp/%d", port)] = "监听中"

	go func() {
		buf := make([]byte, 65535)
		for {
			n, raddr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			in.handlePacket(buf[:n], raddr, "udp")
		}
	}()
}

func (in *Ingestor) startTCP(port int, ipv6 bool) {
	network, addr := listenTarget("tcp", port, ipv6)
	ln, err := net.Listen(network, addr)
	if err != nil {
		in.status[fmt.Sprintf("tcp/%d", port)] = "启动失败：" + err.Error()
		log.Printf("TCP %s (%s) 监听失败: %v", addr, network, err)
		return
	}
	in.closers = append(in.closers, ln)
	in.status[fmt.Sprintf("tcp/%d", port)] = "监听中"

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case in.tcpSem <- struct{}{}:
				go func(conn net.Conn) {
					defer func() { <-in.tcpSem }()
					in.handleTCPConn(conn)
				}(c)
			default:
				_ = c.Close()
			}
		}
	}()
}

func (in *Ingestor) handlePacket(b []byte, raddr net.Addr, proto string) {
	now := time.Now()
	ip := ""
	if raddr != nil {
		if ap, ok := raddr.(*net.UDPAddr); ok && ap != nil {
			ip = ap.IP.String()
		}
	}
	// 一个 UDP 包可能塞了多条（换行分隔），逐行拆开
	for _, line := range bytes.Split(b, []byte("\n")) {
		line = bytes.TrimRight(line, "\r")
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		in.emit(ParseSyslog(line, now), ip, proto)
	}
}

func (in *Ingestor) emit(e Entry, ip, proto string) {
	if e.IP == "" {
		e.IP = ip
	}
	e.Proto = proto
	if e.TS.IsZero() {
		e.TS = time.Now()
	}
	e.TSMs = e.TS.UnixMilli()
	if e.Host == "" {
		e.Host = ip
	}
	if in.store.IsMuted(e.Host, e.IP) {
		return // 用户把这台设备（含 IP）设为静音：不落盘也不推送
	}
	cfg := getCfg()
	if cfg.ReverseDNS && ip != "" {
		if name := in.dns.lookup(ip); name != "" {
			e.Host = name
		}
	}
	in.store.Add(e)
	in.hub.Publish(e)
}

func (in *Ingestor) handleTCPConn(c net.Conn) {
	in.mu.Lock()
	in.conns[c] = struct{}{}
	in.mu.Unlock()
	defer func() {
		in.mu.Lock()
		delete(in.conns, c)
		in.mu.Unlock()
		_ = c.Close()
	}()
	ip := ""
	if ap, ok := c.RemoteAddr().(*net.TCPAddr); ok && ap != nil {
		ip = ap.IP.String()
	}
	_ = c.SetReadDeadline(time.Now().Add(tcpIdleTimeout))
	r := bufio.NewReaderSize(c, 64*1024)
	emit := func(b []byte) {
		_ = c.SetReadDeadline(time.Now().Add(tcpIdleTimeout))
		in.emit(ParseSyslog(b, time.Now()), ip, "tcp")
	}
	_ = readSyslogStream(r, emit)
}

// readBoundedLine 读取一行（以 '\n' 结束），最多保留 maxLen 字节，超长行丢弃尾部直到换行，避免 OOM。
// 返回：内容（含或不含 '\n'）、是否读到完整换行、消耗的原始字节数、错误。
func readBoundedLine(r *bufio.Reader, maxLen int) ([]byte, bool, int64, error) {
	var out []byte
	var consumed int64
	for {
		frag, err := r.ReadSlice('\n')
		consumed += int64(len(frag))
		if len(out) < maxLen {
			remain := maxLen - len(out)
			if len(frag) <= remain {
				out = append(out, frag...)
			} else {
				out = append(out, frag[:remain]...)
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err == nil {
			return out, true, consumed, nil
		}
		return out, false, consumed, err
	}
}

// readSyslogStream 兼容两种 TCP 分帧：
//   - RFC 6587 octet-counting：`<长度> <报文>`（逐字节读长度前缀，避免短报文被 Peek(11) 卡死）
//   - 非透明分帧（换行）：`<报文>\n`（带单行 256KB 上限防 OOM）
func readSyslogStream(r *bufio.Reader, emit func([]byte)) error {
	for {
		first, err := r.ReadByte()
		if err != nil {
			return err
		}
		if first >= '1' && first <= '9' {
			// 尝试按 octet-counting 读长度前缀（最多 7 位数字 + 空格）
			lenBuf := make([]byte, 0, 8)
			lenBuf = append(lenBuf, first)
			isOctet := false
			for len(lenBuf) <= 7 {
				b, rerr := r.ReadByte()
				if rerr != nil {
					if trimmed := bytes.TrimRight(lenBuf, "\r\n"); len(trimmed) > 0 {
						emit(trimmed)
					}
					return rerr
				}
				if b == ' ' {
					isOctet = true
					break
				}
				if b == '\n' {
					if trimmed := bytes.TrimRight(lenBuf, "\r\n"); len(trimmed) > 0 {
						emit(trimmed)
					}
					isOctet = false
					lenBuf = nil
					break
				}
				lenBuf = append(lenBuf, b)
				if b < '0' || b > '9' {
					break
				}
			}
			if lenBuf == nil {
				continue
			}
			if isOctet {
				n, convErr := strconv.Atoi(string(lenBuf))
				if convErr == nil && n > 0 && n <= maxSyslogLineSize {
					msg := make([]byte, n)
					if _, rerr := io.ReadFull(r, msg); rerr != nil {
						return rerr
					}
					emit(bytes.TrimRight(msg, "\n\r"))
					continue
				}
				lenBuf = append(lenBuf, ' ')
			}
			// 不是合法 octet-counting，把已读前缀拼上剩余行按换行处理
			rest, _, _, lerr := readBoundedLine(r, maxSyslogLineSize-len(lenBuf))
			line := append(lenBuf, rest...)
			if trimmed := bytes.TrimRight(line, "\r\n"); len(trimmed) > 0 {
				emit(trimmed)
			}
			if lerr != nil {
				return lerr
			}
			continue
		}
		if first == '\n' || first == '\r' {
			continue
		}
		_ = r.UnreadByte()
		line, _, _, lerr := readBoundedLine(r, maxSyslogLineSize)
		if trimmed := bytes.TrimRight(line, "\r\n"); len(trimmed) > 0 {
			emit(trimmed)
		}
		if lerr != nil {
			return lerr
		}
	}
}

// ---------- HTTP 写入 ----------

type ingestPayload struct {
	TS       any    `json:"ts"`
	Host     string `json:"host"`
	App      string `json:"app"`
	Msg      string `json:"msg"`
	Severity any    `json:"severity"`
	Facility any    `json:"facility"`
}

func (in *Ingestor) HandleHTTPIngest(w http.ResponseWriter, r *http.Request) {
	cfg := getCfg()
	if !cfg.HTTPIngest {
		http.Error(w, "HTTP 写入已关闭", http.StatusForbidden)
		return
	}
	if !cfg.AnonIngest {
		token := r.Header.Get("X-Ingest-Token")
		if token == "" {
			token = r.URL.Query().Get("token")
		}
		if subtle.ConstantTimeCompare([]byte(token), []byte(cfg.IngestToken)) != 1 {
			http.Error(w, "token 无效", http.StatusUnauthorized)
			return
		}
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "读取请求体失败", http.StatusBadRequest)
		return
	}
	q := r.URL.Query()
	now := time.Now()
	ip := clientIP(r)

	// 请求体统一转 UTF-8（GBK 设备直接用 curl --data-binary 发原始字节也能正确入库）
	body = []byte(decodeText(body))

	// 1) 纯文本 / GET：一行一条
	ctype := r.Header.Get("Content-Type")
	if r.Method == http.MethodGet || !strings.Contains(ctype, "json") {
		text := string(body)
		if text == "" {
			text = q.Get("msg")
		}
		if text == "" {
			http.Error(w, "缺少日志内容", http.StatusBadRequest)
			return
		}
		count := 0
		for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			e := Entry{TS: now, Host: q.Get("host"), App: q.Get("app"), Facility: 1, Severity: atoiDef(q.Get("severity"), 6), Msg: line}
			in.emit(e, ip, "http")
			count++
		}
		writeJSON(w, map[string]any{"ok": true, "count": count})
		return
	}

	// 2) JSON：对象或数组
	var raw json.RawMessage = body
	items := []json.RawMessage{}
	if len(bytes.TrimSpace(raw)) > 0 && bytes.TrimSpace(raw)[0] == '[' {
		if err := json.Unmarshal(raw, &items); err != nil {
			http.Error(w, "JSON 解析失败", http.StatusBadRequest)
			return
		}
	} else {
		items = append(items, raw)
	}

	count := 0
	for _, it := range items {
		var p ingestPayload
		if err := json.Unmarshal(it, &p); err != nil {
			continue
		}
		e := Entry{
			TS:       parseAnyTime(p.TS, now),
			Host:     firstNonEmpty(p.Host, q.Get("host")),
			IP:       ip,
			App:      firstNonEmpty(p.App, q.Get("app")),
			Facility: int(toFloat(p.Facility, 1)),
			Severity: int(toFloat(p.Severity, float64(atoiDef(q.Get("severity"), 6)))),
			Msg:      p.Msg,
		}
		if e.Msg == "" {
			continue
		}
		in.emit(e, ip, "http")
		count++
	}
	writeJSON(w, map[string]any{"ok": true, "count": count})
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func toFloat(v any, def float64) float64 {
	switch t := v.(type) {
	case float64:
		return t
	case string:
		if f, err := strconv.ParseFloat(t, 64); err == nil {
			return f
		}
	case json.Number:
		if f, err := t.Float64(); err == nil {
			return f
		}
	}
	return def
}

func parseAnyTime(v any, def time.Time) time.Time {
	switch t := v.(type) {
	case float64:
		return unixToTime(int64(t))
	case string:
		if t == "" {
			return def
		}
		if f, err := strconv.ParseInt(t, 10, 64); err == nil {
			return unixToTime(f)
		}
		for _, l := range []string{time.RFC3339, "2006-01-02 15:04:05", "2006-01-02T15:04:05"} {
			if tt, err := time.ParseInLocation(l, t, time.Local); err == nil {
				return tt
			}
		}
	}
	return def
}

func unixToTime(v int64) time.Time {
	if v > 1e17 {
		return time.Unix(0, v)
	}
	if v > 1e14 {
		return time.UnixMicro(v)
	}
	if v > 1e11 {
		return time.UnixMilli(v)
	}
	return time.Unix(v, 0)
}

func atoiDef(s string, def int) int {
	if s == "" {
		return def
	}
	if v, err := strconv.Atoi(s); err == nil {
		return v
	}
	return def
}

// ---------- 文件 tail ----------

type tailCursor struct {
	inode  string
	offset int64
}

func (in *Ingestor) tailLoop(cfg Config, stop chan struct{}) {
	defer in.tailWG.Done()
	cursors := map[string]tailCursor{}
	warned := map[string]bool{}
	for _, p := range cfg.TailPaths {
		if !pathAllowed(staticPrefix(p)) {
			log.Printf("文件监视：%s 不在授权目录内，已跳过（请在应用设置里授权目录）", p)
			warned[p] = true
		}
	}
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
			for _, pattern := range cfg.TailPaths {
				if warned[pattern] || !pathAllowed(staticPrefix(pattern)) {
					continue
				}
				files := expandGlob(pattern)
				for _, f := range files {
					if !pathAllowed(f) {
						continue
					}
					in.tailFile(f, cursors, cfg)
				}
			}
		}
	}
}

func expandGlob(pattern string) []string {
	if !strings.ContainsAny(pattern, "*?[") {
		if fi, err := os.Stat(pattern); err == nil && !fi.IsDir() {
			return []string{pattern}
		}
		if fi, err := os.Stat(pattern); err == nil && fi.IsDir() {
			matched, _ := filepath.Glob(filepath.Join(pattern, "*.log"))
			return matched
		}
		return nil
	}
	matched, _ := filepath.Glob(pattern)
	return matched
}

func (in *Ingestor) tailFile(path string, cursors map[string]tailCursor, cfg Config) {
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() {
		return
	}
	// 首次见到该具体文件路径时再按真实路径查 DB 偏移，解决通配符/目录监控重启后偏移量失效问题
	cur, ok := cursors[path]
	if !ok {
		if savedInode, savedOff, found := in.loadOffset(path); found {
			cur = tailCursor{inode: savedInode, offset: savedOff}
		}
		cursors[path] = cur
	}
	fid := fileIdentity(fi)
	off := cur.offset
	if (cur.inode != "" && fid != "" && cur.inode != fid) || fi.Size() < off {
		off = 0 // 文件被替换（inode 变化）或截断/轮转
	}
	if fi.Size() == off {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return
	}
	r := bufio.NewReaderSize(f, 256*1024)
	consumed := off
	for {
		line, hasNL, rawLen, rerr := readBoundedLine(r, maxSyslogLineSize)
		if hasNL && rerr == nil {
			// 文件可能是 GBK 编码（Windows / 国产设备导出），统一转成 UTF-8 再入库
			if trimmed := decodeText(bytes.TrimRight(line, "\r\n")); trimmed != "" {
				in.emitFileLine(trimmed, path, cfg)
			}
			consumed += rawLen
		} else {
			// 文件末尾没有换行或读错：不推进偏移，等写完再读
			break
		}
	}
	if consumed != off || cur.inode != fid {
		cursors[path] = tailCursor{inode: fid, offset: consumed}
		in.saveOffset(path, fid, consumed)
	}
}

func (in *Ingestor) emitFileLine(line, path string, cfg Config) {
	now := time.Now()
	var e Entry
	if cfg.TailSyslogFmt && strings.HasPrefix(line, "<") {
		e = ParseSyslog([]byte(line), now)
	} else {
		e = Entry{TS: now, Msg: line, Facility: 1, Severity: 6}
	}
	if e.Host == "" {
		base := filepath.Base(path)
		e.Host = strings.TrimSuffix(base, filepath.Ext(base))
	}
	if e.App == "" {
		e.App = "file"
	}
	e.IP = "file:" + path
	in.emit(e, "", "file")
}

func (in *Ingestor) loadOffset(path string) (string, int64, bool) {
	var inode string
	var off int64
	err := in.store.db.QueryRow(`SELECT inode, offset FROM tail_state WHERE path=?`, path).Scan(&inode, &off)
	return inode, off, err == nil
}

func (in *Ingestor) saveOffset(path, inode string, off int64) {
	in.store.writeMu.Lock()
	_, err := in.store.db.Exec(`INSERT INTO tail_state(path,inode,offset) VALUES(?,?,?)
		ON CONFLICT(path) DO UPDATE SET inode=excluded.inode, offset=excluded.offset`, path, inode, off)
	in.store.writeMu.Unlock()
	if err != nil {
		log.Printf("保存 tail 偏移失败: %v", err)
	}
}

// ---------- 反查主机名 ----------

type dnsCache struct {
	mu   sync.Mutex
	m    map[string]dnsEntry
	busy map[string]bool
	sem  chan struct{}
}

type dnsEntry struct {
	name string
	exp  time.Time
}

func newDNSCache() *dnsCache {
	return &dnsCache{
		m:    map[string]dnsEntry{},
		busy: map[string]bool{},
		sem:  make(chan struct{}, maxDNSConcurrency),
	}
}

func (d *dnsCache) lookup(ip string) string {
	now := time.Now()
	d.mu.Lock()
	if e, ok := d.m[ip]; ok && now.Before(e.exp) {
		d.mu.Unlock()
		return e.name
	}
	if d.busy[ip] {
		d.mu.Unlock()
		return ""
	}
	select {
	case d.sem <- struct{}{}:
		d.busy[ip] = true
	default:
		d.mu.Unlock()
		return ""
	}
	d.mu.Unlock()

	go func() {
		defer func() { <-d.sem }()
		ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
		defer cancel()
		names, err := net.DefaultResolver.LookupAddr(ctx, ip)
		name := ""
		if err == nil && len(names) > 0 {
			name = strings.TrimSuffix(names[0], ".")
		}
		d.mu.Lock()
		if len(d.m) >= maxDNSCacheSize {
			cutoff := time.Now()
			for k, v := range d.m {
				if !cutoff.Before(v.exp) {
					delete(d.m, k)
				}
			}
			if len(d.m) >= maxDNSCacheSize {
				// 仍满时淘汰一批旧项，防止随机 IP 泛洪 OOM
				n := 0
				for k := range d.m {
					delete(d.m, k)
					n++
					if n >= maxDNSCacheSize/4 {
						break
					}
				}
			}
		}
		d.m[ip] = dnsEntry{name: name, exp: time.Now().Add(10 * time.Minute)}
		delete(d.busy, ip)
		d.mu.Unlock()
	}()
	return ""
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	// 仅在来自统一网关 Unix Socket 或本机回环反代时才采信 X-Forwarded-For，防止直连伪造来源 IP
	trustedProxy := viaGatewayConn(r)
	if !trustedProxy {
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			trustedProxy = true
		}
	}
	if trustedProxy {
		if v := r.Header.Get("X-Forwarded-For"); v != "" {
			if i := strings.IndexByte(v, ','); i > 0 {
				return strings.TrimSpace(v[:i])
			}
			return strings.TrimSpace(v)
		}
	}
	return host
}
