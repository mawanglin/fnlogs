package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// validateOutboundURL 校验外发请求 URL（AI / Webhook / Push）：
// 仅允许 http/https，拒绝未指定地址与云元数据网段（169.254.0.0/16、fe80::/10）。
func validateOutboundURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("地址不合法：%w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("仅支持 http/https 地址")
	}
	if strings.TrimSpace(u.Hostname()) == "" {
		return nil, fmt.Errorf("地址缺少主机名")
	}
	if u.User != nil {
		return nil, fmt.Errorf("地址不允许内嵌认证信息")
	}
	return u, nil
}

func isBlockedOutboundIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	// 显式拦截云元数据 IPv4 169.254.169.254 与 0.0.0.0/8
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 0 || (v4[0] == 169 && v4[1] == 254) {
			return true
		}
	}
	return false
}

// newSafeHTTPClient 返回具备基础 SSRF 防护的外发 HTTP 客户端：
// 1. 拨号前解析 IP，阻断云元数据与链路本地/未指定地址（保留内网与本机 Ollama/Webhook 可用性）；
// 2. 禁用自动 30x 重定向，防止重定向绕过目标校验或泄漏 Authorization 头。
func newSafeHTTPClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			var allowed []net.IP
			for _, ipAddr := range ips {
				if isBlockedOutboundIP(ipAddr.IP) {
					return nil, fmt.Errorf("目标地址 %s 不允许访问（云元数据/链路本地地址已拦截）", ipAddr.IP.String())
				}
				allowed = append(allowed, ipAddr.IP)
			}
			if len(allowed) == 0 {
				return nil, fmt.Errorf("无法解析目标主机 %s", host)
			}
			var lastErr error
			for _, ip := range allowed {
				conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if derr == nil {
					return conn, nil
				}
				lastErr = derr
			}
			return nil, lastErr
		},
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// sameURLOrigin 判断两个 URL 的 scheme + host + port 是否一致，用于防止切换 base_url 时沿用旧 API Key。
func sameURLOrigin(a, b string) bool {
	ua, err1 := url.Parse(strings.TrimSpace(a))
	ub, err2 := url.Parse(strings.TrimSpace(b))
	if err1 != nil || err2 != nil || ua.Host == "" || ub.Host == "" {
		return false
	}
	sa, sb := strings.ToLower(ua.Scheme), strings.ToLower(ub.Scheme)
	if sa != sb {
		return false
	}
	portOf := func(u *url.URL, scheme string) string {
		if p := u.Port(); p != "" {
			return p
		}
		if scheme == "https" {
			return "443"
		}
		return "80"
	}
	return strings.EqualFold(ua.Hostname(), ub.Hostname()) && portOf(ua, sa) == portOf(ub, sb)
}

// wrapUntrustedData 使用随机边界标记包裹来自外部设备的不可信日志内容，降低间接 Prompt 注入风险。
func wrapUntrustedData(label, data string) string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	tag := "untrusted_" + label + "_" + hex.EncodeToString(b)
	return "<" + tag + ">\n" + data + "\n</" + tag + ">"
}

// csvSafe 防止 CSV 公式注入（Excel/WPS 将 = + - @ \t \r 开头的单元格当作公式执行）。
func csvSafe(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

// ---------- 直连 Basic Auth 防爆破限流 ----------

type authFailRec struct {
	fails       int
	windowStart time.Time
	blockedTill time.Time
}

type authRateLimiter struct {
	mu sync.Mutex
	m  map[string]*authFailRec
}

func newAuthRateLimiter() *authRateLimiter {
	return &authRateLimiter{m: map[string]*authFailRec{}}
}

func (l *authRateLimiter) isBlocked(ip string) bool {
	if ip == "" {
		return false
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	r, ok := l.m[ip]
	if !ok {
		return false
	}
	if now.Before(r.blockedTill) {
		return true
	}
	if now.Sub(r.windowStart) > 5*time.Minute {
		delete(l.m, ip)
	}
	return false
}

func (l *authRateLimiter) recordFailure(ip string) {
	if ip == "" {
		return
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.m) > 1024 {
		for k, v := range l.m {
			if now.After(v.blockedTill) && now.Sub(v.windowStart) > 5*time.Minute {
				delete(l.m, k)
			}
		}
	}
	r, ok := l.m[ip]
	if !ok || now.Sub(r.windowStart) > 5*time.Minute {
		l.m[ip] = &authFailRec{fails: 1, windowStart: now}
		return
	}
	r.fails++
	if r.fails >= 10 {
		r.blockedTill = now.Add(60 * time.Second)
		r.fails = 0
		r.windowStart = now
	}
}

func (l *authRateLimiter) recordSuccess(ip string) {
	if ip == "" {
		return
	}
	l.mu.Lock()
	delete(l.m, ip)
	l.mu.Unlock()
}

// ---------- CSRF 校验 ----------

func hostMatchesRequest(rawURL, reqHost string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, reqHost)
}

// checkCSRF 防御跨站请求伪造：
// 1. 若携带 Origin 或 Referer，其主机必须与当前请求 Host 同源；
// 2. 写请求必须携带自定义头 X-Requested-With 或 application/json（浏览器跨站简单请求无法伪造）。
func checkCSRF(r *http.Request) bool {
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		if origin == "null" || !hostMatchesRequest(origin, r.Host) {
			return false
		}
	} else if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
		if !hostMatchesRequest(ref, r.Host) {
			return false
		}
	}
	if strings.TrimSpace(r.Header.Get("X-Requested-With")) != "" {
		return true
	}
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	return strings.HasPrefix(ct, "application/json")
}
