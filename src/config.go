package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const appVersion = "1.7.8-cob.6"

// Config 持久化在 TRIM_PKGETC/config.json，修改后立即生效（监听端口会热重建）。
type Config struct {
	// 采集
	SyslogUDP   bool  `json:"syslog_udp"`
	SyslogTCP   bool  `json:"syslog_tcp"`
	SyslogPort  int   `json:"syslog_port"`
	ExtraPorts  []int `json:"extra_ports"`
	HTTPIngest  bool  `json:"http_ingest"`
	IngestToken string `json:"ingest_token"`
	AnonIngest  bool  `json:"anon_ingest"`

	// 文件采集（外部设备导出的日志文件 / 共享目录）
	TailPaths     []string `json:"tail_paths"`
	TailSyslogFmt bool     `json:"tail_syslog_format"`

	// 保留策略
	RetentionDays int `json:"retention_days"`
	MaxDBMB       int `json:"max_db_mb"`

	// IPv6 监听：默认关闭，Web 端口与 syslog 端口默认只监听 IPv4（0.0.0.0）。
	// 开启后额外监听 [::]（TCP6）或双栈（UDP/TCP），公网 IPv6 环境下会直接暴露这些端口。
	ListenIPv6 bool `json:"listen_ipv6"`

	// 直连网址访问：默认开启（直连 8622 需账密）。关闭后停止监听直连 Web 端口，
	// 只保留飞牛桌面统一网关（Unix Socket）入口；HTTP 写入与直连导出也会停用。
	WebDirectEnable *bool `json:"web_direct_enable,omitempty"`

	// 其它
	ReverseDNS bool   `json:"reverse_dns"`

	// 设备归并：同一台设备换 IP（DHCP）后自动识别为同一台
	AutoMerge      bool `json:"auto_merge"`
	MergeWindowMin int  `json:"merge_window_min"`
	// 直连端口访问账号：Web 8622 等直连请求必须用这套账密做 HTTP Basic 鉴权；
	// 统一网关（Unix Socket）由 fnOS 完成登录校验，不走这里。
	WebUser     string `json:"web_user"`
	WebPass     string `json:"web_password"`
	WebPassAuto bool   `json:"web_password_auto,omitempty"` // 密码是首次/重置时自动生成的随机值（尚未由用户设置）
	Theme       string `json:"theme"`

	// 归档：满足任一条件时把老日志搬进独立文件
	ArchiveEnable    bool   `json:"archive_enable"`
	ArchiveAfterMB   int    `json:"archive_after_mb"`
	ArchiveAfterDays int    `json:"archive_after_days"`
	ArchiveMode      string `json:"archive_mode,omitempty"` // share | authorized | appdata | ""
	ArchiveDir       string `json:"archive_dir"`

	// AI 总开关：关闭后不发起任何模型请求（测试连接 / 获取模型 / 告警分析 / 报告分析全部停用）
	AIEnable *bool `json:"ai_enable,omitempty"` // nil=未配置（按开启处理）

	// AI（OpenAI 兼容接口：本地 Ollama/LM Studio/vLLM 或云端 DeepSeek/通义/OpenAI 等）
	// 不填 base_url/model 就完全不联网，不调用任何模型
	AIBaseURL    string `json:"ai_base_url"`
	AIAPIKey     string `json:"ai_api_key"`
	AIModel      string `json:"ai_model"`
	AITimeoutSec int    `json:"ai_timeout_sec"`
	AIAutoAlert  bool   `json:"ai_auto_alert"` // 新告警触发后自动分析

	// 飞牛系统日志同步（只读本机 eventlogger 库，默认关闭）
	FnSyslogSync bool   `json:"fn_syslog_sync"`
	FnSyslogPath string `json:"fn_syslog_path"`

	// 报告：日报每天生成（总结前一天），周报每周一生成（总结近 7 天）
	ReportEnable bool `json:"report_enable"`
	ReportHour   int  `json:"report_hour"`
	ReportAI     bool `json:"report_ai"` // 报告里附带 AI 分析段落
	// 仅分析指定设备（设备 key 列表，空=全部设备）；日报/周报生效
	ReportDevices []string `json:"report_devices"`

	// 告警推送：全局最小发送间隔（秒），所有规则/通道共用，防止触发推送平台限流
	PushMinIntervalSec int `json:"push_min_interval_sec"`

	// 邮件通知（规则里选择 email 通道时使用）
	SMTPHost string `json:"smtp_host"`
	SMTPPort int    `json:"smtp_port"`
	SMTPUser string `json:"smtp_user"`
	SMTPPass string `json:"smtp_pass"`
	SMTPFrom string `json:"smtp_from"`
}

var (
	cfgMu     sync.RWMutex
	cfgSaveMu sync.Mutex
	curCfg    Config
	cfgFile   string
	etcDir    string
	varDir    string
	destDir   string
)

func defaultCfg() Config {
	return Config{
		SyslogUDP:     true,
		SyslogTCP:     true,
		// 非 root 运行无法绑定 <1024 的特权端口，默认用 5515（避开常见 5514 冲突，路由器端可改）
		SyslogPort:    5515,
		ExtraPorts:    []int{},
		HTTPIngest:    true,
		IngestToken:   newToken(),
		AnonIngest:    false,
		TailPaths:     []string{},
		TailSyslogFmt: true,
		RetentionDays: 30,
		MaxDBMB:       8192,
		ReverseDNS:    false,
		AutoMerge:     true,
		MergeWindowMin: 15,
		WebUser:        "admin",
		WebDirectEnable: boolPtr(true),
		Theme:          "auto",
		ArchiveDir:    "",
		AIEnable:      boolPtr(true),
		AITimeoutSec:   90,
		ReportHour:     8,
		PushMinIntervalSec: 5,
	}
}

const minUnprivPort = 1024

// normalizePorts 把非法/特权端口拉回安全范围。
// 应用以包用户（非 root）运行，绑定 514 这类特权端口会直接失败，
// 所以这里统一兜底到 5515，避免用户填 514 后整条采集链路都起不来。
func normalizePorts(c *Config) {
	if c.SyslogPort < minUnprivPort || c.SyslogPort > 65535 {
		c.SyslogPort = 5515
	}
	out := make([]int, 0, len(c.ExtraPorts))
	seen := map[int]bool{c.SyslogPort: true}
	for _, p := range c.ExtraPorts {
		if p < minUnprivPort || p > 65535 || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	c.ExtraPorts = out
}

// sharePaths 应用自带的飞牛共享文件夹（config/resource 声明 data-share 后由飞牛注入 TRIM_DATA_SHARE_PATHS）。
func sharePaths() []string {
	raw := strings.TrimSpace(os.Getenv("TRIM_DATA_SHARE_PATHS"))
	if raw == "" {
		return nil
	}
	out := make([]string, 0, 2)
	seen := map[string]bool{}
	for _, p := range strings.Split(raw, ":") {
		if p = strings.TrimSpace(p); p != "" {
			cp := filepath.Clean(p)
			if !seen[cp] {
				seen[cp] = true
				out = append(out, cp)
			}
		}
	}
	return out
}

// authorizedPaths 用户在「应用设置 → 授权目录」里授予的目录（网关注入）。
// 应用以包用户运行，未授权的目录本来也读不到；这里再做一层范围校验，
// 避免把路径当成可信输入（例如 ../../ 或软链穿越到其他目录）。
func authorizedPaths() []string {
	raw := strings.TrimSpace(os.Getenv("TRIM_DATA_ACCESSIBLE_PATHS"))
	if raw == "" {
		return nil
	}
	out := make([]string, 0, 4)
	seen := map[string]bool{}
	for _, p := range strings.Split(raw, ":") {
		if p = strings.TrimSpace(p); p != "" {
			cp := filepath.Clean(p)
			if !seen[cp] {
				seen[cp] = true
				out = append(out, cp)
			}
		}
	}
	return out
}

type folderRoot struct {
	Path     string `json:"path"`
	Name     string `json:"name"`
	Kind     string `json:"kind"` // "share" | "authorized"
	Writable bool   `json:"writable"`
}

func isDirWritable(dir string) bool {
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() {
		return false
	}
	f, err := os.CreateTemp(dir, ".fnlogs-probe-*")
	if err != nil {
		return false
	}
	p := f.Name()
	_ = f.Close()
	_ = os.Remove(p)
	return true
}

// accessibleRoots 返回应用可访问的全部飞牛共享文件夹根（应用共享文件夹 + 用户授权目录）。
func accessibleRoots() []folderRoot {
	out := make([]folderRoot, 0, 6)
	seen := map[string]bool{}
	for _, p := range sharePaths() {
		real := resolveSymlinksBestEffort(p)
		if seen[real] {
			continue
		}
		seen[real] = true
		base := filepath.Base(p)
		if base == "" || base == "." || base == string(os.PathSeparator) {
			base = "fnlogs"
		}
		out = append(out, folderRoot{
			Path:     p,
			Name:     "应用共享文件夹 · " + base,
			Kind:     "share",
			Writable: isDirWritable(p),
		})
	}
	for _, p := range authorizedPaths() {
		real := resolveSymlinksBestEffort(p)
		if seen[real] {
			continue
		}
		seen[real] = true
		base := filepath.Base(p)
		if base == "" || base == "." || base == string(os.PathSeparator) {
			base = p
		}
		out = append(out, folderRoot{
			Path:     p,
			Name:     "授权目录 · " + base,
			Kind:     "authorized",
			Writable: isDirWritable(p),
		})
	}
	return out
}

// accessibleRootPaths 返回全部可访问根目录的路径列表。
func accessibleRootPaths() []string {
	roots := accessibleRoots()
	out := make([]string, 0, len(roots))
	for _, r := range roots {
		out = append(out, r.Path)
	}
	return out
}

// resolveSymlinksBestEffort 解析路径中的软链；如果目标尚不存在，
// 则向上回溯直到找到已存在的祖先目录解析软链后再拼回剩余子路径，防止通过软链穿越授权目录。
func resolveSymlinksBestEffort(target string) string {
	cleaned := filepath.Clean(target)
	if abs, err := filepath.Abs(cleaned); err == nil {
		cleaned = abs
	}
	if real, err := filepath.EvalSymlinks(cleaned); err == nil {
		return filepath.Clean(real)
	}
	// 逐级向上找已存在的父目录
	cur := cleaned
	var tail []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return cleaned
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
		if real, err := filepath.EvalSymlinks(cur); err == nil {
			parts := append([]string{real}, tail...)
			return filepath.Clean(filepath.Join(parts...))
		}
	}
}

func isWithinDir(target, root string) bool {
	t := resolveSymlinksBestEffort(target)
	r := resolveSymlinksBestEffort(root)
	return t == r || strings.HasPrefix(t, r+string(os.PathSeparator))
}

// pathAllowed 判断路径是否落在飞牛应用共享文件夹或授权目录内（先解析软链再按目录边界判断，
// 避免 /vol1/share 放行 /vol1/share-other 或软链穿越到外部目录）。
func pathAllowed(target string) bool {
	roots := accessibleRootPaths()
	if len(roots) == 0 {
		return true // 未启用飞牛目录沙箱时不额外限制，交给文件系统权限
	}
	t := resolveSymlinksBestEffort(target)
	for _, r := range roots {
		rr := resolveSymlinksBestEffort(r)
		if t == rr || strings.HasPrefix(t, rr+string(os.PathSeparator)) {
			return true
		}
	}
	return false
}

// validateArchiveDir 校验归档目录：禁止指向应用内部敏感目录（etcDir / varDir 根）及含 URI 特殊字符的路径；
// 若运行在飞牛授权目录沙箱内，自定义目录必须落在授权目录或默认归档目录内。
func validateArchiveDir(dir string) error {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil
	}
	if strings.ContainsAny(dir, "?#\x00") {
		return fmt.Errorf("归档目录包含非法字符")
	}
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("归档目录必须是绝对路径")
	}
	real := resolveSymlinksBestEffort(dir)
	defaultArch := resolveSymlinksBestEffort(filepath.Join(varDir, "archive"))
	if real == defaultArch || strings.HasPrefix(real, defaultArch+string(os.PathSeparator)) {
		return nil
	}
	if etcDir != "" && isWithinDir(real, etcDir) {
		return fmt.Errorf("归档目录不能指向应用配置目录")
	}
	if varDir != "" {
		realVar := resolveSymlinksBestEffort(varDir)
		if real == realVar {
			return fmt.Errorf("归档目录不能直接指向应用数据根目录，请指定子目录")
		}
	}
	if !pathAllowed(real) {
		return fmt.Errorf("归档目录不在授权目录范围内")
	}
	return nil
}

// validateFnSyslogPath 校验飞牛系统日志库路径：禁止 SQLite URI 参数注入字符与读取应用自身配置/数据目录；
// 非默认系统路径在启用授权目录机制时须位于授权目录内。
func validateFnSyslogPath(p string) error {
	p = strings.TrimSpace(p)
	if p == "" {
		return nil
	}
	if strings.ContainsAny(p, "?#\x00") {
		return fmt.Errorf("系统日志库路径包含非法字符")
	}
	if !filepath.IsAbs(p) {
		return fmt.Errorf("系统日志库路径必须是绝对路径")
	}
	real := resolveSymlinksBestEffort(p)
	if real == resolveSymlinksBestEffort(defaultFnSyslogPath) {
		return nil
	}
	if etcDir != "" && isWithinDir(real, etcDir) {
		return fmt.Errorf("系统日志库路径不能指向应用配置目录")
	}
	if varDir != "" && isWithinDir(real, varDir) {
		return fmt.Errorf("系统日志库路径不能指向应用数据目录")
	}
	if !pathAllowed(real) {
		return fmt.Errorf("系统日志库路径不在授权目录范围内")
	}
	return nil
}

// staticPrefix 取通配路径里第一段通配符之前的目录部分
func staticPrefix(pattern string) string {
	i := strings.IndexAny(pattern, "*?[")
	if i < 0 {
		return pattern
	}
	p := pattern[:i]
	if j := strings.LastIndex(p, string(os.PathSeparator)); j >= 0 {
		p = p[:j]
	}
	if p == "" {
		p = string(os.PathSeparator)
	}
	return p
}

func boolPtr(b bool) *bool { return &b }

// clampPushInterval 全局最小推送间隔：默认 5 秒，允许 1–600 秒。
func clampPushInterval(v int) int {
	if v <= 0 {
		return 5
	}
	if v > 600 {
		return 600
	}
	return v
}

// aiOn AI 总开关：老配置没有 ai_enable 字段时按开启处理，避免升级后 AI 突然失效
func aiOn(cfg Config) bool {
	return cfg.AIEnable == nil || *cfg.AIEnable
}

// webDirectOn 直连网址访问开关：未配置（老版本配置）按开启处理
func webDirectOn(cfg Config) bool {
	return cfg.WebDirectEnable == nil || *cfg.WebDirectEnable
}

func newToken() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand.Read failed: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// applyWizardBootstrap 读取安装向导写入的一次性引导文件（wizard.bootstrap），
// 将端口、保留天数、归档模式、直连账密安全合并进配置（兼容全新安装与保留数据重装），并删除引导文件。
func applyWizardBootstrap(cfg *Config) {
	p := filepath.Join(etcDir, "wizard.bootstrap")
	b, err := os.ReadFile(p)
	if err != nil {
		return
	}
	_ = os.Remove(p)
	var webUser, webPass string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimRight(line, "\r")
		switch {
		case strings.HasPrefix(line, "syslog_port="):
			if port, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "syslog_port="))); err == nil && port >= 1024 && port <= 65535 {
				cfg.SyslogPort = port
			}
		case strings.HasPrefix(line, "retention_days="):
			if days, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "retention_days="))); err == nil && days >= 1 && days <= 3650 {
				cfg.RetentionDays = days
			}
		case strings.HasPrefix(line, "archive_mode="):
			mode := strings.TrimSpace(strings.TrimPrefix(line, "archive_mode="))
			switch mode {
			case "share", "authorized", "appdata":
				if cfg.ArchiveMode != mode {
					cfg.ArchiveDir = ""
				}
				cfg.ArchiveMode = mode
			}
		case strings.HasPrefix(line, "web_user="):
			webUser = strings.TrimPrefix(line, "web_user=")
		case strings.HasPrefix(line, "web_pass="):
			webPass = strings.TrimPrefix(line, "web_pass=")
		}
	}
	if webUser != "" {
		cfg.WebUser = normalizeWebUser(webUser)
	}
	if len(webPass) >= 8 && len(webPass) <= 128 {
		cfg.WebPass = webPass
		cfg.WebPassAuto = false
	}
}

// applyArchiveModeBootstrap 读取应用设置向导（wizard/config）写入的一次性归档位置引导文件。
func applyArchiveModeBootstrap(cfg *Config) {
	p := filepath.Join(etcDir, "archive_mode.bootstrap")
	b, err := os.ReadFile(p)
	if err != nil {
		return
	}
	_ = os.Remove(p)
	mode := strings.TrimSpace(string(b))
	switch mode {
	case "share", "authorized", "appdata":
		cfg.ArchiveMode = mode
		cfg.ArchiveDir = "" // 清空手填路径，让所选模式生效
	}
}

// applyDirectAuthBootstrap 读取安装/升级向导写入的一次性引导文件，
// 把用户设置的直连账密写入配置（随后加密落盘），并删除引导文件。
func applyDirectAuthBootstrap(cfg *Config) {
	p := filepath.Join(etcDir, "direct_auth.bootstrap")
	b, err := os.ReadFile(p)
	if err != nil {
		return
	}
	_ = os.Remove(p)
	var user, pass string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimRight(line, "\r")
		switch {
		case strings.HasPrefix(line, "user="):
			user = strings.TrimPrefix(line, "user=")
		case strings.HasPrefix(line, "pass="):
			pass = strings.TrimPrefix(line, "pass=")
		}
	}
	if user != "" {
		cfg.WebUser = normalizeWebUser(user)
	}
	if len(pass) >= 8 && len(pass) <= 128 {
		cfg.WebPass = pass
		cfg.WebPassAuto = false
	}
}

// newWebPass 生成直连访问的随机默认密码（16 位十六进制，避免 Basic Auth 里出现需转义字符）。
func newWebPass() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand.Read failed: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// normalizeWebUser 规范化直连用户名：默认 admin；Basic Auth 用户名不能含冒号/空白/控制字符。
func normalizeWebUser(u string) string {
	u = strings.TrimSpace(u)
	if u == "" || len(u) > 64 {
		return "admin"
	}
	for _, r := range u {
		if r == ':' || r < 0x20 || r == 0x7f || r == ' ' || r == '\t' {
			return "admin"
		}
	}
	return u
}

func resolvePaths() {
	etcDir = os.Getenv("TRIM_PKGETC")
	varDir = os.Getenv("TRIM_PKGVAR")
	destDir = os.Getenv("TRIM_APPDEST")
	name := os.Getenv("TRIM_APPNAME")
	if name == "" {
		name = "fnlogs"
	}
	if etcDir == "" {
		etcDir = "./etc"
	}
	if varDir == "" {
		varDir = "./var"
	}
	if destDir == "" {
		destDir = "."
	}
	cfgFile = filepath.Join(etcDir, "config.json")
	_ = os.MkdirAll(etcDir, 0o750)
	_ = os.MkdirAll(varDir, 0o750)
}

func loadCfg() {
	cfg := defaultCfg()
	corrupted := false
	if b, err := os.ReadFile(cfgFile); err == nil {
		if err2 := json.Unmarshal(b, &cfg); err2 != nil {
			corrupted = true
			bak := cfgFile + ".corrupt." + time.Now().Format("20060102-150405")
			if werr := os.WriteFile(bak, b, 0o600); werr == nil {
				log.Printf("警告：配置文件 %s 解析失败（%v），已备份到 %s 并使用默认配置", cfgFile, err2, bak)
			} else {
				log.Printf("警告：配置文件 %s 解析失败（%v），且备份失败（%v），暂不覆盖原文件", cfgFile, err2, werr)
			}
			cfg = defaultCfg()
		}
	} else if !os.IsNotExist(err) {
		log.Printf("警告：读取配置文件 %s 失败（%v），将使用默认配置", cfgFile, err)
	}
	// 密钥类字段在磁盘上是 enc:v1: 密文；兼容旧明文并在保存时自动加密
	decryptCfgSecrets(&cfg)
	// 安装/升级/配置向导写入的一次性引导文件优先合并进配置
	applyWizardBootstrap(&cfg)
	applyDirectAuthBootstrap(&cfg)
	applyArchiveModeBootstrap(&cfg)
	cfg.WebUser = normalizeWebUser(cfg.WebUser)
	if cfg.WebDirectEnable == nil {
		cfg.WebDirectEnable = boolPtr(true)
	}
	// 直连端口默认必须登录：老配置没设过直连密码时生成随机密码，并标记为待用户设置
	if cfg.WebPass == "" {
		cfg.WebPass = newWebPass()
		cfg.WebPassAuto = true
	}
	if cfg.ExtraPorts == nil {
		cfg.ExtraPorts = []int{}
	}
	if cfg.ReportDevices == nil {
		cfg.ReportDevices = []string{}
	}
	normalizePorts(&cfg)
	if cfg.RetentionDays <= 0 {
		cfg.RetentionDays = 30
	}
	if cfg.IngestToken == "" {
		cfg.IngestToken = newToken()
	}
	// 老版本升级上来的配置可能没有 extra_ports 字段
	if cfg.MergeWindowMin <= 0 {
		cfg.MergeWindowMin = 15
	}
	if cfg.AITimeoutSec <= 0 || cfg.AITimeoutSec > 600 {
		cfg.AITimeoutSec = 90
	}
	if cfg.ReportHour < 0 || cfg.ReportHour > 23 {
		cfg.ReportHour = 8
	}
	cfg.PushMinIntervalSec = clampPushInterval(cfg.PushMinIntervalSec)
	cfgMu.Lock()
	curCfg = cfg
	cfgMu.Unlock()
	if !corrupted {
		if err := saveCfg(); err != nil {
			log.Printf("保存初始化配置失败: %v", err)
		}
	}
}

func getCfg() Config {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	return curCfg
}

func setCfg(c Config) error {
	normalizePorts(&c)
	c.WebUser = normalizeWebUser(c.WebUser)
	if c.WebDirectEnable == nil {
		c.WebDirectEnable = boolPtr(true)
	}
	if c.WebPass == "" {
		c.WebPass = newWebPass()
		c.WebPassAuto = true
	}
	if c.RetentionDays <= 0 {
		c.RetentionDays = 30
	}
	if c.MaxDBMB <= 0 {
		c.MaxDBMB = 8192
	}
	if c.IngestToken == "" {
		c.IngestToken = newToken()
	}
	if c.AITimeoutSec <= 0 || c.AITimeoutSec > 600 {
		c.AITimeoutSec = 90
	}
	if c.ReportHour < 0 || c.ReportHour > 23 {
		c.ReportHour = 8
	}
	c.PushMinIntervalSec = clampPushInterval(c.PushMinIntervalSec)
	if c.TailPaths == nil {
		c.TailPaths = []string{}
	}
	c.ArchiveDir = strings.TrimSpace(c.ArchiveDir)
	c.FnSyslogPath = strings.TrimSpace(c.FnSyslogPath)
	if c.ReportDevices == nil {
		c.ReportDevices = []string{}
	}
	rmKeys := map[string]bool{}
	rmOut := make([]string, 0, len(c.ReportDevices))
	for _, k := range c.ReportDevices {
		if k = strings.TrimSpace(k); k != "" && !rmKeys[k] {
			rmKeys[k] = true
			rmOut = append(rmOut, k)
		}
	}
	c.ReportDevices = rmOut
	for i := range c.TailPaths {
		c.TailPaths[i] = strings.TrimSpace(c.TailPaths[i])
	}

	cfgMu.Lock()
	curCfg = c
	cfgMu.Unlock()
	return saveCfg()
}

func saveCfg() error {
	cfgSaveMu.Lock()
	defer cfgSaveMu.Unlock()

	cfgMu.RLock()
	snapshot := curCfg
	cfgMu.RUnlock()

	// 敏感项加密后再落盘（内存中的 curCfg 保持明文供程序使用），加密失败绝不回退明文
	encCfg, err := encryptCfgSecrets(snapshot)
	if err != nil {
		return fmt.Errorf("加密配置敏感字段失败: %w", err)
	}
	b, err := json.MarshalIndent(encCfg, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(cfgFile)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "config.*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, cfgFile); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func dbPath() string { return filepath.Join(varDir, "logs.db") }
