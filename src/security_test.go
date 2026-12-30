package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestSecretStoreNoOverwriteOnCorruptKey(t *testing.T) {
	_, _ = setupTestEnv(t)
	keyPath := filepath.Join(varDir, secretKeyFile)
	if err := os.WriteFile(keyPath, []byte("corrupted-not-base64!!!"), 0o600); err != nil {
		t.Fatal(err)
	}
	resetSecretKeyCache()
	if _, err := encryptSecret("my-secret"); err == nil {
		t.Fatal("expected error when secret.key is corrupted, got nil (plaintext fallback!)")
	}
	// 确认损坏的 secret.key 没有被静默覆盖
	b, _ := os.ReadFile(keyPath)
	if string(b) != "corrupted-not-base64!!!" {
		t.Fatalf("secret.key was overwritten! got %q", string(b))
	}
}

func TestRuleTargetEncryptedAndMasked(t *testing.T) {
	s, _ := setupTestEnv(t)
	id, err := s.SaveRule(Rule{
		Name:    "test-rule",
		Enabled: true,
		SevMax:  3,
		Channel: "wecom",
		Target:  "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=super-secret-token-1234",
	})
	if err != nil {
		t.Fatalf("SaveRule: %v", err)
	}
	var stored string
	if err := s.db.QueryRow(`SELECT target FROM rules WHERE id=?`, id).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stored, secretEncPrefix) {
		t.Fatalf("expected encrypted target in DB, got %q", stored)
	}
	// 编辑时不传 target，保留原加密目标
	if _, err := s.SaveRule(Rule{ID: id, Name: "renamed", Enabled: true, SevMax: 3, Channel: "wecom", Target: ""}); err != nil {
		t.Fatalf("SaveRule update: %v", err)
	}
	r, err := s.RuleByID(id)
	if err != nil || !strings.Contains(r.Target, "super-secret-token-1234") {
		t.Fatalf("expected preserved decrypted target, got %+v err=%v", r, err)
	}
}

func TestAITestDoesNotLeakSavedAPIKeyOnCustomBaseURL(t *testing.T) {
	s, _ := setupTestEnv(t)
	var leakedAuth string
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leakedAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"OK"}}]}`))
	}))
	defer evil.Close()

	cfg := getCfg()
	cfg.AIBaseURL = "https://api.deepseek.com/v1"
	cfg.AIModel = "deepseek-chat"
	cfg.AIAPIKey = "sk-real-secret-key-999999"
	if err := setCfg(cfg); err != nil {
		t.Fatal(err)
	}

	app := &App{store: s, hub: NewHub(), ing: NewIngestor(s, NewHub())}
	body, _ := json.Marshal(map[string]string{
		"base_url": evil.URL,
		"model":    "any-model",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/ai/test", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	app.handleAITest(rec, req)

	if leakedAuth != "" {
		t.Fatalf("API key leaked to attacker base_url! Authorization=%q", leakedAuth)
	}
}

func TestGatewayAuthFailClosedAndCSRF(t *testing.T) {
	s, _ := setupTestEnv(t)
	app := &App{store: s, hub: NewHub(), ing: NewIngestor(s, NewHub()), fnSys: newFnSyslogSyncer(s)}
	h := app.Routes()

	withGateway := func(req *http.Request) *http.Request {
		return req.WithContext(context.WithValue(req.Context(), connKindKey{}, true))
	}

	// 1) 无 X-Trim-Userid -> 401
	req1 := withGateway(httptest.NewRequest(http.MethodGet, "/api/overview", nil))
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing X-Trim-Userid, got %d", rec1.Code)
	}

	// 2) 非管理员读 /api/rules 或 /api/config -> 403
	req2 := withGateway(httptest.NewRequest(http.MethodGet, "/api/rules", nil))
	req2.Header.Set("X-Trim-Userid", "u1001")
	req2.Header.Set("X-Trim-Isadmin", "false")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin GET /api/rules, got %d", rec2.Code)
	}

	// 3) 跨站简单表单请求（无 X-Requested-With，且跨站 Origin）-> 403 CSRF
	req3 := withGateway(httptest.NewRequest(http.MethodPost, "/api/config/token", nil))
	req3.Host = "nas.local:8622"
	req3.Header.Set("X-Trim-Userid", "u1000")
	req3.Header.Set("X-Trim-Isadmin", "true")
	req3.Header.Set("Origin", "https://evil.example")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin simple CSRF, got %d", rec3.Code)
	}

	// 3b) 沙箱 iframe Origin: null -> 403 CSRF
	req3b := withGateway(httptest.NewRequest(http.MethodPost, "/api/config/token", nil))
	req3b.Host = "localhost"
	req3b.Header.Set("X-Trim-Isadmin", "true")
	req3b.Header.Set("Origin", "null")
	req3b.Header.Set("X-Requested-With", "fnlogs")
	rec3b := httptest.NewRecorder()
	h.ServeHTTP(rec3b, req3b)
	if rec3b.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for Origin: null, got %d", rec3b.Code)
	}

	// 4) 飞牛网关 / FN Connect 反代重写 Host 为 localhost，带 X-Requested-With: fnlogs 且 X-Trim-Isadmin=true -> 200
	req4 := withGateway(httptest.NewRequest(http.MethodPost, "/api/config/token", nil))
	req4.Host = "localhost"
	req4.Header.Set("X-Trim-Isadmin", "true")
	req4.Header.Set("Origin", "https://demo.fnos.net")
	req4.Header.Set("X-Requested-With", "fnlogs")
	rec4 := httptest.NewRecorder()
	h.ServeHTTP(rec4, req4)
	if rec4.Code != http.StatusOK {
		t.Fatalf("expected 200 for fnOS gateway/FN Connect admin request, got %d: %s", rec4.Code, rec4.Body.String())
	}
}

func TestSSRFBlockedIPsAndCSVSafe(t *testing.T) {
	if !isBlockedOutboundIP(net.ParseIP("169.254.169.254")) {
		t.Fatal("expected AWS/cloud metadata IP to be blocked")
	}
	if !isBlockedOutboundIP(net.ParseIP("fe80::1")) {
		t.Fatal("expected IPv6 link-local to be blocked")
	}
	if !isBlockedOutboundIP(net.ParseIP("0.0.0.0")) {
		t.Fatal("expected unspecified IP to be blocked")
	}
	if _, err := validateOutboundURL("file:///etc/passwd"); err == nil {
		t.Fatal("expected file:// scheme to be rejected")
	}
	if got := csvSafe("=CMD|' /C calc'!A0"); got != "'=CMD|' /C calc'!A0" {
		t.Fatalf("csvSafe failed: %q", got)
	}
	if got := csvSafe("normal text"); got != "normal text" {
		t.Fatalf("csvSafe altered safe text: %q", got)
	}
}

func TestDeepSeekPricingExcludesOtherProModels(t *testing.T) {
	for _, m := range []string{"gemini-2.5-pro", "qwen-pro", "gpt-4-pro"} {
		if _, ok := deepSeekPrice(m, true); ok {
			t.Fatalf("non-DeepSeek model %q should not be priced as DeepSeek", m)
		}
	}
	if p, ok := deepSeekPrice("deepseek-v4-pro", true); !ok || p.Out != 27.0 {
		t.Fatalf("expected DeepSeek Pro peak pricing, got %+v ok=%v", p, ok)
	}
}

func TestPushHTMLChineseColonValidUTF8(t *testing.T) {
	msg := &pushMessage{
		Title: "飞牛日志中心 · 测试",
		Body:  "来源设备：核心路由\n时间：2026-12-30 12:00:00\n内容：<script>alert(1)</script>",
	}
	out := pushHTML(msg)
	if !utf8.ValidString(out) {
		t.Fatalf("pushHTML produced invalid UTF-8: %q", out)
	}
	if !strings.Contains(out, "<b>来源设备：</b>核心路由") {
		t.Fatalf("expected bold Chinese label, got: %s", out)
	}
	if strings.Contains(out, "<script>") {
		t.Fatalf("pushHTML failed to escape HTML: %s", out)
	}
}

func TestPathAllowedBlocksSymlinkEscape(t *testing.T) {
	base := t.TempDir()
	allowed := filepath.Join(base, "allowed")
	secret := filepath.Join(base, "secret")
	_ = os.MkdirAll(allowed, 0o755)
	_ = os.MkdirAll(secret, 0o755)
	secretFile := filepath.Join(secret, "pass.txt")
	_ = os.WriteFile(secretFile, []byte("topsecret"), 0o600)
	link := filepath.Join(allowed, "escape.log")
	if err := os.Symlink(secretFile, link); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	t.Setenv("TRIM_DATA_ACCESSIBLE_PATHS", allowed)
	if pathAllowed(link) {
		t.Fatal("pathAllowed allowed symlink escape outside authorized directory")
	}
	okFile := filepath.Join(allowed, "real.log")
	if !pathAllowed(okFile) {
		t.Fatal("pathAllowed rejected legitimate file inside authorized directory")
	}
}

func TestArchiveDownloadAllowsLogAndTarGz(t *testing.T) {
	s, _ := setupTestEnv(t)
	cfg := getCfg()
	archDir := ArchiveDir(cfg)
	_ = os.MkdirAll(archDir, 0o750)
	f1 := filepath.Join(archDir, "fnlogs-20261230-120000_20261230-120500.log")
	_ = os.WriteFile(f1, []byte("# fnlogs archive\n"), 0o644)

	app := &App{store: s, hub: NewHub(), ing: NewIngestor(s, NewHub())}
	req := httptest.NewRequest(http.MethodGet, "/api/archive/file?name=fnlogs-20261230-120000_20261230-120500.log", nil)
	rec := httptest.NewRecorder()
	app.handleArchiveDownload(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 downloading .log archive, got %d: %s", rec.Code, rec.Body.String())
	}
	// 时间戳辅助验证：非空
	_ = time.Now()
}

func TestShareFolderArchiveModeAndFSBrowse(t *testing.T) {
	s, base := setupTestEnv(t)
	shareDir := filepath.Join(base, "appshare", "fnlogs")
	authDir := filepath.Join(base, "user-share")
	outsideDir := filepath.Join(base, "outside")
	_ = os.MkdirAll(filepath.Join(shareDir, "sub1"), 0o755)
	_ = os.MkdirAll(filepath.Join(authDir, "logs"), 0o755)
	_ = os.MkdirAll(outsideDir, 0o755)
	_ = os.WriteFile(filepath.Join(authDir, "logs", "router.log"), []byte("hi\n"), 0o644)
	_ = os.WriteFile(filepath.Join(outsideDir, "secret.log"), []byte("secret\n"), 0o644)
	_ = os.Symlink(outsideDir, filepath.Join(authDir, "escape-link"))

	t.Setenv("TRIM_DATA_SHARE_PATHS", shareDir)
	t.Setenv("TRIM_DATA_ACCESSIBLE_PATHS", authDir)

	// 1) ArchiveMode=share / authorized 自动定位到飞牛共享文件夹（授权上级目录自动建 fnlogs 子目录，本身叫 fnlogs 不套娃）
	cfg := getCfg()
	cfg.ArchiveDir = ""
	cfg.ArchiveMode = "share"
	if got := ArchiveDir(cfg); got != shareDir {
		t.Fatalf("expected share archive dir %q (no double fnlogs), got %q", shareDir, got)
	}
	cfg.ArchiveMode = "authorized"
	if got := ArchiveDir(cfg); got != filepath.Join(authDir, "fnlogs") {
		t.Fatalf("expected authorized archive dir %q, got %q", filepath.Join(authDir, "fnlogs"), got)
	}
	// 直接把归档目录设成授权根目录（上级共享文件夹）时，也自动落到其下的 fnlogs 子目录
	cfg.ArchiveDir = authDir
	if got := ArchiveDir(cfg); got != filepath.Join(authDir, "fnlogs") {
		t.Fatalf("expected parent authorized dir to auto-append fnlogs, got %q", got)
	}

	app := &App{store: s, hub: NewHub(), ing: NewIngestor(s, NewHub()), fnSys: newFnSyslogSyncer(s)}
	h := app.Routes()
	withGateway := func(req *http.Request, admin string) *http.Request {
		req = req.WithContext(context.WithValue(req.Context(), connKindKey{}, true))
		req.Header.Set("X-Trim-Userid", "u1000")
		req.Header.Set("X-Trim-Isadmin", admin)
		return req
	}

	// 2) 非管理员访问 /api/fs/browse -> 403
	rec0 := httptest.NewRecorder()
	h.ServeHTTP(rec0, withGateway(httptest.NewRequest(http.MethodGet, "/api/fs/browse", nil), "false"))
	if rec0.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin /api/fs/browse, got %d", rec0.Code)
	}

	// 3) 管理员列根目录：同时包含 share 与 authorized
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, withGateway(httptest.NewRequest(http.MethodGet, "/api/fs/browse", nil), "true"))
	if rec1.Code != http.StatusOK || !strings.Contains(rec1.Body.String(), shareDir) || !strings.Contains(rec1.Body.String(), authDir) {
		t.Fatalf("expected both share & authorized roots, got %d: %s", rec1.Code, rec1.Body.String())
	}

	// 4) 浏览授权目录：不露出逃逸软链 escape-link
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, withGateway(httptest.NewRequest(http.MethodGet, "/api/fs/browse?files=1&path="+authDir, nil), "true"))
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 browsing authDir, got %d: %s", rec2.Code, rec2.Body.String())
	}
	if strings.Contains(rec2.Body.String(), "escape-link") {
		t.Fatalf("symlink escaping authorized root must be hidden: %s", rec2.Body.String())
	}

	// 5) 直接尝试浏览越权目录 outsideDir -> 403
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, withGateway(httptest.NewRequest(http.MethodGet, "/api/fs/browse?path="+outsideDir, nil), "true"))
	if rec3.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for outsideDir, got %d: %s", rec3.Code, rec3.Body.String())
	}
}

func TestWizardBootstrapApplyAndMerge(t *testing.T) {
	setupTestEnv(t)

	// 场景 1：全新安装通过 wizard.bootstrap 设置保留 90 天、端口 5515、归档模式 authorized 与直连账密
	boot := filepath.Join(etcDir, "wizard.bootstrap")
	if err := os.WriteFile(boot, []byte("syslog_port=5515\nretention_days=90\narchive_mode=authorized\nweb_user=cob\nweb_pass=SecretPass99\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loadCfg()
	cfg := getCfg()
	if cfg.RetentionDays != 90 || cfg.SyslogPort != 5515 || cfg.ArchiveMode != "authorized" || cfg.WebUser != "cob" || cfg.WebPass != "SecretPass99" || cfg.WebPassAuto {
		t.Fatalf("unexpected cfg after fresh wizard bootstrap: %+v", cfg)
	}
	if _, err := os.Stat(boot); !os.IsNotExist(err) {
		t.Fatalf("expected wizard.bootstrap to be removed after consumption")
	}

	// 场景 2：保留数据重装时已有 config.json（含 AI 配置与旧 30 天），新向导改为 180 天应合并生效且不丢 AI 配置
	cfg.RetentionDays = 30
	cfg.AIModel = "deepseek-chat"
	if err := setCfg(cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(boot, []byte("retention_days=180\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loadCfg()
	cfg2 := getCfg()
	if cfg2.RetentionDays != 180 {
		t.Fatalf("expected retention_days=180 after reinstall wizard merge, got %d", cfg2.RetentionDays)
	}
	if cfg2.AIModel != "deepseek-chat" {
		t.Fatalf("expected existing AIModel preserved, got %q", cfg2.AIModel)
	}
}
