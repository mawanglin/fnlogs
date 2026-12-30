package main

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func setupTestEnv(t *testing.T) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	etcDir = filepath.Join(dir, "etc")
	varDir = filepath.Join(dir, "var")
	destDir = dir
	cfgFile = filepath.Join(etcDir, "config.json")
	_ = os.MkdirAll(etcDir, 0o750)
	_ = os.MkdirAll(varDir, 0o750)
	resetSecretKeyCache()
	loadCfg()
	s, err := OpenStore(dbPath())
	if err != nil {
		t.Fatalf("OpenStore failed: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, dir
}

func TestStoreAddCloseConcurrentNoPanic(t *testing.T) {
	s, _ := setupTestEnv(t)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				s.Add(Entry{
					TS:       time.Now(),
					Host:     "router",
					IP:       "192.168.1.1",
					App:      "kern",
					Severity: 6,
					Proto:    "udp",
					Msg:      "concurrent message",
				})
			}
		}(g)
	}
	time.Sleep(5 * time.Millisecond)
	if err := s.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	wg.Wait()
}

func TestHubPublishConcurrentRace(t *testing.T) {
	h := NewHub()
	id, _ := h.Subscribe(nil)
	defer h.Unsubscribe(id)
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 300; i++ {
				h.Publish(Entry{Host: "h", Msg: "m"})
			}
		}()
	}
	wg.Wait()
}

func TestDeleteDeviceLogsHourlyGroupBySeverity(t *testing.T) {
	s, _ := setupTestEnv(t)
	bucket := time.Now().Truncate(time.Hour).UnixMilli()
	batch := []Entry{
		{TS: time.UnixMilli(bucket + 1000), Host: "devA", IP: "10.0.0.1", Severity: 3, Msg: "err1"},
		{TS: time.UnixMilli(bucket + 2000), Host: "devA", IP: "10.0.0.1", Severity: 6, Msg: "info1"},
		{TS: time.UnixMilli(bucket + 3000), Host: "devA", IP: "10.0.0.2", Severity: 3, Msg: "err2"},
		{TS: time.UnixMilli(bucket + 4000), Host: "devA", IP: "10.0.0.2", Severity: 4, Msg: "warn2"},
	}
	if err := s.insertBatch(batch); err != nil {
		t.Fatalf("insertBatch: %v", err)
	}
	deleted, err := s.DeleteDeviceLogs("devA", "10.0.0.1")
	if err != nil {
		t.Fatalf("DeleteDeviceLogs: %v", err)
	}
	if deleted != 2 {
		t.Fatalf("expected 2 deleted, got %d", deleted)
	}
	rows, err := s.db.Query(`SELECT severity, n FROM hourly WHERE host='devA' ORDER BY severity`)
	if err != nil {
		t.Fatalf("query hourly: %v", err)
	}
	defer rows.Close()
	got := map[int]int64{}
	for rows.Next() {
		var sev int
		var n int64
		if err := rows.Scan(&sev, &n); err != nil {
			t.Fatal(err)
		}
		got[sev] = n
	}
	if got[3] != 1 || got[4] != 1 || len(got) != 2 {
		t.Fatalf("expected severity 3=>1 and 4=>1, got %#v", got)
	}
}

func TestDevicesMergeRound3RebindDirection(t *testing.T) {
	s, _ := setupTestEnv(t)
	cfg := getCfg()
	cfg.AutoMerge = true
	cfg.MergeWindowMin = 10
	if err := setCfg(cfg); err != nil {
		t.Fatal(err)
	}
	oldFirst := time.Now().Add(-3 * time.Hour).UnixMilli()
	oldLast := time.Now().Add(-2 * time.Hour).UnixMilli()
	newFirst := time.Now().Add(-30 * time.Minute).UnixMilli()
	newLast := time.Now().Add(-5 * time.Minute).UnixMilli()

	_, err := s.db.Exec(`INSERT INTO devices(host,ip,mac,first_ts,last_ts,n,alias,note,muted,icon)
		VALUES('router','192.168.1.10','',?,?,50,'主路由','旧备注',0,'builtin:router')`, oldFirst, oldLast)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.db.Exec(`INSERT INTO devices(host,ip,mac,first_ts,last_ts,n,alias,note,muted,icon)
		VALUES('router','192.168.1.20','',?,?,12,'','',0,'')`, newFirst, newLast)
	if err != nil {
		t.Fatal(err)
	}

	s.consolidateDevices(map[string]string{})
	devs, err := s.Devices()
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 1 {
		t.Fatalf("expected 1 merged device, got %d: %#v", len(devs), devs)
	}
	if devs[0].IP != "192.168.1.20" {
		t.Fatalf("expected newer IP 192.168.1.20 to be kept, got %s", devs[0].IP)
	}
	if devs[0].Alias != "主路由" || devs[0].N != 62 {
		t.Fatalf("expected alias/count preserved, got alias=%q n=%d", devs[0].Alias, devs[0].N)
	}
}

func TestArchiveRunAtomicAndSearchable(t *testing.T) {
	s, _ := setupTestEnv(t)
	oldTS := time.Now().Add(-10 * 24 * time.Hour)
	newTS := time.Now()
	batch := []Entry{
		{TS: oldTS, Host: "r1", IP: "10.0.0.1", App: "sys", Severity: 3, Proto: "udp", Msg: "old error alpha"},
		{TS: oldTS.Add(time.Second), Host: "r1", IP: "10.0.0.1", App: "sys", Severity: 4, Proto: "udp", Msg: "old warn beta"},
		{TS: newTS, Host: "r1", IP: "10.0.0.1", App: "sys", Severity: 6, Proto: "udp", Msg: "fresh info gamma"},
	}
	if err := s.insertBatch(batch); err != nil {
		t.Fatal(err)
	}
	cfg := getCfg()
	cfg.ArchiveEnable = true
	cfg.ArchiveAfterDays = 3
	cfg.ArchiveAfterMB = 0
	if err := setCfg(cfg); err != nil {
		t.Fatal(err)
	}

	res, err := s.ArchiveRun(cfg, time.Now(), false)
	if err != nil {
		t.Fatalf("ArchiveRun failed: %v", err)
	}
	if !res.Ran || res.Rows != 2 || !strings.HasSuffix(res.File, ".log") {
		t.Fatalf("unexpected ArchiveResult: %+v", res)
	}
	if got := s.RowCount(); got != 1 {
		t.Fatalf("expected 1 remaining row in DB, got %d", got)
	}
	files, err := s.ListArchives(cfg)
	if err != nil || len(files) != 1 || files[0].Rows != 2 {
		t.Fatalf("unexpected archive list: %#v, err=%v", files, err)
	}
	logs, total, err := SearchArchive(cfg, files[0].Name, "alpha", 10)
	if err != nil || total != 1 || len(logs) != 1 {
		t.Fatalf("SearchArchive failed: total=%d len=%d err=%v", total, len(logs), err)
	}
}

func TestEnforceRetentionDoesNotWipeUnderWAL(t *testing.T) {
	s, _ := setupTestEnv(t)
	now := time.Now()
	batch := make([]Entry, 0, 100)
	for i := 0; i < 100; i++ {
		batch = append(batch, Entry{
			TS: now.Add(-time.Duration(i) * time.Minute), Host: "h1", IP: "10.0.0.1",
			Severity: 6, Proto: "udp", Msg: "normal recent log line",
		})
	}
	if err := s.insertBatch(batch); err != nil {
		t.Fatal(err)
	}
	// maxMB=100 远大于当前有效占用，不应误删任何新日志
	deleted, err := s.EnforceRetention(30, 100)
	if err != nil {
		t.Fatalf("EnforceRetention: %v", err)
	}
	if deleted != 0 {
		t.Fatalf("expected 0 deleted, got %d", deleted)
	}
}
