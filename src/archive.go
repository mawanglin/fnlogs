package main

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"database/sql"
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// 归档 = 把冷数据从生产库迁走，主库只留活跃数据。
//   - 时间触发（早于 N 天）：直接写 .log 文本，方便 grep / 导入别处
//   - 容量触发（超过 N MB）：写 .log 再打成 .tar.gz，省空间
// 两种格式都能在界面上检索，归档不等于"删掉就查不到"。

const archiveBatch = 5000

// manualThreshMB 手动「立即归档」的触发线：主库超过它就用压缩包搬老日志
const manualThreshMB = 100.0

type ArchiveFile struct {
	Name   string  `json:"name"`
	SizeMB float64 `json:"size_mb"`
	Rows   int64   `json:"rows"`
	From   int64   `json:"from_ts"`
	To     int64   `json:"to_ts"`
	Mtime  int64   `json:"mtime"`
	Format string  `json:"format"`
}

type ArchiveResult struct {
	Ran     bool    `json:"ran"`
	Reason  string  `json:"reason"`
	Rows    int64   `json:"rows"`
	File    string  `json:"file"`
	FreedMB float64 `json:"freed_mb"`
	FromTS  int64   `json:"from_ts"`
	ToTS    int64   `json:"to_ts"`
	Format  string  `json:"format"`
}

// resolveFnlogsSubdir 保证归档落在所选共享文件夹的 fnlogs 子目录中：
// 用户只需选择上级共享文件夹（如 /vol1/1000/Data），自动落到 /vol1/1000/Data/fnlogs；
// 若所选目录本身已名为 fnlogs（含应用自带共享文件夹 fnlogs），则直接使用，不重复嵌套 fnlogs/fnlogs。
func resolveFnlogsSubdir(dir string) string {
	d := filepath.Clean(strings.TrimSpace(dir))
	if d == "" || d == "." || d == string(os.PathSeparator) {
		return d
	}
	if strings.EqualFold(filepath.Base(d), "fnlogs") {
		return d
	}
	return filepath.Join(d, "fnlogs")
}

func ArchiveDir(cfg Config) string {
	if raw := strings.TrimSpace(cfg.ArchiveDir); raw != "" {
		d := filepath.Clean(raw)
		// 若用户直接填了飞牛授权的根目录（上级共享文件夹），自动使用其下的 fnlogs 子目录
		realD := resolveSymlinksBestEffort(d)
		for _, root := range authorizedPaths() {
			if realD == resolveSymlinksBestEffort(root) {
				return resolveFnlogsSubdir(d)
			}
		}
		return d
	}
	switch strings.TrimSpace(cfg.ArchiveMode) {
	case "authorized":
		for _, p := range authorizedPaths() {
			cand := resolveFnlogsSubdir(p)
			if err := os.MkdirAll(cand, 0o750); err == nil && isDirWritable(cand) {
				return cand
			}
		}
		// 授权目录不可用时依次回退应用共享文件夹 → 应用私有数据目录
		for _, p := range sharePaths() {
			cand := resolveFnlogsSubdir(p)
			if err := os.MkdirAll(cand, 0o750); err == nil && isDirWritable(cand) {
				return cand
			}
		}
	case "share":
		for _, p := range sharePaths() {
			cand := resolveFnlogsSubdir(p)
			if err := os.MkdirAll(cand, 0o750); err == nil && isDirWritable(cand) {
				return cand
			}
		}
	}
	return filepath.Join(varDir, "archive")
}

func isValidArchiveName(name string) bool {
	if name == "" || name == "." || name == ".." || strings.HasPrefix(name, ".") {
		return false
	}
	if strings.ContainsAny(name, `/\`) {
		return false
	}
	return strings.HasSuffix(name, ".tar.gz") || strings.HasSuffix(name, ".log") || strings.HasSuffix(name, ".db")
}

func resolveArchiveFile(cfg Config, rawName string) (string, string, error) {
	name := filepath.Base(strings.TrimSpace(rawName))
	if !isValidArchiveName(name) {
		return "", "", fmt.Errorf("文件名不合法")
	}
	if err := validateArchiveDir(cfg.ArchiveDir); err != nil {
		return "", "", err
	}
	full := filepath.Join(ArchiveDir(cfg), name)
	fi, err := os.Lstat(full)
	if err != nil {
		return "", "", fmt.Errorf("归档文件不存在")
	}
	if fi.Mode()&os.ModeSymlink != 0 || fi.IsDir() {
		return "", "", fmt.Errorf("不支持的归档文件类型")
	}
	return name, full, nil
}

func (s *Store) metaInt(k string) int64 {
	var v string
	if err := s.db.QueryRow(`SELECT v FROM meta WHERE k=?`, k).Scan(&v); err != nil {
		return 0
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	return n
}

// optimizeFTS 合并 FTS5 的段。
// FTS5 的删除是逻辑删除：不合并的话，被搬走的正文残骸会一直占着索引空间
// （实测 92 万条归档后仍占 372 MB，主库只剩 1.9 MB 数据）。
func (s *Store) optimizeFTS() {
	if _, err := s.db.Exec(`INSERT INTO logs_fts(logs_fts) VALUES('optimize')`); err != nil {
		log.Printf("合并全文索引失败（忽略）: %v", err)
	}
}

func (s *Store) ClearArchiveCooldown() {
	_, _ = s.db.Exec(`DELETE FROM meta WHERE k='archive_cooldown'`)
}

func (s *Store) ArchiveNeeded(cfg Config, now time.Time) (bool, string) {
	if !cfg.ArchiveEnable {
		return false, ""
	}
	if cfg.ArchiveAfterDays > 0 {
		cut := now.Add(-time.Duration(cfg.ArchiveAfterDays) * 24 * time.Hour).UnixMilli()
		var one int
		if err := s.db.QueryRow(`SELECT 1 FROM logs WHERE ts < ? LIMIT 1`, cut).Scan(&one); err == nil && one == 1 {
			return true, fmt.Sprintf("存在早于 %d 天的日志", cfg.ArchiveAfterDays)
		}
	}
	if cfg.ArchiveAfterMB > 0 && s.metaInt("archive_cooldown") <= now.UnixMilli() {
		if usedMB, _ := s.UsedMB(); usedMB > float64(cfg.ArchiveAfterMB) {
			return true, fmt.Sprintf("主库 %.0f MB 超过阈值 %d MB", usedMB, cfg.ArchiveAfterMB)
		}
	}
	return false, ""
}

// ---------- 写归档文本 ----------

func archiveLine(ts int64, host, ip, app string, facility, severity int, proto, msg string) string {
	return strings.Join([]string{
		time.UnixMilli(ts).Format("2006-01-02T15:04:05.000-07:00"),
		host, ip, app,
		strconv.Itoa(facility), strconv.Itoa(severity), proto,
		strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(msg, "\r", " "), "\n", " "), "\t", " "),
	}, "\t")
}

func parseInt64(s string) int64 {
	n, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return n
}

// archivePass 把符合条件的日志先完整写入并原子落盘为 .log / .tar.gz，确认成功后再批量从主库删除，
// 避免写盘或压缩中途出错导致日志在主库和归档中双双丢失。
type archivePass struct {
	dir       string
	compress  bool
	where     string
	limitRows int64
	store     *Store
}

func uniqueArchiveName(dir, base, ext string) string {
	name := base + ext
	if _, err := os.Lstat(filepath.Join(dir, name)); os.IsNotExist(err) {
		return name
	}
	for i := 2; i < 1000; i++ {
		cand := fmt.Sprintf("%s-%d%s", base, i, ext)
		if _, err := os.Lstat(filepath.Join(dir, cand)); os.IsNotExist(err) {
			return cand
		}
	}
	return fmt.Sprintf("%s-%d%s", base, time.Now().UnixNano(), ext)
}

func (p *archivePass) run() (name string, rows int64, fromTS, toTS int64, err error) {
	if err := os.MkdirAll(p.dir, 0o750); err != nil {
		return "", 0, 0, 0, err
	}
	tmp := filepath.Join(p.dir, fmt.Sprintf(".building-%d.log", time.Now().UnixNano()))
	body := tmp + ".body"
	f, err := os.Create(body)
	if err != nil {
		return "", 0, 0, 0, err
	}
	bw := bufio.NewWriterSize(f, 1<<20)

	var allIDs []int64
	moved := int64(0)
	hasCursor := false
	var curTS, curID int64

	for i := 0; i < 400; i++ {
		want := archiveBatch
		if p.limitRows > 0 && p.limitRows-moved < int64(want) {
			want = int(p.limitRows - moved)
		}
		if want <= 0 {
			break
		}
		var (
			qrows *sql.Rows
			qerr  error
		)
		if !hasCursor {
			qrows, qerr = p.store.db.Query(`SELECT id,ts,host,ip,app,facility,severity,proto,msg FROM logs WHERE (`+
				p.where+`) ORDER BY ts ASC, id ASC LIMIT ?`, want)
		} else {
			qrows, qerr = p.store.db.Query(`SELECT id,ts,host,ip,app,facility,severity,proto,msg FROM logs WHERE (`+
				p.where+`) AND (ts > ? OR (ts = ? AND id > ?)) ORDER BY ts ASC, id ASC LIMIT ?`,
				curTS, curTS, curID, want)
		}
		if qerr != nil {
			_ = f.Close()
			_ = os.Remove(body)
			return "", 0, 0, 0, qerr
		}
		batch := int64(0)
		for qrows.Next() {
			var id, ts int64
			var host, ip, app, proto, msg string
			var fac, sev int
			if err := qrows.Scan(&id, &ts, &host, &ip, &app, &fac, &sev, &proto, &msg); err != nil {
				continue
			}
			if fromTS == 0 || ts < fromTS {
				fromTS = ts
			}
			if ts > toTS {
				toTS = ts
			}
			if _, werr := bw.WriteString(archiveLine(ts, host, ip, app, fac, sev, proto, msg)); werr != nil {
				_ = qrows.Close()
				_ = f.Close()
				_ = os.Remove(body)
				return "", 0, 0, 0, werr
			}
			if werr := bw.WriteByte('\n'); werr != nil {
				_ = qrows.Close()
				_ = f.Close()
				_ = os.Remove(body)
				return "", 0, 0, 0, werr
			}
			allIDs = append(allIDs, id)
			curTS, curID = ts, id
			hasCursor = true
			batch++
		}
		rerr := qrows.Err()
		_ = qrows.Close()
		if rerr != nil {
			_ = f.Close()
			_ = os.Remove(body)
			return "", 0, 0, 0, rerr
		}
		if batch == 0 {
			break
		}
		moved += batch
		if p.limitRows > 0 && moved >= p.limitRows {
			break
		}
	}

	if err := bw.Flush(); err != nil {
		_ = f.Close()
		_ = os.Remove(body)
		return "", 0, 0, 0, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(body)
		return "", 0, 0, 0, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(body)
		return "", 0, 0, 0, err
	}
	if moved == 0 {
		_ = os.Remove(body)
		return "", 0, 0, 0, nil
	}

	// 加上文件头（行数与时间范围），写成临时 .log
	if err := writeWithHeader(body, tmp, moved, fromTS, toTS); err != nil {
		_ = os.Remove(body)
		_ = os.Remove(tmp)
		return "", 0, 0, 0, err
	}
	_ = os.Remove(body)

	// 文件名精确到秒并防碰撞，避免同分钟内多次归档互相覆盖
	base := fmt.Sprintf("fnlogs-%s_%s",
		time.UnixMilli(fromTS).Format("20060102-150405"),
		time.UnixMilli(toTS).Format("20060102-150405"))
	if p.compress {
		name = uniqueArchiveName(p.dir, base, ".tar.gz")
		dst := filepath.Join(p.dir, name)
		if err := compressLog(tmp, dst, strings.TrimSuffix(name, ".tar.gz")+".log"); err != nil {
			_ = os.Remove(tmp)
			return "", 0, 0, 0, err
		}
		_ = os.Remove(tmp)
	} else {
		name = uniqueArchiveName(p.dir, base, ".log")
		if err := os.Rename(tmp, filepath.Join(p.dir, name)); err != nil {
			_ = os.Remove(tmp)
			return "", 0, 0, 0, err
		}
	}

	// 归档文件已完整落盘，再按 ID 分批从主库删除
	const delChunk = 1000
	for start := 0; start < len(allIDs); start += delChunk {
		end := start + delChunk
		if end > len(allIDs) {
			end = len(allIDs)
		}
		ids := make([]string, end-start)
		for i, id := range allIDs[start:end] {
			ids[i] = strconv.FormatInt(id, 10)
		}
		p.store.writeMu.Lock()
		_, derr := p.store.db.Exec(`DELETE FROM logs WHERE id IN (` + strings.Join(ids, ",") + `)`)
		p.store.writeMu.Unlock()
		if derr != nil {
			return name, moved, fromTS, toTS, fmt.Errorf("归档文件 %s 已落盘，但删除主库旧记录失败: %w", name, derr)
		}
	}
	return name, moved, fromTS, toTS, nil
}

// writeWithHeader 把正文文件加上注释头，写到目标路径
func writeWithHeader(body, dst string, rows, fromTS, toTS int64) error {
	in, err := os.Open(body)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(out, "# fnlogs archive\n# rows: %d\n# from: %s\n# to: %s\n",
		rows, time.UnixMilli(fromTS).Format(time.RFC3339), time.UnixMilli(toTS).Format(time.RFC3339)); err != nil {
		_ = out.Close()
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func compressLog(src, dst, entryName string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	fi, err := in.Stat()
	if err != nil {
		return err
	}
	tmpDst := dst + ".tmp"
	out, err := os.Create(tmpDst)
	if err != nil {
		return err
	}
	cleanup := func() {
		_ = out.Close()
		_ = os.Remove(tmpDst)
	}
	gz := gzip.NewWriter(out)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: entryName, Mode: 0o644, Size: fi.Size(), ModTime: fi.ModTime()}); err != nil {
		_ = gz.Close()
		cleanup()
		return err
	}
	if _, err := io.Copy(tw, in); err != nil {
		_ = gz.Close()
		cleanup()
		return err
	}
	if err := tw.Close(); err != nil {
		_ = gz.Close()
		cleanup()
		return err
	}
	if err := gz.Close(); err != nil {
		cleanup()
		return err
	}
	if err := out.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmpDst)
		return err
	}
	if err := os.Rename(tmpDst, dst); err != nil {
		_ = os.Remove(tmpDst)
		return err
	}
	return nil
}

// ArchiveRun 执行一次归档：
//  1. 早于 N 天的日志 → 纯 .log
//  2. 仍超容量 → 按行数定额搬最老的 → .tar.gz
// manual=true 表示用户点了「立即归档」：不看阈值，主库超过 manualThreshMB 就用压缩包归档到 100MB 以下
func (s *Store) ArchiveRun(cfg Config, now time.Time, manual bool) (ArchiveResult, error) {
	res := ArchiveResult{}
	if !s.archiving.CompareAndSwap(false, true) {
		return res, fmt.Errorf("归档正在进行中，请稍候")
	}
	defer s.archiving.Store(false)

	if err := validateArchiveDir(cfg.ArchiveDir); err != nil {
		return res, err
	}

	reason := ""
	if manual {
		usedMB, _ := s.UsedMB()
		if usedMB <= manualThreshMB {
			res.Reason = fmt.Sprintf("当前占用 %.0f MB，未超过 %.0f MB，无需归档", usedMB, manualThreshMB)
			return res, nil
		}
		reason = fmt.Sprintf("手动归档（主库 %.0f MB）", usedMB)
	} else {
		var need bool
		need, reason = s.ArchiveNeeded(cfg, now)
		if !need {
			return res, nil
		}
	}
	dir := ArchiveDir(cfg)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return res, fmt.Errorf("创建归档目录失败: %w", err)
	}

	files := []string{}
	if !manual && cfg.ArchiveAfterDays > 0 {
		cut := now.Add(-time.Duration(cfg.ArchiveAfterDays) * 24 * time.Hour).UnixMilli()
		p := &archivePass{dir: dir, compress: false, where: fmt.Sprintf("ts < %d", cut), store: s}
		name, rows, lo, hi, err := p.run()
		if err != nil {
			return res, err
		}
		if rows > 0 {
			s.recordArchive(name, rows, lo, hi, "log")
			files = append(files, name)
			res.Rows += rows
			res.FromTS, res.ToTS = lo, hi
			res.Format = "log"
			log.Printf("归档(时间)：%d 条 → %s", rows, name)
		}
	}

	if res.Rows > 0 {
		s.optimizeFTS() // 先合并，否则 used 被残骸撑大，容量判断会失真
	}

	if manual || cfg.ArchiveAfterMB > 0 {
		target := float64(cfg.ArchiveAfterMB) * 0.9
		if manual {
			target = manualThreshMB * 0.9 // 手动归档统一压到 ~90MB
		}
		used, _ := s.UsedMB()
		var totalRows int64
		_ = s.db.QueryRow(`SELECT COUNT(*) FROM logs`).Scan(&totalRows)
		needMB := used - target
		if needMB > 0 && totalRows > 1 {
			rowsToMove := int64(float64(totalRows) * (needMB / used))
			if maxRows := totalRows * 9 / 10; rowsToMove > maxRows {
				rowsToMove = maxRows
			}
			if rowsToMove < 1 {
				rowsToMove = 1
			}
			log.Printf("归档(容量)：used=%.0fMB target=%.0fMB rows=%d 计划搬 %d 行", used, target, totalRows, rowsToMove)
			p := &archivePass{dir: dir, compress: true, where: "1=1", limitRows: rowsToMove, store: s}
			name, rows, lo, hi, err := p.run()
			if err != nil {
				return res, err
			}
			if rows > 0 {
				s.recordArchive(name, rows, lo, hi, "tar.gz")
				files = append(files, name)
				res.Rows += rows
				if res.FromTS == 0 || (lo > 0 && lo < res.FromTS) {
					res.FromTS = lo
				}
				if hi > res.ToTS {
					res.ToTS = hi
				}
				res.Format = "tar.gz"
				log.Printf("归档(容量)：实际搬 %d 行 → %s", rows, name)
			}
			var left int64
			_ = s.db.QueryRow(`SELECT COUNT(*) FROM (SELECT 1 FROM logs LIMIT 500)`).Scan(&left)
			if left < 500 {
				_, _ = s.db.Exec(`INSERT OR REPLACE INTO meta(k,v) VALUES('archive_cooldown',?)`,
					fmt.Sprint(time.Now().Add(time.Hour).UnixMilli()))
			}
		}
	}

	if res.Rows == 0 {
		return res, nil
	}

	// 归档只是把行删了，页还在库里：先合并 FTS 段，再压缩才能真正腾出空间
	s.optimizeFTS()
	beforeMB, afterMB, verr := s.Vacuum()
	if verr != nil {
		log.Printf("归档后压缩失败（可稍后手动压缩）: %v", verr)
	} else if beforeMB > afterMB {
		res.FreedMB = beforeMB - afterMB
	}
	s.InvalidateRows()
	_, _ = s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	res.Ran = true
	res.Reason = reason
	if len(files) > 0 {
		res.File = strings.Join(files, ", ")
	}
	return res, nil
}

func (s *Store) recordArchive(name string, rows, from, to int64, format string) {
	_, _ = s.db.Exec(`INSERT OR REPLACE INTO archives(name,rows,from_ts,to_ts,format,created)
		VALUES(?,?,?,?,?,?)`, name, rows, from, to, format, time.Now().UnixMilli())
}

// ---------- 列目录 ----------

func ListArchives(cfg Config) ([]ArchiveFile, error) {
	return listArchivesCached(nil, cfg)
}

func (s *Store) ListArchives(cfg Config) ([]ArchiveFile, error) {
	return listArchivesCached(s, cfg)
}

func listArchivesCached(s *Store, cfg Config) ([]ArchiveFile, error) {
	if err := validateArchiveDir(cfg.ArchiveDir); err != nil {
		return nil, err
	}
	dir := ArchiveDir(cfg)
	ents, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []ArchiveFile{}, nil
		}
		return nil, err
	}
	type archMeta struct {
		rows, from, to int64
	}
	metaMap := map[string]archMeta{}
	if s != nil {
		if rows, qerr := s.db.Query(`SELECT name, rows, from_ts, to_ts FROM archives`); qerr == nil {
			for rows.Next() {
				var n string
				var m archMeta
				if rows.Scan(&n, &m.rows, &m.from, &m.to) == nil {
					metaMap[n] = m
				}
			}
			_ = rows.Close()
		}
	}

	out := make([]ArchiveFile, 0, len(ents))
	for _, e := range ents {
		if e.IsDir() || e.Type()&os.ModeSymlink != 0 || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		name := e.Name()
		var format string
		switch {
		case strings.HasSuffix(name, ".tar.gz"):
			format = "tar.gz"
		case strings.HasSuffix(name, ".log"):
			format = "log"
		case strings.HasSuffix(name, ".db"):
			format = "db"
		default:
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		af := ArchiveFile{Name: name, SizeMB: float64(fi.Size()) / 1048576,
			Mtime: fi.ModTime().UnixMilli(), Format: format}
		if m, ok := metaMap[name]; ok && m.rows > 0 {
			af.Rows, af.From, af.To = m.rows, m.from, m.to
		} else {
			af.Rows, af.From, af.To = archiveMetaBundled(dir, name)
			if s != nil && af.Rows > 0 {
				s.recordArchive(name, af.Rows, af.From, af.To, format)
			}
		}
		out = append(out, af)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Mtime > out[j].Mtime })
	return out, nil
}

// archiveMetaBundled 从文件头（或旧版 .db）读条数与时间范围
func archiveMetaBundled(dir, name string) (rows, from, to int64) {
	full := filepath.Join(dir, name)
	if strings.HasSuffix(name, ".db") {
		u := &url.URL{Scheme: "file", Path: full, RawQuery: "mode=ro&immutable=1"}
		if db, err := sql.Open("sqlite", u.String()); err == nil {
			_ = db.QueryRow(`SELECT COUNT(*), COALESCE(MIN(ts),0), COALESCE(MAX(ts),0) FROM logs`).Scan(&rows, &from, &to)
			db.Close()
		}
		return
	}
	rc, err := openTextArchive(full)
	if err != nil {
		return
	}
	defer rc.Close()
	sc := bufio.NewScanner(rc)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for i := 0; i < 8 && sc.Scan(); i++ {
		line := sc.Text()
		if v, ok := strings.CutPrefix(line, "# rows: "); ok {
			rows = parseInt64(v)
		}
		if v, ok := strings.CutPrefix(line, "# from: "); ok {
			if t, err := time.Parse(time.RFC3339, v); err == nil {
				from = t.UnixMilli()
			}
		}
		if v, ok := strings.CutPrefix(line, "# to: "); ok {
			if t, err := time.Parse(time.RFC3339, v); err == nil {
				to = t.UnixMilli()
			}
		}
	}
	return
}

func openTextArchive(full string) (io.ReadCloser, error) {
	f, err := os.Open(full)
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(full, ".tar.gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			f.Close()
			return nil, err
		}
		tr := tar.NewReader(gz)
		if _, err := tr.Next(); err != nil {
			gz.Close()
			f.Close()
			return nil, err
		}
		return readCloser{tr, func() error { gz.Close(); return f.Close() }}, nil
	}
	return f, nil
}

type readCloser struct {
	r io.Reader
	c func() error
}

func (rc readCloser) Read(p []byte) (int, error) { return rc.r.Read(p) }
func (rc readCloser) Close() error               { return rc.c() }

// ---------- 检索 ----------

// SearchArchive 在归档文件里检索：.log 直接读，.tar.gz 解压读，旧版 .db 走 SQL
func SearchArchive(cfg Config, name, q string, limit int) ([]map[string]any, int64, error) {
	name, full, err := resolveArchiveFile(cfg, name)
	if err != nil {
		return nil, 0, err
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if strings.HasSuffix(name, ".db") {
		return searchArchiveDB(full, q, limit)
	}

	rc, err := openTextArchive(full)
	if err != nil {
		return nil, 0, err
	}
	defer rc.Close()

	kw := strings.ToLower(strings.TrimSpace(q))
	var total int64
	kept := make([]map[string]any, 0, limit)
	sc := bufio.NewScanner(rc)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "\t", 8)
		if len(parts) < 8 {
			continue
		}
		if kw != "" && !strings.Contains(strings.ToLower(parts[7]), kw) {
			continue
		}
		total++
		ts, _ := time.Parse("2006-01-02T15:04:05.000-07:00", parts[0])
		kept = append(kept, map[string]any{
			"ts": ts.UnixMilli(), "host": parts[1], "ip": parts[2], "app": parts[3],
			"facility": parseInt64(parts[4]), "severity": parseInt64(parts[5]),
			"proto": parts[6], "msg": parts[7],
		})
		if len(kept) > limit {
			kept = kept[1:]
		}
	}
	if err := sc.Err(); err != nil {
		return nil, 0, fmt.Errorf("读取归档文件失败: %w", err)
	}
	for i, j := 0, len(kept)-1; i < j; i, j = i+1, j-1 {
		kept[i], kept[j] = kept[j], kept[i]
	}
	return kept, total, nil
}

func searchArchiveDB(full, q string, limit int) ([]map[string]any, int64, error) {
	u := &url.URL{Scheme: "file", Path: full, RawQuery: "mode=ro&immutable=1"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, 0, err
	}
	defer db.Close()
	where, args := "1=1", []any{}
	if q = strings.TrimSpace(q); q != "" {
		where += " AND msg LIKE ?"
		args = append(args, "%"+q+"%")
	}
	var total int64
	if err := db.QueryRow("SELECT COUNT(*) FROM logs WHERE "+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := db.Query(`SELECT ts,host,ip,app,severity,proto,msg FROM logs WHERE `+where+` ORDER BY ts DESC LIMIT ?`,
		append(args, limit)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]map[string]any, 0, limit)
	for rows.Next() {
		var ts int64
		var host, ip, app, proto, msg string
		var sev int
		if err := rows.Scan(&ts, &host, &ip, &app, &sev, &proto, &msg); err != nil {
			continue
		}
		out = append(out, map[string]any{
			"ts": ts, "host": host, "ip": ip, "app": app,
			"severity": sev, "proto": proto, "msg": msg,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return out, total, nil
}
