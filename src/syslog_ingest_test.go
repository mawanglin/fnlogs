package main

import (
	"bufio"
	"bytes"
	"io"
	"strings"
	"testing"
	"time"
)

func TestParseSyslog5424MultiSDAndEscapedBracket(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.FixedZone("CST", 8*3600))
	raw := `<34>1 2026-12-30T11:30:00+08:00 router01 sshd 1234 ID47 [sd1 a="foo\]bar"][sd2 b="2"] Failed password for root`
	e := ParseSyslog([]byte(raw), now)
	if e.Host != "router01" || e.App != "sshd" {
		t.Fatalf("unexpected host/app: %q / %q", e.Host, e.App)
	}
	if e.Facility != 4 || e.Severity != 2 {
		t.Fatalf("unexpected fac/sev: %d / %d", e.Facility, e.Severity)
	}
	if e.Msg != "Failed password for root" {
		t.Fatalf("unexpected msg: %q", e.Msg)
	}
}

func TestParseTimestampLocalZone(t *testing.T) {
	loc := time.FixedZone("CST", 8*3600)
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, loc)
	ts := parseTimestamp("2026-12-30 10:00:00", now)
	want := time.Date(2026, 12, 30, 10, 0, 0, 0, loc)
	if !ts.Equal(want) {
		t.Fatalf("expected local time %v, got %v", want, ts)
	}
}

func TestReadSyslogStreamShortOctetAndBoundedLine(t *testing.T) {
	// 1) 短 octet-counting 报文（总长 < 11 字节）绝不能卡死
	pr, pw := io.Pipe()
	done := make(chan []string, 1)
	go func() {
		var got []string
		_ = readSyslogStream(bufio.NewReader(pr), func(b []byte) {
			got = append(got, string(b))
		})
		done <- got
	}()
	_, _ = pw.Write([]byte("6 <13>hi"))
	// 模拟连接保持一段时间后再发第二条并关闭
	time.Sleep(30 * time.Millisecond)
	_, _ = pw.Write([]byte("7 <14>bye"))
	_ = pw.Close()

	select {
	case got := <-done:
		if len(got) != 2 || got[0] != "<13>hi" || got[1] != "<14>bye" {
			t.Fatalf("unexpected octet messages: %#v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("readSyslogStream hung on short octet-counting frame")
	}

	// 2) 超长无换行行会被安全截断在 maxSyslogLineSize，不会 OOM
	huge := bytes.Repeat([]byte("A"), maxSyslogLineSize+50000)
	huge = append(huge, '\n')
	huge = append(huge, []byte("next-line\n")...)
	var got2 []string
	_ = readSyslogStream(bufio.NewReader(bytes.NewReader(huge)), func(b []byte) {
		got2 = append(got2, string(b))
	})
	if len(got2) != 2 {
		t.Fatalf("expected 2 messages, got %d", len(got2))
	}
	if len(got2[0]) > maxSyslogLineSize {
		t.Fatalf("bounded line exceeded cap: %d > %d", len(got2[0]), maxSyslogLineSize)
	}
	if got2[1] != "next-line" {
		t.Fatalf("expected second line after truncation, got %q", got2[1])
	}

	// 3) 非法的数字开头按行回退，不吞掉后续行
	var got3 []string
	_ = readSyslogStream(bufio.NewReader(strings.NewReader("123abc hello\nsecond line\n")), func(b []byte) {
		got3 = append(got3, string(b))
	})
	if len(got3) != 2 || got3[0] != "123abc hello" || got3[1] != "second line" {
		t.Fatalf("unexpected fallback lines: %#v", got3)
	}
}
