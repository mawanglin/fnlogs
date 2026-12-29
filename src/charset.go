package main

import (
	"bytes"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"
)

// decodeText 把采集到的原始字节统一转成合法 UTF-8：
//  1. 本身是合法 UTF-8（含纯 ASCII）→ 原样返回；
//  2. 否则按 GB18030（兼容 GBK / GB2312）尝试解码——不少国产网络设备、交换机、
//     Windows 主机发出的中文 syslog / 日志文件是 GBK 编码，直接按 UTF-8 存会变成乱码；
//  3. 仍不合法时再把非法字节替换成 U+FFFD，保证入库、JSON 输出和页面显示都不会出错。
func decodeText(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if bytes.HasPrefix(b, []byte{0xEF, 0xBB, 0xBF}) {
		b = b[3:]
	}
	if utf8.Valid(b) {
		return string(b)
	}
	if out, err := simplifiedchinese.GB18030.NewDecoder().Bytes(b); err == nil && len(out) > 0 && utf8.Valid(out) {
		return string(out)
	}
	return strings.ToValidUTF8(string(b), "\uFFFD")
}

// looksLikeGBK 仅用于文档/测试语义：非合法 UTF-8 且能被 GB18030 解码视为 GBK 系文本。
func looksLikeGBK(b []byte) bool {
	if len(b) == 0 || utf8.Valid(b) {
		return false
	}
	out, err := simplifiedchinese.GB18030.NewDecoder().Bytes(b)
	return err == nil && len(out) > 0 && utf8.Valid(out)
}
