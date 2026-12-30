package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// 配置里的敏感项（AI API Key、写入 Token、直连访问密码、SMTP 密码、告警推送目标）在磁盘上加密保存。
// 主密钥为应用数据目录下的 secret.key（32 字节随机、权限 0600），加密算法 AES-256-GCM。
// 旧版明文值在加载时兼容读取，下次保存自动写成 enc:v1:... 密文；secret.key 丢失则这些项会解密失败并需重新填写。

const (
	secretEncPrefix = "enc:v1:"
	secretKeyFile   = "secret.key"
)

var secretAAD = []byte("fnlogs-config-secret-v1")

var (
	secretKeyMu  sync.Mutex
	secretKeyVal []byte
	secretKeyDir string
)

// resetSecretKeyCache 清除内存缓存的主密钥（供测试切换数据目录时使用）。
func resetSecretKeyCache() {
	secretKeyMu.Lock()
	secretKeyVal = nil
	secretKeyDir = ""
	secretKeyMu.Unlock()
}

func masterSecretKey() ([]byte, error) {
	secretKeyMu.Lock()
	defer secretKeyMu.Unlock()

	if len(secretKeyVal) == 32 && secretKeyDir == varDir {
		return secretKeyVal, nil
	}

	p := filepath.Join(varDir, secretKeyFile)
	b, err := os.ReadFile(p)
	if err == nil {
		k, err2 := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		if err2 != nil || len(k) != 32 {
			// 绝不静默覆盖已有但损坏的 secret.key，否则历史密文会永久不可恢复
			return nil, fmt.Errorf("secret.key 格式损坏（路径 %s），请检查或手动备份后重建", p)
		}
		secretKeyVal = k
		secretKeyDir = varDir
		return secretKeyVal, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("读取 secret.key 失败: %w", err)
	}

	k := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, k); err != nil {
		return nil, fmt.Errorf("生成主密钥失败: %w", err)
	}
	if err := os.MkdirAll(varDir, 0o750); err != nil {
		return nil, fmt.Errorf("创建密钥目录失败: %w", err)
	}
	tmp, err := os.CreateTemp(varDir, "secret.key.*.tmp")
	if err != nil {
		return nil, fmt.Errorf("创建临时密钥文件失败: %w", err)
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("设置密钥权限失败: %w", err)
	}
	if _, err := tmp.WriteString(base64.StdEncoding.EncodeToString(k) + "\n"); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("写入主密钥失败: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("同步主密钥失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("关闭主密钥文件失败: %w", err)
	}
	if err := os.Rename(tmpPath, p); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("落盘主密钥失败: %w", err)
	}
	secretKeyVal = k
	secretKeyDir = varDir
	return secretKeyVal, nil
}

func encryptSecret(plain string) (string, error) {
	if plain == "" || strings.HasPrefix(plain, secretEncPrefix) {
		return plain, nil
	}
	k, err := masterSecretKey()
	if err != nil {
		return "", fmt.Errorf("读取 secret.key 失败: %w", err)
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return "", fmt.Errorf("初始化加密失败: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("初始化 GCM 失败: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("生成随机数失败: %w", err)
	}
	ct := gcm.Seal(nonce, nonce, []byte(plain), secretAAD)
	return secretEncPrefix + base64.StdEncoding.EncodeToString(ct), nil
}

func decryptSecret(stored string) string {
	if stored == "" || !strings.HasPrefix(stored, secretEncPrefix) {
		return stored // 旧版明文，原样使用
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, secretEncPrefix))
	if err != nil {
		log.Printf("配置密钥格式不对，已忽略")
		return ""
	}
	k, err := masterSecretKey()
	if err != nil {
		log.Printf("读取 secret.key 失败，无法解密配置密钥: %v", err)
		return ""
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return ""
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return ""
	}
	ns := gcm.NonceSize()
	if len(raw) < ns {
		return ""
	}
	pt, err := gcm.Open(nil, raw[:ns], raw[ns:], secretAAD)
	if err != nil {
		log.Printf("解密配置中的密钥失败（secret.key 与配置不匹配？需重新填写该密钥）")
		return ""
	}
	return string(pt)
}

func encryptCfgSecrets(c Config) (Config, error) {
	var err error
	if c.IngestToken, err = encryptSecret(c.IngestToken); err != nil {
		return c, err
	}
	if c.WebPass, err = encryptSecret(c.WebPass); err != nil {
		return c, err
	}
	if c.SMTPPass, err = encryptSecret(c.SMTPPass); err != nil {
		return c, err
	}
	if c.AIAPIKey, err = encryptSecret(c.AIAPIKey); err != nil {
		return c, err
	}
	return c, nil
}

func decryptCfgSecrets(c *Config) {
	c.IngestToken = decryptSecret(c.IngestToken)
	c.WebPass = decryptSecret(c.WebPass)
	c.SMTPPass = decryptSecret(c.SMTPPass)
	c.AIAPIKey = decryptSecret(c.AIAPIKey)
}
