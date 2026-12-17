package main

// Тесты шифрования дискового кэша TURN-кредов (envelope v2, AES-256-GCM):
// plaintext-креды не должны попадать в файл, зашифрованный кэш читается
// только с data-ключом, legacy plaintext-кэш остаётся читаемым.

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func credsTestKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, credsCacheKeyBytes)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return key
}

func setCredsTestKey(t *testing.T) []byte {
	t.Helper()
	key := credsTestKey(t)
	if err := setCredsCacheKey(hex.EncodeToString(key)); err != nil {
		t.Fatalf("setCredsCacheKey: %v", err)
	}
	return key
}

// Сохранение с ключом пишет envelope v2: plaintext-кредов в файле нет,
// чтение с ключом возвращает те же наборы.
func TestSaveRemoteCredsCacheAEADEnvelopeHidesPlaintext(t *testing.T) {
	defer setCredsCacheKey("")
	setCredsTestKey(t)

	dir := t.TempDir()
	cachePath := filepath.Join(dir, "sub", "creds_cache.json")
	now := time.Now()
	expSec := now.Add(4 * time.Hour).Unix()
	payload := remoteCredsPayload{Hashes: map[string]remoteCredsEntry{
		"CodeSecret_1": {User: "u1", Pass: "p1", URLs: []string{"turn:1.2.3.4:19302"}, Exp: expSec},
	}}
	if err := saveRemoteCredsCache(cachePath, payload, now); err != nil {
		t.Fatalf("saveRemoteCredsCache: %v", err)
	}
	raw, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	text := string(raw)
	if strings.Contains(text, "CodeSecret_1") || strings.Contains(text, "turn:1.2.3.4") {
		t.Fatalf("plaintext creds leaked into cache file: %s", text)
	}
	if !strings.Contains(text, `"aead"`) || !strings.Contains(text, `"version":2`) {
		t.Fatalf("expected encrypted envelope v2, got: %s", text)
	}

	codes, n, minExp, _, err := loadRemoteCredsCache(cachePath, now)
	if err != nil {
		t.Fatalf("loadRemoteCredsCache: %v", err)
	}
	if n != 1 || len(codes) != 1 || codes[0] != "CodeSecret_1" {
		t.Fatalf("unexpected load result: codes=%v n=%d", codes, n)
	}
	if minExp != expSec {
		t.Fatalf("minExp=%d want %d", minExp, expSec)
	}
}

// Зашифрованный файл без ключа — явная ошибка, а не «пустой кэш».
func TestLoadRemoteCredsCacheAEADRequiresKey(t *testing.T) {
	defer setCredsCacheKey("")
	setCredsTestKey(t)

	dir := t.TempDir()
	cachePath := filepath.Join(dir, "creds_cache.json")
	now := time.Now()
	expSec := now.Add(2 * time.Hour).Unix()
	if err := saveRemoteCredsCache(cachePath, remoteCredsPayload{Hashes: map[string]remoteCredsEntry{
		"Code_1": {User: "u", Pass: "p", URLs: []string{"turn:1.2.3.4:19302"}, Exp: expSec},
	}}, now); err != nil {
		t.Fatalf("save: %v", err)
	}

	setCredsCacheKey("")
	_, _, _, _, err := loadRemoteCredsCache(cachePath, now)
	if err == nil {
		t.Fatalf("expected error for encrypted cache without key")
	}
	if !strings.Contains(err.Error(), "-vk-creds-cache-key") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// С установленным ключом plaintext legacy-кэш v1 по-прежнему читается
// (миграция: при следующем сохранении он будет перешифрован).
func TestLoadRemoteCredsCacheLegacyPlaintextWithKey(t *testing.T) {
	defer setCredsCacheKey("")
	setCredsTestKey(t)

	dir := t.TempDir()
	cachePath := filepath.Join(dir, "creds_cache.json")
	now := time.Now()
	expSec := now.Add(2 * time.Hour).Unix()
	legacy := fmt.Sprintf(
		`{"version":1,"saved_at":%d,"hashes":{"CodeOld_9":{"u":"u","p":"p","urls":["turn:1.2.3.4:19302"],"exp":%d}}}`,
		now.Unix(), expSec,
	)
	if err := os.WriteFile(cachePath, []byte(legacy), 0o600); err != nil {
		t.Fatalf("write legacy: %v", err)
	}

	codes, n, _, _, err := loadRemoteCredsCache(cachePath, now)
	if err != nil {
		t.Fatalf("loadRemoteCredsCache: %v", err)
	}
	if n != 1 || len(codes) != 1 || codes[0] != "CodeOld_9" {
		t.Fatalf("legacy cache not readable with key: codes=%v n=%d err=%v", codes, n, err)
	}
}

// Валидация флага -vk-creds-cache-key: hex, ровно 32 байта.
func TestSetCredsCacheKeyValidation(t *testing.T) {
	defer setCredsCacheKey("")
	if err := setCredsCacheKey("zz-not-hex"); err == nil {
		t.Fatalf("expected hex decode error")
	}
	if err := setCredsCacheKey(strings.Repeat("ab", 31)); err == nil {
		t.Fatalf("expected length error for short key")
	}
	if err := setCredsCacheKey(strings.Repeat("ab", 32) + "c"); err == nil {
		t.Fatalf("expected length error for long key")
	}
	if err := setCredsCacheKey(strings.Repeat("ab", 32)); err != nil {
		t.Fatalf("valid key rejected: %v", err)
	}
	if len(credsCacheAEADKey) != credsCacheKeyBytes {
		t.Fatalf("key not set")
	}
	if err := setCredsCacheKey(""); err != nil || credsCacheAEADKey != nil {
		t.Fatalf("empty key must reset to nil")
	}
}
