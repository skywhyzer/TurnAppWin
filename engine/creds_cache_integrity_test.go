package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// P2-3: запись кэша атомарна (tmp+Sync+rename) и не оставляет битых .tmp.
func TestSaveRemoteCredsCacheAtomicNoTmpLeftovers(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "sub", "creds_cache.json")
	now := time.Now()
	code := "AtomicCode_1234567890"

	payload := remoteCredsPayload{Hashes: map[string]remoteCredsEntry{
		code: {
			User: "1796420000:1",
			Pass: "pass",
			URLs: []string{"turn:90.156.236.100:19302"},
			Exp:  now.Add(4 * time.Hour).Unix(),
		},
	}}
	for i := 0; i < 3; i++ {
		if err := saveRemoteCredsCache(cachePath, payload, now); err != nil {
			t.Fatalf("saveRemoteCredsCache #%d: %v", i, err)
		}
	}

	matches, err := filepath.Glob(filepath.Join(dir, "sub", ".creds_cache_*.tmp"))
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	if len(matches) != 0 {
		t.Fatalf("после атомарной записи остались временные файлы: %v", matches)
	}
	if _, err := os.Stat(cachePath); err != nil {
		t.Fatalf("итоговый файл кэша отсутствует: %v", err)
	}
	if _, _, _, _, err := loadRemoteCredsCache(cachePath, now); err != nil {
		t.Fatalf("записанный кэш не читается: %v", err)
	}
}

// P2-3: кэш чужой (будущей) версии формата не должен разбираться как свой.
func TestLoadRemoteCredsCacheRejectsUnsupportedVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "creds.json")
	raw := `{"version":99,"saved_at":1,"hashes":{"Code_1":{"u":"1:2","p":"x","urls":["turn:1.1.1.1:3478"],"exp":` +
		"9999999999" + `}}}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	_, _, _, _, err := loadRemoteCredsCache(path, time.Now())
	if err == nil || !strings.Contains(err.Error(), "version") {
		t.Fatalf("ожидалась ошибка версии кэша, получено: %v", err)
	}

	// Кэш без поля version (version=0) тоже не считаем своим.
	noVersion := `{"saved_at":1,"hashes":{}}`
	if err := os.WriteFile(path, []byte(noVersion), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, _, _, _, err := loadRemoteCredsCache(path, time.Now()); err == nil {
		t.Fatal("кэш без версии должен отвергаться")
	}
}
