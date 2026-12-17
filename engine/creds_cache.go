package main

// Дисковый кэш TURN-кредов подписки (cred-minter) для мгновенного офлайн-старта
// при белых списках / ТСПУ, когда хост минтера временно недоступен.
//
// В файл попадают только сами TURN-наборы (u/p/urls/exp по коду звонка) и
// метка saved_at — без bearer-токенов, ключей подписчика и URL с query.
//
// Шифрование (envelope v2): при заданном -vk-creds-cache-key (hex AES-256,
// data-ключ из AndroidKeyStore-обёртки приложения) содержимое хранится
// зашифрованным AES-256-GCM ({"version":2,"saved_at":…,"aead":"v1:iv:ct"});
// plaintext-креды не попадают на диск. Формат v1 (plaintext) по-прежнему
// читается — legacy-кэши перешифровываются при первом сохранении.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	credsCacheVersion        = 1
	credsCacheMinRemaining   = 2 * time.Minute
	credsCacheBgRefreshDelay = 8 * time.Second
	credsCacheMaxBytes       = 1 << 20

	// credsCacheEnvelopeVersion — версия шифрованной обёртки файла кэша.
	credsCacheEnvelopeVersion = 2
	// credsAEADPrefix — формат AEAD-шифротекста "v1:<b64iv>:<b64ct||tag>"
	// (совпадает с Kotlin SecureStringStore / WdttCredsCache.encryptAead).
	credsAEADPrefix = "v1:"
	// credsCacheKeyBytes — размер data-ключа шифрования кэша (AES-256).
	credsCacheKeyBytes = 32
)

type credsCacheFile struct {
	Version int                         `json:"version"`
	SavedAt int64                       `json:"saved_at"`
	Hashes  map[string]remoteCredsEntry `json:"hashes"`
}

// credsCacheEnvelope — шифрованная обёртка: сами креды лежат в AEAD.
type credsCacheEnvelope struct {
	Version int    `json:"version"`
	SavedAt int64  `json:"saved_at"`
	AEAD    string `json:"aead"`
}

// credsCacheAEADKey — AES-256 data-ключ (32 байта) шифрования дискового кэша
// TURN-кредов; устанавливается один раз из main() по флагу -vk-creds-cache-key.
// nil = кэш хранится plaintext (формат v1, legacy-совместимость и тесты).
var credsCacheAEADKey []byte

// setCredsCacheKey задаёт hex-ключ AES-256 шифрования кэша; пустая строка сбрасывает.
func setCredsCacheKey(hexKey string) error {
	raw := strings.TrimSpace(hexKey)
	if raw == "" {
		credsCacheAEADKey = nil
		return nil
	}
	key, err := hex.DecodeString(raw)
	if err != nil {
		return err
	}
	if len(key) != credsCacheKeyBytes {
		return fmt.Errorf("expected %d hex chars (32 bytes), got %d chars", credsCacheKeyBytes*2, len(raw))
	}
	credsCacheAEADKey = key
	return nil
}

// encryptCredsAEAD шифрует plaintext AES-256-GCM в "v1:<b64iv>:<b64ct||tag>".
func encryptCredsAEAD(key, plaintext []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	iv := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nil, iv, plaintext, nil)
	return credsAEADPrefix + base64.StdEncoding.EncodeToString(iv) + ":" +
		base64.StdEncoding.EncodeToString(sealed), nil
}

// decryptCredsAEAD расшифровывает "v1:<b64iv>:<b64ct||tag>".
func decryptCredsAEAD(key []byte, encoded string) ([]byte, error) {
	encoded = strings.TrimSpace(encoded)
	if !strings.HasPrefix(encoded, credsAEADPrefix) {
		return nil, fmt.Errorf("bad aead prefix")
	}
	parts := strings.SplitN(strings.TrimPrefix(encoded, credsAEADPrefix), ":", 2)
	if len(parts) != 2 {
		return nil, fmt.Errorf("bad aead format")
	}
	iv, err := base64.StdEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, err
	}
	ct, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(iv) != gcm.NonceSize() {
		return nil, fmt.Errorf("bad iv length %d", len(iv))
	}
	return gcm.Open(nil, iv, ct, nil)
}

// credsCachePayloadBytes сериализует содержимое кэша: при заданном ключе —
// шифрованный envelope v2, иначе — plaintext JSON v1 (legacy).
func credsCachePayloadBytes(filtered map[string]remoteCredsEntry, nowUnix int64) ([]byte, error) {
	inner, err := json.Marshal(credsCacheFile{
		Version: credsCacheVersion,
		SavedAt: nowUnix,
		Hashes:  filtered,
	})
	if err != nil {
		return nil, err
	}
	if len(credsCacheAEADKey) == 0 {
		return inner, nil
	}
	aead, err := encryptCredsAEAD(credsCacheAEADKey, inner)
	if err != nil {
		return nil, err
	}
	return json.Marshal(credsCacheEnvelope{
		Version: credsCacheEnvelopeVersion,
		SavedAt: nowUnix,
		AEAD:    aead,
	})
}

// loadRemoteCredsCache читает дисковый кэш кредов, отбрасывает просроченные
// (или истекающие менее чем через credsCacheMinRemaining) наборы и инжектирует
// пригодные в память. Отсутствие файла ошибкой не считается.
func loadRemoteCredsCache(path string, now time.Time) (codes []string, injected int, minExp int64, savedAt int64, err error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, 0, 0, 0, nil
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, 0, 0, 0, nil
		}
		return nil, 0, 0, 0, err
	}
	defer func() { _ = f.Close() }()

	raw, err := io.ReadAll(io.LimitReader(f, credsCacheMaxBytes))
	if err != nil {
		return nil, 0, 0, 0, err
	}
	// Шифрованный envelope v2 либо plaintext v1 (legacy).
	var env credsCacheEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, 0, 0, 0, err
	}
	var cacheData []byte
	if strings.TrimSpace(env.AEAD) != "" {
		if env.Version != credsCacheEnvelopeVersion {
			return nil, 0, 0, env.SavedAt, fmt.Errorf(
				"creds cache: unsupported envelope version %d (want %d)",
				env.Version, credsCacheEnvelopeVersion,
			)
		}
		if len(credsCacheAEADKey) == 0 {
			return nil, 0, 0, env.SavedAt, fmt.Errorf("creds cache: file is encrypted, but -vk-creds-cache-key is not set")
		}
		cacheData, err = decryptCredsAEAD(credsCacheAEADKey, env.AEAD)
		if err != nil {
			return nil, 0, 0, env.SavedAt, fmt.Errorf("creds cache: %v", err)
		}
	} else {
		cacheData = raw
	}
	var cache credsCacheFile
	if err := json.Unmarshal(cacheData, &cache); err != nil {
		return nil, 0, 0, env.SavedAt, err
	}
	// Версия формата: чужой/будущий кэш не разбираем как свой — иначе можно
	// принять за креды структуру с другим смыслом полей.
	if cache.Version != credsCacheVersion {
		return nil, 0, 0, cache.SavedAt, fmt.Errorf("creds cache: unsupported version %d (want %d)", cache.Version, credsCacheVersion)
	}
	if len(cache.Hashes) == 0 {
		return nil, 0, 0, cache.SavedAt, nil
	}

	minExpUnix := now.Add(credsCacheMinRemaining).Unix()
	usable := make(map[string]remoteCredsEntry, len(cache.Hashes))
	for rawCode, entry := range cache.Hashes {
		code := normalizeVKJoinHash(rawCode)
		if code == "" || entry.User == "" || entry.Pass == "" || len(entry.URLs) == 0 {
			continue
		}
		if entry.Exp <= minExpUnix {
			continue
		}
		usable[code] = entry
	}
	if len(usable) == 0 {
		return nil, 0, 0, cache.SavedAt, nil
	}
	codes, injected, minExp = applyRemoteCredsWithExpiry(remoteCredsPayload{Hashes: usable})
	return codes, injected, minExp, cache.SavedAt, nil
}

// saveRemoteCredsCache атомарно сохраняет пригодные непросроченные TURN-наборы
// на диск с правами 0600. Пустой или полностью просроченный payload существующий
// валидный кэш не перезатирает.
func saveRemoteCredsCache(path string, payload remoteCredsPayload, now time.Time) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	nowUnix := now.Unix()
	filtered := make(map[string]remoteCredsEntry, len(payload.Hashes))
	for rawCode, entry := range payload.Hashes {
		code := normalizeVKJoinHash(rawCode)
		if code == "" || entry.User == "" || entry.Pass == "" || len(entry.URLs) == 0 {
			continue
		}
		if entry.Exp <= nowUnix {
			continue
		}
		filtered[code] = entry
	}
	if len(filtered) == 0 {
		return nil
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := credsCachePayloadBytes(filtered, nowUnix)
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp(dir, ".creds_cache_*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		// На Windows Chmod(0600) не работает так же, как в POSIX — не падаем на этом.
		_ = err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	// Sync до Close/Rename: иначе при os.Exit/питании на диске может остаться
	// недописанный файл, а Rename уже подменит старый валидный кэш.
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// formatCredsStateFromCache собирает маркер загрузки кредов из локального кэша.
// Пятое поле "|cache" обратно совместимо с парсерами, проверяющими 4+ полей.
func formatCredsStateFromCache(sets int, expUnix, savedAtUnix int64) string {
	return fmt.Sprintf("%s|cache", formatCredsState(true, sets, expUnix, savedAtUnix, ""))
}

// emitCredsStateFromCache печатает CREDS_STATE|ok|...|cache в stdout.
func emitCredsStateFromCache(sets int, expUnix, savedAtUnix int64) {
	fmt.Printf("%s\n", formatCredsStateFromCache(sets, expUnix, savedAtUnix))
}
