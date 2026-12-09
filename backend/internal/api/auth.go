package api

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"runtime/debug"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

// Параметры Argon2id. Подобраны так, чтобы проверка пароля занимала заметное
// время даже на слабом процессоре роутера, но не мешала входу.
const (
	argonTime                  = 2
	argonMemory                = 64 * 1024 // 64 МБ
	argonThreads               = 2
	argonKeyLen                = 32
	saltLen                    = 16
	MaxPasswordBytes           = 1024
	maxArgonMemory             = 128 * 1024
	maxGeneratedPasswordLength = 4096

	sessionTTL    = 12 * time.Hour
	sessionCookie = "netos_session"
	csrfHeader    = "X-NetOS-CSRF"
)

// MinPasswordBytes — единый минимум пароля панели: смена своего пароля,
// пользователи панели и сброс через CLI.
const MinPasswordBytes = 12

// argonKey возвращает ОС память Argon2id сразу. Каждое вычисление занимает
// 64 МБ, и без этого после двух входов netosd держал 170–220 МБ ещё минуты:
// сборщик мусора не торопится отдавать освободившиеся страницы.
func argonKey(password, salt []byte, timeCost, memory uint32, threads uint8, keyLen uint32) []byte {
	key := argon2.IDKey(password, salt, timeCost, memory, threads, keyLen)
	debug.FreeOSMemory()
	return key
}

// HashPassword возвращает строку вида
// $argon2id$v=19$m=65536,t=2,p=2$<соль>$<хэш>, самодостаточную для проверки:
// параметры хранятся вместе с хэшем, поэтому их можно менять без миграции.
func HashPassword(password string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argonKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash)), nil
}

// VerifyPassword сравнивает пароль с сохранённым хэшем за постоянное время.
func VerifyPassword(password, encoded string) bool {
	if len(password) > MaxPasswordBytes {
		return false
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false
	}

	var memory uint32
	var timeCost uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &timeCost, &threads); err != nil {
		return false
	}
	// The parameters are stored in the database. Treat a restored or corrupted
	// database as untrusted: otherwise one login could request gigabytes of RAM.
	if memory < 8*1024 || memory > maxArgonMemory || timeCost < 1 || timeCost > 10 || threads < 1 || threads > 16 {
		return false
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 || len(salt) > 64 {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) < 16 || len(want) > 64 {
		return false
	}

	// len(want) is proven to be in [16, 64] immediately above, so narrowing to
	// uint32 cannot overflow. Keep the check next to the conversion.
	keyLen := uint32(len(want)) // #nosec G115 -- bounded to 16..64 above
	got := argonKey([]byte(password), salt, timeCost, memory, threads, keyLen)
	return subtle.ConstantTimeCompare(got, want) == 1
}

// GenerateToken возвращает криптостойкий случайный токен для сессии или CSRF.
func GenerateToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// GeneratePassword создаёт пароль для учётной записи администратора при
// установке. Алфавит без символов, которые легко перепутать при чтении с
// экрана консоли: ноль и O, единица, l и I.
func GeneratePassword(length int) (string, error) {
	if length <= 0 || length > maxGeneratedPasswordLength {
		return "", fmt.Errorf("password length must be between 1 and %d", maxGeneratedPasswordLength)
	}
	const alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	// Bytes from 228 up would favour the first 28 letters; drop them.
	const limit = 256 - 256%len(alphabet)
	b := make([]byte, length)
	out := make([]byte, 0, length)
	for len(out) < length {
		if _, err := rand.Read(b); err != nil {
			return "", err
		}
		for _, v := range b {
			if int(v) < limit && len(out) < length {
				out = append(out, alphabet[int(v)%len(alphabet)])
			}
		}
	}
	return string(out), nil
}
