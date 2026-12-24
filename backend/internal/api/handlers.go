package api

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/netos-router/netos/internal/releaseversion"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/netos-router/netos/internal/apply"
	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/render"
	"github.com/netos-router/netos/internal/store"
	"github.com/netos-router/netos/internal/subsys/components"
)

var panelActivationStaleAfter = 2 * time.Minute

func generateWireGuardKeypair() (privateKey, publicKey string, err error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(key.Bytes()),
		base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

func wireGuardPublicKey(privateKey string) (string, error) {
	decoded, err := base64.StdEncoding.DecodeString(privateKey)
	if err != nil || len(decoded) != 32 {
		return "", errors.New("некорректный закрытый ключ WireGuard")
	}
	key, err := ecdh.X25519().NewPrivateKey(decoded)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

func (s *Server) handleWireGuardKeypair(w http.ResponseWriter, r *http.Request) {
	var input struct {
		PrivateKey string `json:"private_key"`
		ServerID   string `json:"server_id"`
		ChannelID  string `json:"channel_id"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&input); err != nil {
			writeError(w, http.StatusBadRequest, "некорректный запрос")
			return
		}
	}
	privateKey, publicKey, err := "", "", error(nil)
	responsePrivate := ""
	if input.ChannelID != "" {
		if !may(r, "channels", true) || input.PrivateKey != "" || input.ServerID != "" {
			writeError(w, http.StatusForbidden, "нет доступа к ключу канала")
			return
		}
		if cfg := s.requestConfig(r); cfg != nil {
			for _, channel := range cfg.Channels {
				if channel.ID == input.ChannelID && channel.Type == "wireguard" {
					privateKey, _ = channel.Config["private_key"].(string)
					break
				}
			}
		}
		if privateKey == "" {
			writeError(w, http.StatusNotFound, "ключ WireGuard-канала не найден")
			return
		}
		publicKey, err = wireGuardPublicKey(privateKey)
	} else if input.ServerID != "" {
		if !may(r, "vpn-servers", true) || input.PrivateKey != "" {
			writeError(w, http.StatusForbidden, "доступно только администратору")
			return
		}
		cfg := s.requestConfig(r)
		if cfg != nil {
			for _, server := range cfg.VPNServers {
				if server.ID == input.ServerID {
					switch server.Type {
					case "wireguard":
						privateKey, _ = server.Config["private_key"].(string)
					case "xray":
						if xr, err := server.XrayConfig(); err == nil && xr.Protocol == "wireguard" {
							privateKey = xr.WGPrivateKey
						}
					}
					break
				}
			}
		}
		if privateKey == "" {
			writeError(w, http.StatusNotFound, "ключ WireGuard-сервера не найден")
			return
		}
		publicKey, err = wireGuardPublicKey(privateKey)
	} else if input.PrivateKey == "" {
		privateKey, publicKey, err = generateWireGuardKeypair()
		responsePrivate = privateKey
	} else {
		privateKey = input.PrivateKey
		publicKey, err = wireGuardPublicKey(privateKey)
	}
	if err != nil {
		if input.PrivateKey != "" || input.ServerID != "" || input.ChannelID != "" {
			writeError(w, http.StatusBadRequest, "некорректный закрытый ключ WireGuard")
		} else {
			writeError(w, http.StatusInternalServerError, "не удалось сгенерировать ключи WireGuard")
		}
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{"private_key": responsePrivate, "public_key": publicKey})
}

func xrayPublicKey(privateKey string) (string, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(privateKey, "="))
	if err != nil || len(decoded) != 32 {
		return "", errors.New("некорректный закрытый ключ Reality")
	}
	key, err := ecdh.X25519().NewPrivateKey(decoded)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

func (s *Server) handleXrayKeypair(w http.ResponseWriter, r *http.Request) {
	var input struct {
		PrivateKey string `json:"private_key"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&input); err != nil {
			writeError(w, http.StatusBadRequest, "некорректный запрос")
			return
		}
	}
	privateKey, publicKey := input.PrivateKey, ""
	var err error
	responsePrivate := ""
	if privateKey == "" {
		key, keyErr := ecdh.X25519().GenerateKey(rand.Reader)
		if keyErr != nil {
			err = keyErr
		} else {
			privateKey = base64.RawURLEncoding.EncodeToString(key.Bytes())
			publicKey = base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
			responsePrivate = privateKey
		}
	} else {
		publicKey, err = xrayPublicKey(privateKey)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "не удалось обработать ключи Reality")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{"private_key": responsePrivate, "public_key": publicKey})
}

func (s *Server) handleVPNServerCertificate(w http.ResponseWriter, r *http.Request) {
	if s.Engine == nil {
		writeError(w, http.StatusServiceUnavailable, "конфигурация недоступна")
		return
	}
	cfg := s.Engine.Current()
	if cfg == nil {
		writeError(w, http.StatusNotFound, "конфигурация недоступна")
		return
	}
	for _, server := range cfg.VPNServers {
		if server.ID != r.PathValue("id") || !server.Enabled {
			continue
		}
		xrayTLS := false
		if server.Type == "xray" {
			if xr, err := server.XrayConfig(); err == nil {
				xrayTLS = xr.Protocol == "vless" || xr.Protocol == "trojan" || xr.Protocol == "hysteria"
			}
		}
		if server.Type != "ocserv" && server.Type != "ikev2" && !xrayTLS {
			continue
		}
		path := filepath.Join(vpnGeneratedDir, fmt.Sprintf("ocserv-srv%d-tls", server.Index), "panel.crt")
		filename := fmt.Sprintf("netos-openconnect-%d.crt", server.Index)
		if server.Type == "ikev2" {
			path = filepath.Join(vpnGeneratedDir, "strongswan", "x509", "server.crt")
			filename = fmt.Sprintf("netos-ikev2-%d-ca.crt", server.Index)
		} else if xrayTLS {
			path = filepath.Join(vpnGeneratedDir, fmt.Sprintf("xray-srv%d-tls", server.Index), "panel.crt")
			filename = fmt.Sprintf("netos-xray-%d.crt", server.Index)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			writeError(w, http.StatusNotFound, "сертификат ещё не выпущен")
			return
		}
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Content-Disposition", "attachment; filename="+filename)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
		return
	}
	writeError(w, http.StatusNotFound, "VPN-сервер не найден")
}

type ctxKey string

const (
	ctxUser ctxKey = "user"
	ctxRole ctxKey = "role"
)

// initialCredentialsPath — файл с данными первого запуска, который пишет
// netosd, а читает установщик. Панель его удаляет: пароль, который уже
// увидели, не должен оставаться на диске открытым текстом.
//
// Переменная, а не константа: проверять уборку надо на временном файле, а не
// на настоящем /var/lib/netos машины, где идёт сборка.
var initialCredentialsPath = "/var/lib/netos/initial-credentials"
var vpnGeneratedDir = "/var/lib/netos/generated"
var panelPortAvailable = func(port int) error {
	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return err
	}
	return listener.Close()
}

// requireAuth проверяет сессию и, для изменяющих запросов, CSRF-токен.
func (s *Server) requireAuth(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(sessionCookie)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "требуется вход")
			return
		}
		username, err := s.Store.SessionUser(cookie.Value)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "сессия истекла")
			return
		}
		user, err := s.Store.UserByName(username)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "пользователь не найден")
			return
		}
		access, err := s.Store.PanelAccess(username)
		if err != nil || !access.Enabled {
			writeError(w, http.StatusUnauthorized, "учётная запись недоступна")
			return
		}
		r = withPanelAccess(r, user.Role, access)
		if user.Role != "admin" && !((user.Role == "viewer" && viewerAllowed(r)) || (user.Role == "limited" && limitedEndpoint(r))) {
			writeError(w, http.StatusForbidden, "недостаточно прав")
			return
		}

		// Cookie отправляется браузером автоматически, поэтому одной её мало:
		// для любого изменяющего запроса требуем заголовок, который чужая
		// страница выставить не сможет.
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			s.csrfMu.RLock()
			want := s.csrfTokens[cookie.Value]
			s.csrfMu.RUnlock()
			if want == "" || r.Header.Get(csrfHeader) != want {
				writeError(w, http.StatusForbidden, "неверный CSRF-токен")
				return
			}
		}

		ctx := context.WithValue(r.Context(), ctxUser, username)
		ctx = context.WithValue(ctx, ctxRole, user.Role)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func viewerAllowed(r *http.Request) bool {
	if r.URL.Path == "/api/logout" || r.URL.Path == "/api/password" || (r.URL.Path == "/api/preferences" && r.Method == http.MethodPut) {
		return true
	}
	if r.Method != http.MethodGet {
		return false
	}
	if strings.HasPrefix(r.URL.Path, "/api/vpn-servers/") && strings.HasSuffix(r.URL.Path, "/certificate") {
		return true
	}
	switch r.URL.Path {
	case "/api/session", "/api/config", "/api/catalog", "/api/status", "/api/ddns/status", "/api/vpn-endpoint", "/api/statistics", "/api/maintenance/status", "/api/clients",
		"/api/interfaces", "/api/leases", "/api/arp", "/api/routes",
		"/api/revisions":
		return true
	default:
		return false
	}
}

func userOf(r *http.Request) string {
	if v, ok := r.Context().Value(ctxUser).(string); ok {
		return v
	}
	return ""
}

func roleOf(r *http.Request) string {
	if v, ok := r.Context().Value(ctxRole).(string); ok {
		return v
	}
	return ""
}

// ---------------------------------------------------------------------------
// Сессии
// ---------------------------------------------------------------------------

func (s *Server) handlePing(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"service": "netos", "ok": true})
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type loginResponse struct {
	ShowHints   bool              `json:"show_hints"`
	Permissions map[string]string `json:"permissions,omitempty"`
	Username    string            `json:"username"`
	Role        string            `json:"role"`
	CSRFToken   string            `json:"csrf_token"`
}

// Самый длинный допустимый запрос входа — логин 64 байта и пароль
// MaxPasswordBytes, где каждый байт экранирован в JSON как \u00XX: около 6,6 КиБ.
const maxLoginBodyBytes = 8 << 10

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if wait, blocked := s.loginBlocked(ip); blocked {
		writeError(w, http.StatusTooManyRequests,
			"слишком много неудачных попыток, повторите через %d секунд", int(wait.Seconds()))
		return
	}
	// Тело читается до занятия места проверки: медленно передаваемый запрос
	// иначе держал бы место до ReadTimeout, и двух таких соединений хватало,
	// чтобы закрыть вход всем. Малый предел тела сохраняет прежнюю границу
	// памяти на неавторизованные запросы, которую раньше давали те же места.
	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBodyBytes)
	var req loginRequest
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "некорректный запрос")
		return
	}
	if len(req.Username) == 0 || len(req.Username) > 64 || len(req.Password) == 0 || len(req.Password) > MaxPasswordBytes {
		s.recordLoginFailure(ip)
		writeError(w, http.StatusUnauthorized, "неверное имя пользователя или пароль")
		return
	}

	if s.loginSlots == nil {
		s.loginSlots = make(chan struct{}, maxConcurrentLogins)
	}
	select {
	case s.loginSlots <- struct{}{}:
		defer func() { <-s.loginSlots }()
	default:
		writeError(w, http.StatusTooManyRequests, "сервер занят проверкой учётных данных, повторите попытку")
		return
	}

	user, err := s.Store.UserByName(req.Username)
	// Проверку хэша выполняем даже для несуществующего пользователя, иначе по
	// времени ответа можно выяснить, какие имена существуют.
	valid := false
	if err == nil {
		valid = VerifyPassword(req.Password, user.PasswordHash)
		access, accessErr := s.Store.PanelAccess(req.Username)
		valid = valid && accessErr == nil && access.Enabled
	} else {
		_ = VerifyPassword(req.Password, "$argon2id$v=19$m=65536,t=2,p=2$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	}

	if !valid {
		s.recordLoginFailure(ip)
		_ = s.Store.Audit(store.AuditEntry{
			User: req.Username, Action: "login", SourceIP: ip, Success: false,
			Detail: "неверные учётные данные",
		})
		writeError(w, http.StatusUnauthorized, "неверное имя пользователя или пароль")
		return
	}

	s.clearLoginFailures(ip)

	token, err := GenerateToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "не удалось создать сессию")
		return
	}
	csrf, err := GenerateToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "не удалось создать сессию")
		return
	}
	evicted, err := s.Store.CreateLoginSession(token, user.Username, user.PasswordHash, ip, sessionTTL)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			_ = s.Store.Audit(store.AuditEntry{
				User: user.Username, Action: "login", SourceIP: ip, Success: false,
				Detail: "пароль изменён во время входа",
			})
			writeError(w, http.StatusUnauthorized, "неверное имя пользователя или пароль")
			return
		}
		if store.IsStorageFull(err) {
			writeError(w, http.StatusInsufficientStorage, "недостаточно места на диске для сохранения сессии; освободите место и повторите вход")
			return
		}
		writeError(w, http.StatusInternalServerError, "не удалось сохранить сессию")
		return
	}

	s.csrfMu.Lock()
	for _, staleToken := range evicted {
		delete(s.csrfTokens, staleToken)
	}
	s.csrfTokens[token] = csrf
	s.csrfMu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionTTL.Seconds()),
	})

	_ = s.Store.TouchLogin(user.Username)
	// Пароль первого запуска уже дошёл до того, кто им воспользовался, —
	// держать его на диске открытым текстом больше незачем. Обязательной
	// смены пароля нет, поэтому уборка привязана ко входу, а не к ней.
	_ = os.Remove(initialCredentialsPath)
	_ = s.Store.Audit(store.AuditEntry{User: user.Username, Action: "login", SourceIP: ip, Success: true})

	writeJSON(w, http.StatusOK, loginResponse{
		ShowHints:   user.ShowHints,
		Permissions: s.userPermissions(user.Username),
		Username:    user.Username,
		Role:        user.Role,
		CSRFToken:   csrf,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookie); err == nil {
		if err := s.Store.DeleteSession(cookie.Value); err != nil {
			writeError(w, http.StatusInternalServerError, "не удалось завершить сессию, вы всё ещё в системе; повторите попытку")
			return
		}
		s.csrfMu.Lock()
		delete(s.csrfTokens, cookie.Value)
		s.csrfMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	user, err := s.Store.UserByName(userOf(r))
	if err != nil {
		writeError(w, http.StatusUnauthorized, "пользователь не найден")
		return
	}
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "сессия не найдена")
		return
	}
	s.csrfMu.Lock()
	csrf := s.csrfTokens[cookie.Value]
	if csrf == "" {
		csrf, err = GenerateToken()
		if err == nil {
			s.csrfTokens[cookie.Value] = csrf
		}
	}
	s.csrfMu.Unlock()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "не удалось обновить защиту сессии")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"username":    user.Username,
		"permissions": s.userPermissions(user.Username),
		"role":        user.Role,
		"csrf_token":  csrf,
		"last_login":  user.LastLogin,
		"show_hints":  user.ShowHints,
	})
}

type changePasswordRequest struct {
	Current string `json:"current"`
	New     string `json:"new"`
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var req changePasswordRequest
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "некорректный запрос")
		return
	}
	if len(req.New) < MinPasswordBytes || len(req.New) > MaxPasswordBytes {
		writeError(w, http.StatusBadRequest, "пароль должен содержать от %d до %d байт", MinPasswordBytes, MaxPasswordBytes)
		return
	}

	if len(req.Current) > MaxPasswordBytes {
		writeError(w, http.StatusForbidden, "текущий пароль указан неверно")
		return
	}
	if !s.passwordMu.TryLock() {
		writeError(w, http.StatusTooManyRequests, "сервер уже меняет пароль, повторите попытку")
		return
	}
	defer s.passwordMu.Unlock()

	username := userOf(r)
	user, err := s.Store.UserByName(username)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "пользователь не найден")
		return
	}
	if !VerifyPassword(req.Current, user.PasswordHash) {
		writeError(w, http.StatusForbidden, "текущий пароль указан неверно")
		return
	}

	hash, err := HashPassword(req.New)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "не удалось обработать пароль")
		return
	}
	revoked, err := s.Store.UpdatePasswordAndDeleteSessions(username, user.PasswordHash, hash)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusConflict, "пароль уже изменён другим действием; войдите заново")
			return
		}
		writeError(w, http.StatusInternalServerError, "не удалось сохранить пароль")
		return
	}
	s.csrfMu.Lock()
	for _, token := range revoked {
		delete(s.csrfTokens, token)
	}
	s.csrfMu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
	// Пароль сменён — файл с данными первого запуска больше не нужен и не
	// должен лежать на диске.
	_ = os.Remove(initialCredentialsPath)

	_ = s.Store.Audit(store.AuditEntry{
		User: username, Action: "password_change", SourceIP: clientIP(r), Success: true,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---------------------------------------------------------------------------
// Ограничение попыток входа
// ---------------------------------------------------------------------------

func (s *Server) loginBlocked(ip string) (time.Duration, bool) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	f, ok := s.loginFails[ip]
	now := time.Now()
	if !ok {
		return 0, false
	}
	if now.Sub(f.last) > loginFailureTTL {
		delete(s.loginFails, ip)
		return 0, false
	}
	if now.After(f.until) {
		return 0, false
	}
	return time.Until(f.until), true
}

// recordLoginFailure наращивает паузу после каждой неудачи: пять попыток
// проходят свободно, дальше задержка растёт до минуты.
func (s *Server) recordLoginFailure(ip string) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	now := time.Now()
	f, ok := s.loginFails[ip]
	if !ok || now.Sub(f.last) > loginFailureTTL {
		if !ok && len(s.loginFails) >= maxLoginSources {
			s.evictOldestLoginFailure()
		}
		f = &failCounter{}
		s.loginFails[ip] = f
	}
	f.last = now
	f.count++
	if f.count > 5 {
		delay := time.Duration(f.count-5) * 10 * time.Second
		if delay > time.Minute {
			delay = time.Minute
		}
		f.until = now.Add(delay)
	}
}

func (s *Server) evictOldestLoginFailure() {
	var oldestIP string
	var oldest time.Time
	for ip, counter := range s.loginFails {
		if oldestIP == "" || counter.last.Before(oldest) {
			oldestIP = ip
			oldest = counter.last
		}
	}
	if oldestIP != "" {
		delete(s.loginFails, oldestIP)
	}
}

func (s *Server) pruneLoginFailures(now time.Time) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	for ip, counter := range s.loginFails {
		if now.Sub(counter.last) > loginFailureTTL {
			delete(s.loginFails, ip)
		}
	}
}

func (s *Server) clearLoginFailures(ip string) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	delete(s.loginFails, ip)
}

// ---------------------------------------------------------------------------
// Конфигурация
// ---------------------------------------------------------------------------

// currentDraft возвращает редактируемую конфигурацию: черновик, если он есть,
// иначе копию применённой.
func (s *Server) draftSnapshot() (*config.Config, bool, uint64) {
	s.draftMu.RLock()
	defer s.draftMu.RUnlock()
	if s.draft != nil {
		return s.draft, true, s.draftVersion
	}
	return s.Engine.Current(), false, s.draftVersion
}

func (s *Server) currentDraft() *config.Config {
	cfg, _, _ := s.draftSnapshot()
	return cfg
}

type configResponse struct {
	BaseClientMACs   []string             `json:"base_client_macs,omitempty"`
	BaseReservations []config.Reservation `json:"base_reservations,omitempty"`
	Config           *config.Config       `json:"config"`
	Dirty            bool                 `json:"dirty"`
	Problems         []config.Problem     `json:"problems"`
	PendingRevision  int64                `json:"pending_revision,string,omitempty"`
	Pending          bool                 `json:"pending_confirmation"`
	Deadline         *time.Time           `json:"confirm_deadline,omitempty"`
	// Rollback заполняется, если последнее применение было откачено. Панель
	// обязана показать это явно: иначе администратор увидит вернувшиеся
	// старые настройки и не поймёт, почему его изменения исчезли.
	Rollback     *apply.RollbackInfo `json:"rollback,omitempty"`
	DraftVersion uint64              `json:"draft_version"`
}

func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	if usesPrivateDraft(r) {
		s.handlePrivateConfig(w, r)
		return
	}
	cfg, dirty, version := s.draftSnapshot()
	if cfg == nil {
		writeError(w, http.StatusServiceUnavailable, "конфигурация ещё не загружена")
		return
	}

	revision, deadline := s.Engine.PendingRevision()
	visibleCfg, err := redactAdminConfig(cfg)
	if roleOf(r) != "admin" {
		visibleCfg, err = redactConfig(cfg)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "не удалось скрыть секреты: %v", err)
		return
	}
	resp := configResponse{
		Config:       visibleCfg,
		Dirty:        dirty,
		Problems:     cfg.Validate().Problems,
		Pending:      !deadline.IsZero(),
		Rollback:     s.Engine.LastRollback(),
		DraftVersion: version,
	}
	if resp.Pending {
		resp.PendingRevision = revision
		resp.Deadline = &deadline
	}
	writeJSON(w, http.StatusOK, resp)
}

func redactConfig(cfg *config.Config) (*config.Config, error) {
	if cfg == nil {
		return nil, nil
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	var out config.Config
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	for i := range out.WANs {
		out.WANs[i].Password = ""
	}
	for i := range out.WiFi {
		for j := range out.WiFi[i].SSIDs {
			out.WiFi[i].SSIDs[j].Password = ""
		}
	}
	for i := range out.Channels {
		redactSecretValues(out.Channels[i].Config)
	}
	for i := range out.VPNServers {
		redactSecretValues(out.VPNServers[i].Config)
		for j := range out.VPNServers[i].Peers {
			for key := range out.VPNServers[i].Peers[j].Credentials {
				out.VPNServers[i].Peers[j].Credentials[key] = ""
			}
		}
	}
	out.Socks.Password = ""
	out.DDNS.Token = ""
	out.DDNS.Password = ""
	for i := range out.Samba.Users {
		out.Samba.Users[i].Password = ""
	}
	return &out, nil
}

func redactSecretValues(values map[string]any) {
	redactSecretValuesAt(values, "")
}

func redactSecretValuesAt(values map[string]any, path string) {
	for key, value := range values {
		if secretConfigField(path, key) {
			values[key] = ""
			continue
		}
		switch nested := value.(type) {
		case map[string]any:
			redactSecretValuesAt(nested, configChildPath(path, key))
		case []any:
			for _, item := range nested {
				if object, ok := item.(map[string]any); ok {
					redactSecretValuesAt(object, configChildPath(path, key))
				}
			}
		}
	}
}

func (s *Server) handleDDNSStatus(w http.ResponseWriter, _ *http.Request) {
	if s.DDNS == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return
	}
	writeJSON(w, http.StatusOK, s.DDNS.Status())
}

func (s *Server) handleStatistics(w http.ResponseWriter, r *http.Request) {
	if s.Traffic == nil {
		writeJSON(w, http.StatusOK, map[string]any{"points": []any{}})
		return
	}
	from, to, err := statisticsRange(r)
	if err != nil {
		writeError(w, 400, "%v", err)
		return
	}
	var names []string
	for _, name := range strings.Split(r.URL.Query().Get("interfaces"), ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if !config.ValidInterfaceName(name) {
			writeError(w, http.StatusBadRequest, "некорректное имя интерфейса %q", name)
			return
		}
		names = append(names, name)
	}
	points := s.Traffic.Window(from, to, names, 600)
	writeJSON(w, http.StatusOK, map[string]any{"points": points, "interval_seconds": int(s.Traffic.Interval.Seconds())})
}

func (s *Server) handleMaintenanceStatus(w http.ResponseWriter, r *http.Request) {
	if s.Maintenance == nil {
		writeJSON(w, http.StatusOK, map[string]any{"state": "unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, s.Maintenance.Status(r.Context()))
}

func (s *Server) handleBackups(w http.ResponseWriter, _ *http.Request) {
	if s.Maintenance == nil {
		writeError(w, http.StatusServiceUnavailable, "обслуживание недоступно")
		return
	}
	backups, err := s.Maintenance.Backups()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "%v", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"backups": backups})
}

func (s *Server) handleBackupDownload(w http.ResponseWriter, r *http.Request) {
	if s.Maintenance == nil {
		writeError(w, http.StatusServiceUnavailable, "обслуживание недоступно")
		return
	}
	name := r.PathValue("name")
	file, err := s.Maintenance.OpenBackup(name)
	if err != nil {
		var pathErr *os.PathError
		if errors.As(err, &pathErr) && !errors.Is(err, os.ErrNotExist) {
			writeError(w, http.StatusInternalServerError, "чтение резервной копии: %v", err)
			return
		}
		writeError(w, http.StatusNotFound, "резервная копия не найдена")
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "%v", err)
		return
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	w.Header().Set("Content-Type", "application/gzip")
	http.ServeContent(w, r, name, info.ModTime(), file)
}

func (s *Server) handleCreateBackup(w http.ResponseWriter, r *http.Request) {
	s.scheduleMaintenance(w, r, "backup", "", "backup")
}

func (s *Server) handleDeleteBackup(w http.ResponseWriter, r *http.Request) {
	if s.Maintenance == nil {
		writeError(w, http.StatusServiceUnavailable, "обслуживание недоступно")
		return
	}
	name := r.PathValue("name")
	if err := s.Maintenance.DeleteBackup(name); err != nil {
		var pathErr *os.PathError
		if errors.As(err, &pathErr) && !errors.Is(err, os.ErrNotExist) {
			writeError(w, http.StatusInternalServerError, "удаление резервной копии: %v", err)
			return
		}
		writeError(w, http.StatusNotFound, "резервная копия не найдена")
		return
	}
	_ = s.Store.Audit(store.AuditEntry{User: userOf(r), Action: "backup-delete", Target: name, Success: true})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleMaintenanceRestore(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Name    string `json:"name"`
		Confirm string `json:"confirm"`
	}
	if err := readJSON(r, &input); err != nil || input.Confirm != "RESTORE" {
		writeError(w, http.StatusBadRequest, "для восстановления требуется подтверждение RESTORE")
		return
	}
	s.scheduleMaintenance(w, r, "restore", input.Name, "restore")
}

// devVersion matches the builds for which Updates.tsx offers a release.
var devVersion = regexp.MustCompile(`^dev(?:-[0-9a-f]{7})?$`)

func (s *Server) handleMaintenanceUpdate(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Backup  bool   `json:"backup"`
		Version string `json:"version"`
		Confirm string `json:"confirm"`
	}
	if err := readJSON(r, &input); err != nil || input.Confirm != "UPDATE" {
		writeError(w, http.StatusBadRequest, "для обновления требуется подтверждение UPDATE")
		return
	}
	if cmp, known := releaseversion.Compare(input.Version, s.Version); known && cmp < 0 {
		writeError(w, http.StatusConflict, "установка старой версии доступна только после удаления netOS")
		return
	}
	var flags []string
	if input.Backup {
		flags = append(flags, "--backup")
	}
	// The panel offers a release to a dev build, and the CLI has nothing to
	// compare it with. The confirmed choice is the consent --force asks for.
	if _, stable := releaseversion.Compare(input.Version, input.Version); stable && devVersion.MatchString(s.Version) {
		flags = append(flags, "--force")
	}
	s.scheduleMaintenance(w, r, "update", input.Version, "update", flags...)
}

func (s *Server) handleMaintenancePanel(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Panel   config.Panel `json:"panel"`
		Confirm string       `json:"confirm"`
	}
	if err := readJSON(r, &input); err != nil || input.Confirm != "RESTART" {
		writeError(w, http.StatusBadRequest, "для смены адреса панели требуется подтверждение RESTART")
		return
	}
	if s.Maintenance == nil || s.Store == nil || s.Engine == nil {
		writeError(w, http.StatusServiceUnavailable, "обслуживание панели недоступно")
		return
	}
	if pending, _ := s.Engine.Pending(); pending {
		writeError(w, http.StatusConflict, "сначала подтвердите или откатите предыдущее применение")
		return
	}

	s.draftMu.Lock()
	// Личные черновики живут только в памяти, а смена панели перезапускает netosd.
	own := s.privateDrafts[userOf(r)]
	if s.draft != nil || (own != nil && own.Config != nil) || s.draftApplying {
		s.draftMu.Unlock()
		writeError(w, http.StatusConflict, "сначала примените или отмените текущий черновик")
		return
	}
	s.draftApplying = true
	s.draftMu.Unlock()
	releaseLock := true
	defer func() {
		if releaseLock {
			s.draftMu.Lock()
			s.draftApplying = false
			s.draftMu.Unlock()
		}
	}()

	current := s.Engine.Current()
	if current == nil {
		writeError(w, http.StatusServiceUnavailable, "конфигурация недоступна")
		return
	}
	encoded, err := json.Marshal(current)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "не удалось скопировать конфигурацию панели: %v", err)
		return
	}
	var next config.Config
	if err := json.Unmarshal(encoded, &next); err != nil {
		writeError(w, http.StatusInternalServerError, "не удалось скопировать конфигурацию панели: %v", err)
		return
	}
	next.System.Panel = input.Panel
	for i := range next.Firewall.Rules {
		if next.Firewall.Rules[i].ID == config.RulePanel {
			next.Firewall.Rules[i].DstPort = config.PanelPorts(input.Panel.Port)
		}
	}
	// ACME HTTP-01 must be reachable before the replacement daemon starts:
	// startup applies this prepared revision, then requests the certificate.
	// Normalization also removes the temporary system rule when TLS mode changes
	// back to custom or self-signed.
	next.EnsureSystemRules()
	if result := next.Validate(); result.HasErrors() {
		writeJSON(w, http.StatusUnprocessableEntity, errorResponse{
			Error: "параметры панели содержат ошибки", Problems: result.Problems,
		})
		return
	}
	if input.Panel.TLS.Mode == "custom" {
		if _, err := customTLSFingerprint(input.Panel.TLS.CertFile, input.Panel.TLS.KeyFile); err != nil {
			writeError(w, http.StatusUnprocessableEntity, "сертификат и ключ не образуют рабочую TLS-пару: %v", err)
			return
		}
	}
	if input.Panel.TLS.Mode == "acme" && current.System.Panel.TLS.Mode != "acme" && current.System.Panel.Port != 80 && (s.Certificates == nil || !s.Certificates.HTTPActive()) {
		if err := panelPortAvailable(80); err != nil {
			writeError(w, http.StatusConflict, "порт 80 для проверки домена ACME уже занят: %v", err)
			return
		}
	}
	if input.Panel.Port != current.System.Panel.Port {
		// The old daemon releases its own redirect listener during replacement.
		ownHTTP := input.Panel.Port == 80 && ((s.Certificates != nil && s.Certificates.HTTPActive()) || s.challengeServer != nil)
		if err := panelPortAvailable(input.Panel.Port); err != nil && !ownHTTP {
			writeError(w, http.StatusConflict, "порт %d уже занят: %v", input.Panel.Port, err)
			return
		}
	}

	previous, err := s.Store.ActiveRevision()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "не удалось определить активную ревизию: %v", err)
		return
	}
	targetID, err := s.Store.CreateRevision(&next, userOf(r), "смена адреса/TLS веб-панели")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "не удалось сохранить ревизию панели: %v", err)
		return
	}
	if err := s.Store.SetRevisionState(targetID, store.StateApplying); err != nil {
		_ = s.Store.SetRevisionState(targetID, store.StateRolledBack)
		writeError(w, http.StatusInternalServerError, "не удалось подготовить ревизию панели: %v", err)
		return
	}
	if err := s.Maintenance.SchedulePanelActivation(r.Context(), targetID, previous.ID); err != nil {
		_ = s.Store.SetRevisionState(targetID, store.StateRolledBack)
		_ = s.Store.Audit(store.AuditEntry{User: userOf(r), Action: "panel-restart", Target: strconv.FormatInt(targetID, 10), Detail: err.Error(), Success: false})
		writeError(w, http.StatusConflict, "%v", err)
		return
	}
	_ = s.Store.Audit(store.AuditEntry{User: userOf(r), Action: "panel-restart", Target: strconv.FormatInt(targetID, 10), Detail: "перезапуск запланирован с автоматическим откатом", Success: true})
	releaseLock = false
	if panelActivationStaleAfter > 0 {
		go func() {
			// If systemd-run itself was accepted but never executed, the old daemon
			// remains alive. Do not leave configuration editing locked forever.
			time.Sleep(panelActivationStaleAfter)
			rev, err := s.Store.Revision(targetID)
			if err == nil && rev.State == store.StateApplying {
				_ = s.Store.SetRevisionState(targetID, store.StateRolledBack)
				s.draftMu.Lock()
				s.draftApplying = false
				s.draftMu.Unlock()
			}
		}()
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"scheduled": true, "revision": targetID, "port": input.Panel.Port,
	})
}

func (s *Server) scheduleMaintenance(w http.ResponseWriter, r *http.Request, operation, argument, action string, flags ...string) {
	if s.Maintenance == nil {
		writeError(w, http.StatusServiceUnavailable, "обслуживание недоступно")
		return
	}
	// Обслуживание останавливает netosd. Пока идёт применение конфигурации,
	// это разрывает транзакцию посреди изменений: пакеты успевают удалиться,
	// сеть — перестроиться наполовину, а новый процесс поднимается на прежней
	// ревизии и переустанавливает всё обратно. Отказ здесь дешевле.
	s.draftMu.Lock()
	defer s.draftMu.Unlock()
	if s.draftApplying {
		writeError(w, http.StatusConflict, "идёт применение конфигурации: дождитесь его окончания")
		return
	}
	if s.Engine != nil {
		if pending, _ := s.Engine.Pending(); pending {
			writeError(w, http.StatusConflict, "сначала подтвердите или откатите предыдущее применение")
			return
		}
	}
	if err := s.Maintenance.Schedule(r.Context(), operation, argument, flags...); err != nil {
		_ = s.Store.Audit(store.AuditEntry{User: userOf(r), Action: action, Target: argument, Detail: err.Error(), Success: false})
		writeError(w, http.StatusConflict, "%v", err)
		return
	}
	_ = s.Store.Audit(store.AuditEntry{User: userOf(r), Action: action, Target: argument, Detail: "операция запланирована", Success: true})
	writeJSON(w, http.StatusAccepted, map[string]any{"scheduled": true})
}

// handleSaveConfig сохраняет черновик. Применение — отдельным действием:
// администратор должен видеть план до того, как что-то изменится.
func (s *Server) handleSaveConfig(w http.ResponseWriter, r *http.Request) {
	if usesPrivateDraft(r) {
		s.handlePrivateConfig(w, r)
		return
	}
	var cfg config.Config
	if err := readJSON(r, &cfg); err != nil {
		writeError(w, http.StatusBadRequest, "некорректная конфигурация: %v", err)
		return
	}
	cfg.Normalize()
	var previous *config.Config
	if s.Engine != nil {
		previous, _, _ = s.draftSnapshot()
		mergeRedactedSecrets(&cfg, previous)
	}

	result := cfg.Validate()
	s.checkComponentSelection(r.Context(), previous, &cfg, result)
	if result.HasErrors() {
		writeJSON(w, http.StatusUnprocessableEntity, errorResponse{
			Error:    "конфигурация содержит ошибки",
			Problems: result.Problems,
		})
		return
	}

	expected, ok := draftPrecondition(w, r)
	if !ok {
		return
	}
	if pending, _ := s.Engine.Pending(); pending {
		writeError(w, http.StatusConflict, "нельзя менять черновик до подтверждения или отката")
		return
	}
	s.draftMu.Lock()
	if s.draftApplying {
		s.draftMu.Unlock()
		writeError(w, http.StatusConflict, "черновик сейчас применяется")
		return
	}
	if expected != s.draftVersion {
		s.draftMu.Unlock()
		writeError(w, http.StatusConflict, "черновик уже изменён в другой вкладке; обновите страницу")
		return
	}
	// Черновик, совпавший с применённой конфигурацией, черновиком быть
	// перестаёт. Иначе администратор, изменивший значение и вернувший его
	// обратно, до конца сеанса видит полосу «есть несохранённые изменения» и
	// кнопку «Применить», которой нечего применять.
	dirty := !sameConfig(&cfg, s.Engine.Current())
	if dirty {
		s.draft = &cfg
	} else {
		s.draft = nil
	}
	s.draftVersion++
	version := s.draftVersion
	s.draftMu.Unlock()

	visible, err := redactAdminConfig(&cfg)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "не удалось скрыть секреты: %v", err)
		return
	}
	writeJSON(w, http.StatusOK, configResponse{
		Config:       visible,
		Dirty:        dirty,
		Problems:     result.Problems,
		DraftVersion: version,
	})
}

// sameConfig сравнивает содержимое с общей нормализацией пустых списков.
func sameConfig(a, b *config.Config) bool {
	if a == b {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	left, err := json.Marshal(comparisonValue(reflect.ValueOf(a)).Interface())
	if err != nil {
		return false
	}
	right, err := json.Marshal(comparisonValue(reflect.ValueOf(b)).Interface())
	if err != nil {
		return false
	}
	return bytes.Equal(left, right)
}

func (s *Server) handleDiscard(w http.ResponseWriter, r *http.Request) {
	if usesPrivateDraft(r) {
		s.handlePrivateConfig(w, r)
		return
	}
	expected, ok := draftPrecondition(w, r)
	if !ok {
		return
	}
	s.draftMu.Lock()
	if s.draftApplying {
		s.draftMu.Unlock()
		writeError(w, http.StatusConflict, "черновик сейчас применяется")
		return
	}
	if expected != s.draftVersion {
		s.draftMu.Unlock()
		writeError(w, http.StatusConflict, "черновик уже изменён в другой вкладке; обновите страницу")
		return
	}
	s.draft = nil
	s.draftVersion++
	version := s.draftVersion
	s.draftMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "draft_version": version})
}

func (s *Server) handleValidate(w http.ResponseWriter, r *http.Request) {
	if usesPrivateDraft(r) {
		s.handlePrivateConfig(w, r)
		return
	}
	var cfg config.Config
	if err := readJSON(r, &cfg); err != nil {
		writeError(w, http.StatusBadRequest, "некорректная конфигурация")
		return
	}
	cfg.Normalize()
	var previous *config.Config
	if s.Engine != nil {
		previous, _, _ = s.draftSnapshot()
		mergeRedactedSecrets(&cfg, previous)
	}
	result := cfg.Validate()
	s.checkComponentSelection(r.Context(), previous, &cfg, result)
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) checkComponentSelection(ctx context.Context, previous, next *config.Config, result *config.ValidationResult) {
	if s.Components == nil || previous == nil || !next.HasComponent("amneziawg") || previous.HasComponent("amneziawg") || result.HasErrors() {
		return
	}
	if reason := s.Components.AmneziaInstallProblem(ctx); reason != "" {
		result.Problems = append(result.Problems, config.Problem{Path: "components", Severity: "error", Message: reason})
	}
}

func (s *Server) handlePlan(w http.ResponseWriter, r *http.Request) {
	if usesPrivateDraft(r) {
		s.handlePrivateConfig(w, r)
		return
	}
	cfg, _, version := s.draftSnapshot()
	if cfg == nil {
		writeError(w, http.StatusServiceUnavailable, "конфигурация недоступна")
		return
	}
	// Preview is a control-plane request, not an unbounded diagnostic job. Live
	// probes below the planner inherit this budget and stop when the client has
	// already left instead of accumulating behind CPU saturation.
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	old := s.Engine.Current()
	actions, err := s.Engine.PlanFromContext(managementContext(ctx, r), old, cfg)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			writeError(w, http.StatusServiceUnavailable, "построение плана превысило лимит 15 секунд; повторите после снижения нагрузки")
			return
		}
		writeError(w, http.StatusInternalServerError, "не удалось построить план: %v", err)
		return
	}
	response, err := describePlan(r, old, cfg, actions, version)
	if err != nil {
		writeError(w, 500, "не удалось описать изменения")
		return
	}
	writeJSON(w, http.StatusOK, response)
}

type applyRequest struct {
	Comment      string `json:"comment"`
	DraftVersion uint64 `json:"draft_version"`
}

func (s *Server) handleApply(w http.ResponseWriter, r *http.Request) {
	if !s.configOpMu.TryLock() {
		writeError(w, 409, "операция применения уже выполняется")
		return
	}
	defer s.configOpMu.Unlock()
	var req applyRequest
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "некорректный запрос: %v", err)
		return
	}
	s.draftMu.Lock()
	if s.draftApplying {
		s.draftMu.Unlock()
		writeError(w, http.StatusConflict, "идёт применение конфигурации: дождитесь его окончания")
		return
	}
	// Scheduling holds the same lock until the maintenance timer exists.
	// Checking it here closes both request orderings before creating a revision.
	if s.Maintenance != nil {
		state := s.Maintenance.Status(r.Context())["state"]
		if state == "active" || state == "activating" {
			s.draftMu.Unlock()
			writeError(w, http.StatusConflict, "операция обслуживания уже выполняется: дождитесь её окончания")
			return
		}
	}
	base := s.Engine.Current()
	version := &s.draftVersion
	cfg := s.draft
	if usesPrivateDraft(r) {
		if roleOf(r) == "limited" {
			currentAccess, err := s.Store.PanelAccess(userOf(r))
			currentUser, userErr := s.Store.UserByName(userOf(r))
			if err != nil || userErr != nil || !currentAccess.Enabled || currentUser.Role != "limited" {
				s.draftMu.Unlock()
				writeError(w, 403, "права доступа изменились; войдите снова")
				return
			}
			r = withPanelAccess(r, currentUser.Role, currentAccess)
		}
		d := s.privateDraftLocked(userOf(r))
		version = &d.Version
		if req.DraftVersion != d.Version {
			s.draftMu.Unlock()
			writeError(w, 409, "версия черновика изменилась; применение не началось, обновите настройки и проверьте изменения")
			return
		}
		if !sameConfig(d.Base, base) {
			s.draftMu.Unlock()
			writeError(w, 409, "применённая конфигурация изменилась; применение не началось, отмените устаревший черновик и повторите изменения")
			return
		}
		if d.Config == nil && roleOf(r) != "admin" {
			s.draftMu.Unlock()
			writeError(w, 409, "нет изменений для применения")
			return
		}
		if roleOf(r) == "limited" {
			// Recheck current permissions against the complete private diff.
			shown, err := scopedConfig(r, d.Config)
			if err != nil {
				s.draftMu.Unlock()
				writeError(w, 500, "не удалось проверить настройки")
				return
			}
			checked, err := mergeScopedConfig(r, d.Base, shown)
			if err != nil || !sameConfig(checked, d.Config) {
				s.draftMu.Unlock()
				writeError(w, 403, "права на изменения изменились; пересоздайте черновик")
				return
			}
		}
		cfg = d.Config
		if cfg == nil {
			cfg = d.Base // Administrators may reapply the active config to repair drift.
		}
	} else {
		if req.DraftVersion != s.draftVersion {
			s.draftMu.Unlock()
			writeError(w, 409, "черновик уже изменён в другой вкладке; обновите страницу")
			return
		}
		if cfg == nil {
			cfg = base
		}
	}
	s.draftApplying = true
	s.draftMu.Unlock()
	defer func() {
		s.draftMu.Lock()
		s.draftApplying = false
		s.draftMu.Unlock()
	}()
	if cfg == nil {
		writeError(w, http.StatusServiceUnavailable, "конфигурация недоступна")
		return
	}
	if err := probeGeneratedSpace(); err != nil {
		writeError(w, http.StatusInsufficientStorage, "недостаточно места для безопасного применения конфигурации: %v", err)
		return
	}

	var selection config.ValidationResult
	s.checkComponentSelection(r.Context(), base, cfg, &selection)
	if selection.HasErrors() {
		writeJSON(w, http.StatusUnprocessableEntity, errorResponse{Error: "компонент недоступен", Problems: selection.Problems})
		return
	}
	username := userOf(r)
	revID, err := s.Store.CreateRevision(cfg, username, req.Comment)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "не удалось сохранить ревизию: %v", err)
		return
	}
	if err := s.Store.SetRevisionState(revID, store.StateApplying); err != nil {
		writeError(w, http.StatusInternalServerError, "не удалось начать применение ревизии: %v", err)
		return
	}

	// Подтверждение требуется всегда, когда есть куда откатываться: именно оно
	// спасает администратора, закрывшего себе доступ правилом файрволла.
	// Изменение сети может оборвать именно тот HTTP-запрос, который его
	// запустил. Системная транзакция обязана дожить до постановки таймера
	// подтверждения или собственного отката независимо от соединения браузера.
	applyCtx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	stale := errors.New("конфигурация изменилась во время отката; обновите настройки")
	check := func() error {
		s.draftMu.Lock()
		defer s.draftMu.Unlock()
		if *version != req.DraftVersion || s.Engine.Current() != base {
			return stale
		}
		s.Engine.ClearRollback()
		return nil
	}
	result, err := s.Engine.ApplyWithCommit(managementContext(applyCtx, r), cfg, revID, true, check, s.Store.MarkActive)
	if errors.Is(err, apply.ErrPendingConfirmation) || errors.Is(err, stale) {
		_ = s.Store.SetRevisionState(revID, store.StateFailed)
		_ = s.Store.Audit(store.AuditEntry{
			User: username, Action: "apply", Target: strconv.FormatInt(revID, 10),
			Detail: err.Error(), SourceIP: clientIP(r), Success: false,
		})
		if errors.Is(err, stale) {
			writeError(w, http.StatusConflict, "%v", err)
		} else {
			writeError(w, http.StatusConflict, "%v: подтвердите или откатите его, конфигурация не менялась", err)
		}
		return
	}
	if err != nil {
		state := store.StateFailed
		if errors.Is(err, apply.ErrRestored) {
			state = store.StateRolledBack
		}
		if stateErr := s.Store.SetRevisionState(revID, state); stateErr != nil {
			err = fmt.Errorf("%w; не удалось записать состояние ревизии: %v", err, stateErr)
		}
		_ = s.Store.Audit(store.AuditEntry{
			User: username, Action: "apply", Target: strconv.FormatInt(revID, 10),
			Detail: err.Error(), SourceIP: clientIP(r), Success: false,
		})
		// Черновик после неудачи остаётся прежним, вместе с тем значением, из-за
		// которого всё и упало. Это правильно — исправлять его администратору,
		// — но без подсказки следующая попытка бьётся в ту же стену.
		writeError(w, http.StatusInternalServerError,
			"применение не удалось: %v. Исправьте черновик или отмените изменения", err)
		return
	}

	s.draftMu.Lock()
	s.pendingOwner = username
	s.draftMu.Unlock()
	if !result.NeedsConfirm {
		s.draftMu.Lock()
		s.draft = nil
		s.draftVersion++
		s.clearPrivateDraftLocked(username)
		s.pendingOwner = ""
		s.draftMu.Unlock()
	}

	_ = s.Store.Audit(store.AuditEntry{
		User: username, Action: "apply", Target: strconv.FormatInt(revID, 10),
		Detail: req.Comment, SourceIP: clientIP(r), Success: true,
	})
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) tryBeginDraftOperation() bool {
	s.draftMu.Lock()
	defer s.draftMu.Unlock()
	if s.draftApplying {
		return false
	}
	s.draftApplying = true
	return true
}

// configOpMu serializes this check with every API and control-socket Apply.
// The asynchronous timer can only remove the selected pending transaction.
func (s *Server) matchesPendingRevision(w http.ResponseWriter, r *http.Request, required bool) bool {
	values := r.Header.Values("If-Match")
	if len(values) == 0 {
		if required {
			writeError(w, http.StatusPreconditionRequired, "укажите номер ожидающей ревизии в If-Match")
			return false
		}
		return true
	}
	revision, deadline := s.Engine.PendingRevision()
	expected := strconv.FormatInt(revision, 10)
	if !deadline.IsZero() && len(values) == 1 && (values[0] == expected || values[0] == strconv.Quote(expected)) {
		return true
	}
	writeError(w, http.StatusConflict, "ожидающая подтверждения ревизия изменилась; обновите настройки")
	return false
}

func (s *Server) handleConfirm(w http.ResponseWriter, r *http.Request) {
	s.confirmPending(w, r, true)
}

func (s *Server) confirmPending(w http.ResponseWriter, r *http.Request, requireRevision bool) {
	if !s.configOpMu.TryLock() {
		writeError(w, 409, "операция применения уже выполняется")
		return
	}
	defer s.configOpMu.Unlock()
	if !s.tryBeginDraftOperation() {
		writeError(w, http.StatusConflict, "операция конфигурации уже выполняется")
		return
	}
	defer func() { s.draftMu.Lock(); s.draftApplying = false; s.draftMu.Unlock() }()
	if !s.ownsPending(r) {
		writeError(w, 403, "нет права подтверждать чужое применение")
		return
	}
	if !s.matchesPendingRevision(w, r, requireRevision) {
		return
	}
	revision, err := s.Engine.Confirm(s.Store.MarkActive)
	if err != nil {
		writeError(w, http.StatusConflict, "%v", err)
		return
	}

	s.draftMu.Lock()
	s.draft = nil
	s.draftVersion++
	s.clearPrivateDraftLocked(s.pendingOwner)
	s.pendingOwner = ""
	s.draftMu.Unlock()

	_ = s.Store.Audit(store.AuditEntry{
		User: userOf(r), Action: "confirm", Target: strconv.FormatInt(revision, 10),
		SourceIP: clientIP(r), Success: true,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleRollback(w http.ResponseWriter, r *http.Request) {
	if !s.configOpMu.TryLock() {
		writeError(w, 409, "операция применения уже выполняется")
		return
	}
	defer s.configOpMu.Unlock()
	if !s.tryBeginDraftOperation() {
		writeError(w, http.StatusConflict, "операция конфигурации уже выполняется")
		return
	}
	defer func() { s.draftMu.Lock(); s.draftApplying = false; s.draftMu.Unlock() }()
	if !s.ownsPending(r) {
		writeError(w, 403, "нет права подтверждать чужое применение")
		return
	}
	if !s.matchesPendingRevision(w, r, true) {
		return
	}
	// Restoring the previous network can terminate the very HTTP connection
	// that requested the rollback. The system transaction must outlive it.
	rollbackCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := s.Engine.Rollback(rollbackCtx); err != nil {
		writeError(w, http.StatusConflict, "%v", err)
		return
	}
	// New wires the engine callback to do this for both manual and timeout
	// rollbacks. Keep the handler idempotently safe for tests and embedders that
	// replace Engine after constructing Server.
	s.discardDraft()
	_ = s.Store.Audit(store.AuditEntry{
		User: userOf(r), Action: "rollback", SourceIP: clientIP(r), Success: true,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---------------------------------------------------------------------------
// Ревизии
// ---------------------------------------------------------------------------

func (s *Server) handleRevisions(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	revisions, err := s.Store.ListRevisions(limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "не удалось получить историю: %v", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revisions": revisions})
}

func (s *Server) handleRevision(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "некорректный идентификатор")
		return
	}
	rev, err := s.Store.Revision(id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "ревизия не найдена")
			return
		}
		writeError(w, http.StatusInternalServerError, "%v", err)
		return
	}
	rev.Config, err = redactAdminConfig(rev.Config)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "не удалось скрыть секреты: %v", err)
		return
	}
	writeJSON(w, http.StatusOK, rev)
}

// handleRestoreRevision загружает старую ревизию в черновик. Применяет её
// администратор отдельно — так у него остаётся возможность посмотреть план.
func (s *Server) handleRestoreRevision(w http.ResponseWriter, r *http.Request) {
	expected, ok := draftPrecondition(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "некорректный идентификатор")
		return
	}
	rev, err := s.Store.Revision(id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "ревизия не найдена")
			return
		}
		writeError(w, http.StatusInternalServerError, "%v", err)
		return
	}

	s.draftMu.Lock()
	version := s.draftVersion
	var personal *privateDraft
	if usesPrivateDraft(r) {
		personal = s.privateDraftLocked(userOf(r))
		version = personal.Version
	}
	if s.draftApplying || expected != version {
		s.draftMu.Unlock()
		writeError(w, http.StatusConflict, "черновик уже изменён или применяется; обновите страницу")
		return
	}
	// Подтверждение и откат стирают черновик владельца: восстановленная
	// сейчас ревизия пропала бы молча.
	if pending, _ := s.Engine.Pending(); pending {
		s.draftMu.Unlock()
		writeError(w, http.StatusConflict, "нельзя менять черновик до подтверждения или отката")
		return
	}
	if personal != nil {
		personal.Base = s.Engine.Current()
		personal.Config = rev.Config
		personal.Version++
		version = personal.Version
	} else {
		s.draft = rev.Config
		s.draftVersion++
		version = s.draftVersion
	}
	s.draftMu.Unlock()

	visible, err := redactAdminConfig(rev.Config)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "не удалось скрыть секреты: %v", err)
		return
	}
	writeJSON(w, http.StatusOK, configResponse{
		Config:       visible,
		Dirty:        true,
		Problems:     rev.Config.Validate().Problems,
		DraftVersion: version,
	})
}

func draftPrecondition(w http.ResponseWriter, r *http.Request) (uint64, bool) {
	v, status, message := parseDraftPrecondition(r)
	if status != 0 {
		writeError(w, status, "%s", message)
		return 0, false
	}
	return v, true
}

func parseDraftPrecondition(r *http.Request) (uint64, int, string) {
	raw := strings.Trim(r.Header.Get("If-Match"), "\" ")
	if raw == "" {
		return 0, http.StatusPreconditionRequired, "для изменения черновика нужен If-Match"
	}
	v, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0, http.StatusBadRequest, "некорректный If-Match"
	}
	return v, 0, ""
}

// ---------------------------------------------------------------------------
// Наблюдение
// ---------------------------------------------------------------------------

// handleCatalog отдаёт список того, что netOS умеет устанавливать. Панель
// строит по нему раздел компонентов и подсказывает, чего не хватает для
// нужной функции.
func (s *Server) handleCatalog(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Has("installed") {
		ids := strings.Split(r.URL.Query().Get("installed"), ",")
		for _, id := range ids {
			known := false
			for _, info := range config.Catalog {
				if info.ID == id {
					known = true
					break
				}
			}
			if !known {
				writeError(w, http.StatusBadRequest, "неизвестный компонент: %s", id)
				return
			}
		}
		resp := map[string]any{}
		if s.Components != nil {
			resp["installed"] = s.Components.Status(r.Context(), ids...)
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}
	resp := map[string]any{"components": config.Catalog}
	if s.Engine != nil {
		// Что черновик держит установленным без галочки: панель не обещает удаление.
		resp["required"] = components.Dependencies(s.requestConfig(r))
	}
	if s.Components != nil {
		// installed — полностью ли готов компонент (весь payload на диске,
		// закреплённая external-версия актуальна, штатные конфликтующие unit
		// погашены), running — чей демон
		// поднят. Желаемое состояние панель знает из конфигурации, а эти два
		// поля показывают живую машину: установленный компонент может быть
		// никем не выбран и не работать.
		installed, unavailable := s.Components.CatalogStatus(r.Context())
		resp["installed"] = installed
		// Why a component cannot be installed right now (e.g. AmneziaWG with no
		// headers for the running kernel), shown before the user applies.
		resp["unavailable"] = unavailable
		running := s.Components.Running(r.Context())
		if s.QoS != nil && s.Engine != nil {
			running["qos"] = s.QoS.Active(r.Context(), s.Engine.Current())
		}
		resp["running"] = running
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if s.Collector == nil {
		writeError(w, http.StatusServiceUnavailable, "сбор состояния недоступен")
		return
	}
	cfg := s.Engine.Current()
	stats, err := s.Collector.InterfaceStats()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "чтение интерфейсов: %v", err)
		return
	}
	clients, err := s.Collector.Clients(r.Context(), localClientInterfaces(cfg))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "чтение клиентов: %v", err)
		return
	}

	online := 0
	for _, c := range clients {
		if c.Online {
			online++
		}
	}

	pending, deadline := s.Engine.Pending()
	resp := map[string]any{
		"hostname":        "",
		"version":         s.Version,
		"uptime_seconds":  uptimeSeconds(),
		"interfaces":      stats,
		"clients_total":   len(clients),
		"clients_online":  online,
		"conntrack_count": s.Collector.ConntrackCount(),
		"pending_confirm": pending,
	}
	resp["os_id"], resp["os_name"] = osRelease()
	if r.URL.Query().Get("overview") == "1" && may(r, "dashboard", false) {
		resp["client_summary"] = s.dashboardClients(r.Context(), cfg, len(clients), online)
		resp["resources"] = s.dashboardMetrics.read("/proc", "/sys")
		resp["services"], resp["services_available"] = s.dashboardServiceStatus(r.Context())
	}
	if cfg != nil {
		resp["hostname"] = cfg.System.Hostname
		resp["wans"], resp["channels"] = s.liveLinks(r.Context(), cfg, stats)
		if s.NetworkConflicts != nil {
			resp["network_conflicts"] = s.networkConflictsSnapshot(r.Context(), cfg)
		}
		// Здесь и ниже — применённая конфигурация, а не черновик: карточка
		// «Службы» описывает то, что работает сейчас. Пока она строилась из
		// редактируемого дерева, выключенный, но не применённый DHCP выглядел
		// уже выключенным, хотя сервер продолжал раздавать адреса.
		resp["ipv6_mode"] = cfg.IPv6.Mode
		resp["dns_provider"] = cfg.DNS.Provider
		resp["dns_enabled"] = cfg.DNS.Enabled
		resp["dhcp_provider"] = cfg.DHCP.Provider
		resp["dhcp_enabled"] = cfg.DHCP.Enabled
		resp["firewall_enabled"] = cfg.Firewall.Enabled
	}
	if pending {
		resp["confirm_deadline"] = deadline
	}
	if rb := s.Engine.LastRollback(); rb != nil {
		resp["rollback"] = rb
	}
	if roleOf(r) == "limited" {
		delete(resp, "rollback")
		if !s.ownsPending(r) {
			resp["pending_confirm"] = false
			delete(resp, "confirm_deadline")
		}
		if !anySection(r, false, "dashboard", "map", "clients") {
			delete(resp, "clients_total")
			delete(resp, "clients_online")
			delete(resp, "conntrack_count")
		}
		if !anySection(r, false, "dashboard", "map", "network", "channels", "firewall", "routing", "traffic", "wifi") {
			delete(resp, "interfaces")
		}
		if !anySection(r, false, "dashboard", "map", "network", "channels") {
			delete(resp, "wans")
			delete(resp, "channels")
		}
		if !may(r, "network", false) {
			delete(resp, "network_conflicts")
		}
		if !anySection(r, false, "dashboard", "services") {
			for _, key := range []string{"dns_provider", "dns_enabled", "dhcp_provider", "dhcp_enabled"} {
				delete(resp, key)
			}
		}
		if !anySection(r, false, "dashboard", "firewall") {
			delete(resp, "firewall_enabled")
		}
		if !anySection(r, false, "dashboard", "network") {
			delete(resp, "ipv6_mode")
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleClients(w http.ResponseWriter, r *http.Request) {
	if s.Collector == nil {
		writeError(w, http.StatusServiceUnavailable, "сбор состояния недоступен")
		return
	}
	cfg := s.Engine.Current()
	clients, leases, err := s.Collector.ClientsWithLeases(r.Context(), localClientInterfaces(cfg))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "%v", err)
		return
	}

	response := map[string]any{"clients": clients}
	if r.URL.Query().Get("leases") == "1" {
		response["leases"] = leases
	}

	// Дополняем наблюдаемые устройства тем, что администратор о них задал:
	// именем, каналом, блокировкой.
	if cfg != nil {
		known := map[string]config.Client{}
		for _, c := range cfg.Clients {
			known[c.MAC] = c
		}
		type enriched struct {
			MAC       string `json:"mac"`
			IP        string `json:"ip"`
			Hostname  string `json:"hostname"`
			Interface string `json:"interface"`
			Online    bool   `json:"online"`
			Source    string `json:"source"`
			Name      string `json:"name,omitempty"`
			Channel   string `json:"channel,omitempty"`
			Blocked   bool   `json:"blocked"`
		}
		out := make([]enriched, 0, len(clients))
		for _, c := range clients {
			e := enriched{
				MAC: c.MAC, IP: c.IP, Hostname: c.Hostname,
				Interface: c.Interface, Online: c.Online, Source: c.Source,
			}
			if k, ok := known[c.MAC]; ok {
				e.Name = k.Name
				e.Channel = k.Channel
				e.Blocked = k.Blocked
			}
			out = append(out, e)
		}
		response["clients"] = out
		writeJSON(w, http.StatusOK, response)
		return
	}
	writeJSON(w, http.StatusOK, response)
}

func localClientInterfaces(cfg *config.Config) map[string]bool {
	out := map[string]bool{}
	if cfg == nil {
		return out
	}
	wanted := map[string]bool{}
	for _, network := range cfg.Networks {
		if network.Enabled {
			wanted[network.Interface] = true
		}
	}
	for _, iface := range cfg.Interfaces {
		if len(wanted) == 0 {
			break
		}
		if wanted[iface.ID] {
			// InterfaceName uses the first match, even if its name is empty.
			delete(wanted, iface.ID)
			if iface.Name != "" {
				out[iface.Name] = true
			}
		}
	}
	return out
}

func (s *Server) handleInterfaces(w http.ResponseWriter, r *http.Request) {
	if s.Collector == nil {
		writeError(w, http.StatusServiceUnavailable, "сбор состояния недоступен")
		return
	}
	stats, err := s.Collector.InterfaceStats()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "%v", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"interfaces": stats})
}

func (s *Server) handleLeases(w http.ResponseWriter, r *http.Request) {
	if s.Collector == nil {
		writeError(w, http.StatusServiceUnavailable, "сбор состояния недоступен")
		return
	}
	leases, err := s.Collector.Leases()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "%v", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"leases": leases})
}

func (s *Server) handleARP(w http.ResponseWriter, r *http.Request) {
	if s.Collector == nil {
		writeError(w, http.StatusServiceUnavailable, "сбор состояния недоступен")
		return
	}
	entries, err := s.Collector.ARP(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "%v", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"arp": entries})
}

func (s *Server) handleRoutes(w http.ResponseWriter, r *http.Request) {
	if s.Collector == nil {
		writeError(w, http.StatusServiceUnavailable, "сбор состояния недоступен")
		return
	}
	table := r.URL.Query().Get("table")
	routes, err := s.Collector.Routes(r.Context(), table)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "%v", err)
		return
	}
	rules, err := s.Collector.Rules(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "чтение policy rules: %v", err)
		return
	}
	parsed, err := s.Collector.ParsedRoutes(r.Context(), table)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "разбор маршрутов: %v", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"routes": routes, "rules": rules, "parsed": parsed,
	})
}

// handleRender показывает, во что превращается конфигурация. Администратору
// важно видеть настоящие правила, а не верить на слово, что форма их составила
// правильно.
func (s *Server) handleRender(w http.ResponseWriter, r *http.Request) {
	cfg := s.requestConfig(r)
	if cfg == nil {
		writeError(w, http.StatusServiceUnavailable, "конфигурация недоступна")
		return
	}

	kind := r.PathValue("kind")
	if _, ok := render.ByID(kind); !ok {
		writeError(w, http.StatusNotFound, "неизвестный артефакт")
		return
	}
	cfg, err := diagnosticConfig(cfg)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "не удалось подготовить диагностику")
		return
	}
	content, err := render.Render(kind, cfg)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "%v", err)
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(content))
}

// handleRenderList перечисляет артефакты, которые при текущей конфигурации
// действительно лежат на машине.
//
// Список приходит с сервера, а не зашит в панели: демоны выбирает
// администратор, и диагностика обязана показывать конфигурацию того, который
// работает. Зашитый список показывал dnsmasq даже там, где выбраны unbound и
// ISC DHCP, а самих unbound и ISC не показывал вовсе.
func (s *Server) handleRenderList(w http.ResponseWriter, r *http.Request) {
	cfg := s.requestConfig(r)
	if cfg == nil {
		writeError(w, http.StatusServiceUnavailable, "конфигурация недоступна")
		return
	}
	type item struct {
		ID    string `json:"id"`
		Title string `json:"title"`
	}
	items := []item{}
	for _, a := range render.Active(cfg) {
		items = append(items, item{ID: a.ID, Title: a.Title})
	}
	writeJSON(w, http.StatusOK, map[string]any{"artifacts": items})
}

// uptimeSeconds читает время работы машины.
func uptimeSeconds() int64 {
	data, err := os.ReadFile(procUptimePath)
	if err != nil {
		return 0
	}
	var up float64
	if _, err := fmt.Sscanf(string(data), "%f", &up); err != nil {
		return 0
	}
	return int64(up)
}

var procUptimePath = "/proc/uptime"

// osRelease возвращает ID и PRETTY_NAME из os-release: по ним Сводка
// показывает, на чём стоит роутер. Нечитаемый файл — не ошибка статуса.
func osRelease() (id, name string) {
	data, err := os.ReadFile(osReleasePath)
	if err != nil {
		return "", ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		value = strings.Trim(value, `"'`)
		switch key {
		case "ID":
			id = value
		case "PRETTY_NAME":
			name = value
		}
	}
	return id, name
}

var osReleasePath = "/etc/os-release"
