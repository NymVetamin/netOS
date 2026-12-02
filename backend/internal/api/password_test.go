package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/netos-router/netos/internal/store"
)

func TestGeneratePasswordBoundsAndAlphabet(t *testing.T) {
	for _, length := range []int{-1, 0, maxGeneratedPasswordLength + 1} {
		if _, err := GeneratePassword(length); err == nil {
			t.Errorf("GeneratePassword(%d) succeeded", length)
		}
	}
	const alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	first, err := GeneratePassword(64)
	if err != nil {
		t.Fatal(err)
	}
	second, err := GeneratePassword(64)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 64 || strings.Trim(first, alphabet) != "" {
		t.Fatalf("generated password has invalid length or characters: %q", first)
	}
	if first == second {
		t.Fatal("two generated passwords unexpectedly match")
	}
}

// newAuthedServer заводит сервер с одним администратором и живой сессией.
func newAuthedServer(t *testing.T) (*Server, *http.Cookie, string) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "netos.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	hash, err := HashPassword("initial-password-123")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser("admin", hash, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateSession("session-token", "admin", "127.0.0.1", time.Hour); err != nil {
		t.Fatal(err)
	}
	s := &Server{
		Store: st, csrfTokens: map[string]string{"session-token": "csrf-token"},
		loginFails: map[string]*failCounter{}, loginSlots: make(chan struct{}, maxConcurrentLogins),
	}
	return s, &http.Cookie{Name: sessionCookie, Value: "session-token"}, "csrf-token"
}

// Обязательной смены пароля нет: пароль первого запуска и так случайный.
// Раньше до его смены сервер отклонял любой изменяющий запрос, и панель
// молча не работала — вернуться к этому нельзя.
func TestFreshAdminMayChangeConfigRightAway(t *testing.T) {
	s, cookie, csrf := newAuthedServer(t)

	reached := false
	handler := s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodPut, "/api/config", nil)
	req.AddCookie(cookie)
	req.Header.Set(csrfHeader, csrf)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK || !reached {
		t.Fatalf("изменяющий запрос отклонён: код %d, тело %s", w.Code, w.Body.String())
	}
}

// Пароль первого запуска лежит на диске открытым текстом. Уборку раньше делала
// обязательная смена пароля; без неё файл жил бы вечно, поэтому его удаляет
// первый успешный вход.
func TestLoginRemovesInitialCredentials(t *testing.T) {
	s, _, _ := newAuthedServer(t)

	credentials := filepath.Join(t.TempDir(), "initial-credentials")
	if err := os.WriteFile(credentials, []byte("Пароль: initial-password-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := initialCredentialsPath
	initialCredentialsPath = credentials
	t.Cleanup(func() { initialCredentialsPath = old })

	body := `{"username":"admin","password":"initial-password-123"}`
	req := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(body))
	w := httptest.NewRecorder()
	s.handleLogin(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("вход не удался: код %d, тело %s", w.Code, w.Body.String())
	}
	if _, err := os.Stat(credentials); err == nil {
		t.Fatal("пароль остался лежать на диске открытым текстом после входа")
	}
}

// Ответы сервера не должны обещать панели поле, которого больше нет.
func TestLoginResponseHasNoMustChange(t *testing.T) {
	s, _, _ := newAuthedServer(t)

	body := `{"username":"admin","password":"initial-password-123"}`
	req := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(body))
	w := httptest.NewRecorder()
	s.handleLogin(w, req)

	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if _, ok := got["must_change"]; ok {
		t.Fatalf("сервер всё ещё отдаёт must_change: %v", got)
	}
}

func TestPasswordChangeRevokesAllUserSessions(t *testing.T) {
	s, cookie, csrf := newAuthedServer(t)
	if _, err := s.Store.CreateSession("other-session", "admin", "192.0.2.1", time.Hour); err != nil {
		t.Fatal(err)
	}
	s.csrfTokens["other-session"] = "other-csrf"

	body := `{"current":"initial-password-123","new":"new-password-456"}`
	req := httptest.NewRequest(http.MethodPost, "/api/password", strings.NewReader(body))
	req.AddCookie(cookie)
	req.Header.Set(csrfHeader, csrf)
	w := httptest.NewRecorder()
	s.requireAuth(s.handleChangePassword).ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("password change failed: %d %s", w.Code, w.Body.String())
	}
	for _, token := range []string{"session-token", "other-session"} {
		if _, err := s.Store.SessionUser(token); err == nil {
			t.Fatalf("session %q remained valid", token)
		}
		if _, ok := s.csrfTokens[token]; ok {
			t.Fatalf("CSRF state for %q remained in memory", token)
		}
	}
	setCookies := w.Result().Cookies()
	if len(setCookies) == 0 || setCookies[0].Name != sessionCookie || setCookies[0].MaxAge >= 0 {
		t.Fatalf("session cookie was not expired: %#v", setCookies)
	}
}

// Пароль панели задаётся в трёх местах; все обязаны требовать одно и то же и
// честно называть обе границы — прежде слишком длинный пароль отклонялся
// сообщением «не короче 10 символов».
func TestPanelPasswordLimitsAreUniform(t *testing.T) {
	s, cookie, csrf := newAuthedServer(t)
	initializeAPIEngine(t, s)
	h := s.Routes()
	want := fmt.Sprintf("от %d до %d байт", MinPasswordBytes, MaxPasswordBytes)
	for _, password := range []string{strings.Repeat("a", MinPasswordBytes-1), strings.Repeat("a", MaxPasswordBytes+1)} {
		change, _ := json.Marshal(map[string]string{"current": "initial-password-123", "new": password})
		if w := serveAuthed(h, http.MethodPost, "/api/password", change, cookie, csrf); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) {
			t.Fatalf("own password of %d bytes: %d %s", len(password), w.Code, w.Body.String())
		}
		user, _ := json.Marshal(map[string]any{"username": "operator", "role": "limited", "enabled": true, "permissions": map[string]string{}, "password": password})
		if w := serveAuthed(h, http.MethodPost, "/api/panel-users", user, cookie, csrf); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) {
			t.Fatalf("panel user password of %d bytes: %d %s", len(password), w.Code, w.Body.String())
		}
	}
	user, _ := json.Marshal(map[string]any{"username": "operator", "role": "limited", "enabled": true, "permissions": map[string]string{}, "password": strings.Repeat("a", MinPasswordBytes)})
	if w := serveAuthed(h, http.MethodPost, "/api/panel-users", user, cookie, csrf); w.Code != http.StatusOK {
		t.Fatalf("minimal panel user password: %d %s", w.Code, w.Body.String())
	}
	w := serveAuthed(h, http.MethodGet, "/api/panel-users", nil, cookie, "")
	var users []store.PanelUser
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &users) != nil || len(users) != 2 ||
		users[0].Username != "admin" || users[1].Username != "operator" || users[1].Role != "limited" ||
		!users[1].Enabled || users[1].Permissions == nil || len(users[1].Permissions) != 0 {
		t.Fatal("created operator missing or returned with incorrect access")
	}
	change, _ := json.Marshal(map[string]string{"current": "initial-password-123", "new": strings.Repeat("b", MinPasswordBytes)})
	if w := serveAuthed(h, http.MethodPost, "/api/password", change, cookie, csrf); w.Code != http.StatusOK {
		t.Fatalf("minimal own password: %d %s", w.Code, w.Body.String())
	}
}

// v % 57 давал первым 28 символам алфавита вероятность 5/256 вместо 4/256:
// на четверть чаще остальных. Пароль установки должен быть равномерным.
func TestGeneratePasswordIsUniform(t *testing.T) {
	const alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	counts := map[rune]int{}
	for range 250 {
		password, err := GeneratePassword(maxGeneratedPasswordLength)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range password {
			counts[c]++
		}
	}
	var head, tail int
	for i, c := range alphabet {
		if i < 256%len(alphabet) {
			head += counts[c]
		} else {
			tail += counts[c]
		}
	}
	headShare := float64(head) / float64(256%len(alphabet))
	tailShare := float64(tail) / float64(len(alphabet)-256%len(alphabet))
	if ratio := headShare / tailShare; ratio > 1.05 || ratio < 0.95 {
		t.Fatalf("biased alphabet: head/tail frequency ratio %.3f", ratio)
	}
}

// Сброс пароля во время проверки Argon2 не должен оставить сессию по прежнему
// паролю, а смена пароля — затереть результат сброса.
func TestPasswordResetDuringPasswordCheck(t *testing.T) {
	for name, tc := range map[string]struct {
		body string
		want int
		call func(*Server) http.HandlerFunc
	}{
		"login":  {`{"username":"admin","password":"initial-password-123"}`, http.StatusUnauthorized, func(s *Server) http.HandlerFunc { return s.handleLogin }},
		"change": {`{"current":"initial-password-123","new":"new-password-456"}`, http.StatusConflict, func(s *Server) http.HandlerFunc { return s.handleChangePassword }},
	} {
		t.Run(name, func(t *testing.T) {
			raced := 0
			for attempt := 0; attempt < 5 && raced == 0; attempt++ {
				s, _, _ := newAuthedServer(t)
				user, _ := s.Store.UserByName("admin")
				req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tc.body))
				req = req.WithContext(context.WithValue(req.Context(), ctxUser, "admin"))
				w := httptest.NewRecorder()
				done := make(chan struct{})
				go func() { tc.call(s)(w, req); close(done) }()
				time.Sleep(20 * time.Millisecond)
				if _, err := s.Store.ResetPasswordByRoot("admin", user.PasswordHash+"-reset"); err != nil {
					t.Fatal(err)
				}
				<-done
				if tokens, _ := s.Store.SessionTokens(); len(tokens) != 0 {
					t.Fatalf("session survived the reset: code=%d", w.Code)
				}
				if got, _ := s.Store.UserByName("admin"); got.PasswordHash != user.PasswordHash+"-reset" {
					t.Fatalf("reset was overwritten: code=%d", w.Code)
				}
				if w.Code == tc.want {
					raced++
				}
			}
			if raced == 0 {
				t.Skip("reset never landed inside the password check")
			}
		})
	}
}

func TestPasswordChangesRunOneAtATimeWithoutBlockingLogin(t *testing.T) {
	s, _, _ := newAuthedServer(t)
	change := func(current string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/password", strings.NewReader(`{"current":"`+current+`","new":"new-password-456"}`))
		req = req.WithContext(context.WithValue(req.Context(), ctxUser, "admin"))
		w := httptest.NewRecorder()
		s.handleChangePassword(w, req)
		return w.Code
	}
	s.passwordMu.Lock()
	if code := change("initial-password-123"); code != http.StatusTooManyRequests {
		t.Fatalf("parallel change: %d", code)
	}
	w := httptest.NewRecorder()
	s.handleLogin(w, httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(`{"username":"admin","password":"initial-password-123"}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("login during a password change: %d", w.Code)
	}
	s.passwordMu.Unlock()
	// Отказ освобождает место для следующей попытки.
	if code := change("wrong"); code != http.StatusForbidden {
		t.Fatalf("wrong password: %d", code)
	}
	if code := change("initial-password-123"); code != http.StatusOK {
		t.Fatalf("retry: %d", code)
	}
}

func TestLogoutReportsSessionThatWasNotRevoked(t *testing.T) {
	s, cookie, _ := newAuthedServer(t)
	logout := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/logout", nil)
		req.AddCookie(cookie)
		w := httptest.NewRecorder()
		s.handleLogout(w, req)
		return w
	}
	if w := logout(); w.Code != http.StatusOK || len(w.Result().Cookies()) != 1 || len(s.csrfTokens) != 0 {
		t.Fatalf("logout: %d %s", w.Code, w.Body.String())
	}
	if _, err := s.Store.SessionUser(cookie.Value); err == nil {
		t.Fatal("session survived logout")
	}
	s.csrfTokens[cookie.Value] = "csrf-token"
	s.Store.Close()
	if w := logout(); w.Code != http.StatusInternalServerError || len(w.Result().Cookies()) != 0 || s.csrfTokens[cookie.Value] == "" {
		t.Fatalf("failed logout pretended to succeed: %d %s", w.Code, w.Body.String())
	}
}
