package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/netos-router/netos/internal/config"
)

func TestAdministratorsHaveIndependentDrafts(t *testing.T) {
	s, _, _, _ := transactionServer(t)
	h := s.Routes()
	for _, user := range []string{"alice", "bob"} {
		if _, err := s.Store.CreateUser(user, "unused", "admin"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Store.CreateSession(user+"-session", user, "test", time.Hour); err != nil {
			t.Fatal(err)
		}
		s.csrfTokens[user+"-session"] = user + "-csrf"
	}
	request := func(user, method, path string, cfg *config.Config, version uint64) *httptest.ResponseRecorder {
		body, _ := json.Marshal(cfg)
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: user + "-session"})
		r.Header.Set(csrfHeader, user+"-csrf")
		r.Header.Set("If-Match", strconv.FormatUint(version, 10))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	get := func(user string) configResponse {
		w := request(user, "GET", "/api/config", nil, 0)
		if w.Code != 200 {
			t.Fatal(w.Body.String())
		}
		var out configResponse
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	a, b := get("alice"), get("bob")
	checkCredentials := func(user, username, password string) {
		t.Helper()
		w := request(user, "POST", "/api/socks/credentials", nil, 0)
		var got struct{ Username, Password string }
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" ||
			json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Username != username || got.Password != password {
			t.Fatalf("unexpected SOCKS credentials response for %s (status %d)", user, w.Code)
		}
	}
	a.Config.System.Hostname = "alice-router"
	a.Config.Socks.Username, a.Config.Socks.Password = "alice-proxy", "alice-fixture"
	if w := request("alice", "PUT", "/api/config", a.Config, a.DraftVersion); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if got := get("bob"); got.Dirty || got.Config.System.Hostname == "alice-router" {
		t.Fatal("another administrator sees Alice's draft")
	}
	b.Config.System.Hostname = "bob-router"
	b.Config.Socks.Username, b.Config.Socks.Password = "bob-proxy", "bob-fixture"
	if w := request("bob", "PUT", "/api/config", b.Config, b.DraftVersion); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if w := request("alice", "PUT", "/api/config", a.Config, a.DraftVersion); w.Code != 409 {
		t.Fatal("stale same-user edit accepted")
	}
	a = get("alice")
	if a.Config.Socks.Password != "" || !a.Config.Socks.SecretsSet["password"] {
		t.Fatal("ordinary configuration response did not mask the saved password")
	}
	checkCredentials("alice", "alice-proxy", "alice-fixture")
	checkCredentials("bob", "bob-proxy", "bob-fixture")
	if w := request("alice", "POST", "/api/config/discard", nil, a.DraftVersion); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if got := get("bob"); !got.Dirty || got.Config.System.Hostname != "bob-router" {
		t.Fatal("discard changed another user's draft")
	}
	base := s.Engine.Current().Socks
	checkCredentials("alice", base.Username, base.Password)
	checkCredentials("bob", "bob-proxy", "bob-fixture")
	revisionConfig := *s.Engine.Current()
	revisionConfig.System.Hostname = "restored-alice"
	id, err := s.Store.CreateRevision(&revisionConfig, "alice", "restore isolation")
	if err != nil {
		t.Fatal(err)
	}
	a = get("alice")
	w := request("alice", "POST", "/api/revisions/"+strconv.FormatInt(id, 10)+"/restore", nil, a.DraftVersion)
	if w.Code != 200 || get("alice").Config.System.Hostname != "restored-alice" || get("bob").Config.System.Hostname != "bob-router" {
		t.Fatal("revision restore crossed user drafts", w.Body.String())
	}
	// Once the active configuration changes, an old draft must never overwrite it.
	next := *s.Engine.Current()
	next.System.Hostname = "applied-by-alice"
	if _, err := s.Engine.Apply(context.Background(), &next, 0, false); err != nil {
		t.Fatal(err)
	}
	b = get("bob")
	if !b.Dirty || b.Config.System.Hostname != "bob-router" {
		t.Fatal("stale draft lost")
	}
	if w := request("bob", "PUT", "/api/config", b.Config, b.DraftVersion); w.Code != 409 {
		t.Fatal("stale baseline accepted")
	}
	if w := request("bob", "POST", "/api/config/discard", nil, b.DraftVersion); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if got := get("bob"); got.Dirty || got.Config.System.Hostname != "applied-by-alice" {
		t.Fatal("discard did not reload active config")
	}
}
