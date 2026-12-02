package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/netos-router/netos/internal/apply"
	"github.com/netos-router/netos/internal/config"
	"github.com/netos-router/netos/internal/store"
)

func TestReadSelectedRevisionOverHTTP(t *testing.T) {
	s, cookie, _ := newAuthedServer(t)
	h := s.Routes()
	cases := []struct {
		hostname, state string
		id              int64
	}{
		{hostname: "old-router", state: store.StateSuperseded},
		{hostname: "current-router", state: store.StateActive},
	}
	for i, tc := range cases {
		cfg := config.Default()
		cfg.System.Hostname = tc.hostname
		cfg.DDNS.Password = tc.hostname + "-test-password"
		id, err := s.Store.CreateRevision(cfg, "admin", tc.hostname)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Store.MarkActive(id); err != nil {
			t.Fatal(err)
		}
		cases[i].id = id
	}
	for _, tc := range cases {
		id := tc.id
		w := serveAuthed(h, http.MethodGet, "/api/revisions/"+strconv.FormatInt(id, 10), nil, cookie, "")
		var got store.Revision
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Config == nil {
			t.Fatalf("revision %d: invalid response, status %d", id, w.Code)
		}
		if got.ID != id || got.State != tc.state || got.Comment != tc.hostname || got.Config.System.Hostname != tc.hostname {
			t.Fatalf("revision %d: wrong record or configuration", id)
		}
		if got.Config.DDNS.Password != "" || !got.Config.DDNS.SecretsSet["password"] || bytes.Contains(w.Body.Bytes(), []byte("-test-password")) {
			t.Fatalf("revision %d: incorrect password redaction", id)
		}
		saved, err := s.Store.Revision(id)
		if err != nil || saved.Config == nil || saved.Config.DDNS.Password != tc.hostname+"-test-password" {
			t.Fatalf("revision %d: stored password changed or unreadable: %v", id, err)
		}
	}
}

func TestRestoreRevisionReadFailureAndRetry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "revisions.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cfg := config.Default()
	cfg.System.Hostname = "restored-router"
	id, err := st.CreateRevision(cfg, "admin", "restore")
	if err != nil {
		t.Fatal(err)
	}
	original := config.Default()
	s := &Server{Store: st, Engine: apply.NewEngine(&lifecycleLogger{}, false), draft: original, draftVersion: 7}
	restore := func(revision int64, version uint64, want int) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/api/revisions/restore", nil)
		r.SetPathValue("id", strconv.FormatInt(revision, 10))
		r.Header.Set("If-Match", strconv.FormatUint(version, 10))
		w := httptest.NewRecorder()
		s.handleRestoreRevision(w, r)
		if w.Code != want {
			t.Fatalf("restore: status=%d want=%d body=%s", w.Code, want, w.Body.String())
		}
	}
	restore(id+1, 7, http.StatusNotFound)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		restore(id, 7, http.StatusInternalServerError)
		if s.draft != original || s.draftVersion != 7 {
			t.Fatal("failed read changed the draft")
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/api/revisions", nil)
	r.SetPathValue("id", strconv.FormatInt(id, 10))
	w := httptest.NewRecorder()
	s.handleRevision(w, r)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("read: status=%d body=%s", w.Code, w.Body.String())
	}
	st, err = store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s.Store = st
	restore(id, 7, http.StatusOK)
	if s.draft.System.Hostname != cfg.System.Hostname || s.draftVersion != 8 {
		t.Fatal("retry did not restore the revision")
	}
	restore(id, 7, http.StatusConflict)
	restore(id, 8, http.StatusOK)
	if s.draft.System.Hostname != cfg.System.Hostname || s.draftVersion != 9 {
		t.Fatal("repeated restore lost the revision")
	}
}

// Подтверждение стирает черновик владельца: ревизия, восстановленная во время
// ожидания, пропадала бы молча.
func TestRestoreRevisionRefusedWhileApplyAwaitsConfirmation(t *testing.T) {
	s, cookie, csrf, _ := transactionServer(t)
	h := s.Routes()
	first := applyDraft(t, s, cookie, csrf, "router-one")
	if w := serveRevisionAction(h, "confirm", first, cookie, csrf); w.Code != http.StatusOK {
		t.Fatal(w.Body.String())
	}
	second := applyDraft(t, s, cookie, csrf, "router-two")
	restore := func() *httptest.ResponseRecorder {
		s.draftMu.Lock()
		version := s.privateDraftLocked("admin").Version
		s.draftMu.Unlock()
		req := httptest.NewRequest(http.MethodPost, "/api/revisions/"+strconv.FormatInt(first, 10)+"/restore", nil)
		req.AddCookie(cookie)
		req.Header.Set(csrfHeader, csrf)
		req.Header.Set("If-Match", strconv.FormatUint(version, 10))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	if w := restore(); w.Code != http.StatusConflict {
		t.Fatalf("restore while pending: %d %s", w.Code, w.Body.String())
	}
	if w := serveRevisionAction(h, "confirm", second, cookie, csrf); w.Code != http.StatusOK {
		t.Fatal(w.Body.String())
	}
	if w := restore(); w.Code != http.StatusOK {
		t.Fatalf("restore after confirm: %d %s", w.Code, w.Body.String())
	}
	if d := s.privateDrafts["admin"]; d.Config == nil || d.Config.System.Hostname != "router-one" {
		t.Fatal("restored revision is not the draft")
	}
}
