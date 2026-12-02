//go:build linux

package api

import (
	"encoding/json"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestBlocklistStatusLinuxHTTP(t *testing.T) {
	if os.Getenv("NETOS_BLOCKLIST_STATUS_TEST") != "1" {
		t.Skip("requires private mount namespace")
	}
	self, err := os.Readlink("/proc/self/ns/mnt")
	host, hostErr := os.Readlink("/proc/1/ns/mnt")
	if err != nil || hostErr != nil || self == host {
		t.Fatal("private mount namespace required")
	}
	root := t.TempDir()
	dir := filepath.Join(root, "netos", "blocklists")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mount("", "/", "", syscall.MS_PRIVATE|syscall.MS_REC, ""); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mount(root, "/var/lib", "", syscall.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := syscall.Unmount("/var/lib", 0); err != nil {
			t.Error(err)
		}
	})
	s, cookie, _ := newAuthedServer(t)
	h := s.Routes()
	for _, tc := range []struct {
		file   string
		status int
	}{
		{"", 200}, {"{", 500}, {`{"fixture":{"source":"cache","error":"refresh failed"}}`, 200},
	} {
		if tc.file != "" {
			if err := os.WriteFile(filepath.Join(dir, "status.json"), []byte(tc.file), 0600); err != nil {
				t.Fatal(err)
			}
		}
		w := serveAuthed(h, "GET", "/api/dns/blocklists/status", nil, cookie, "")
		var body struct {
			Sources map[string]struct{ Source, Error string }
			Error   string
		}
		if w.Code != tc.status || json.Unmarshal(w.Body.Bytes(), &body) != nil {
			t.Fatalf("invalid response: %d %s", w.Code, w.Body.String())
		}
		if tc.status == 500 {
			if body.Error == "" || body.Sources != nil {
				t.Fatal("invalid status file presented as normal inventory")
			}
			continue
		}
		if body.Sources == nil || tc.file == "" && len(body.Sources) != 0 {
			t.Fatal("missing or unexpected inventory")
		}
		if tc.file != "" {
			source := body.Sources["fixture"]
			if len(body.Sources) != 1 || source.Source != "cache" || source.Error != "refresh failed" {
				t.Fatalf("incorrect recovered inventory: %+v", body.Sources)
			}
		}
	}
}
