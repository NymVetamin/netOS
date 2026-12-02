package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"github.com/netos-router/netos/internal/config"
)

func TestHistoricalDatabaseUpgrade(t *testing.T) {
	// Each fixture represents a released or previously committed database layout.
	// When the schema advances, include a populated copy of the preceding layout.
	if schemaVersion != 5 {
		t.Fatal("update historical database fixtures for the new schema")
	}
	if config.Version != 3 {
		t.Fatal("add a saved revision from the preceding JSON schema")
	}
	const saved = `{"version":2,"system":{"hostname":"previous-router","panel":{"commit_timeout":90}}}`
	for _, tc := range []struct {
		name    string
		version int
		files   []string
	}{
		{"9110fb4", 2, []string{"schema-2-legacy-users.sql", "schema-2.sql"}},
		{"b69e46b", 2, []string{"schema-2.sql"}},
		{"65d5571", 3, []string{"schema-2.sql", "schema-3.sql"}},
		{"v0.1", 4, []string{"schema-2.sql", "schema-3.sql", "schema-4.sql"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.db")
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			exec := func(query string, args ...any) {
				t.Helper()
				if _, err := db.Exec(query, args...); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range tc.files {
				data, err := os.ReadFile(filepath.Join("testdata", name))
				if err != nil {
					t.Fatal(err)
				}
				exec(string(data))
			}
			exec("INSERT INTO schema_version VALUES (?)", tc.version)
			exec("INSERT INTO users(username,password_hash,role,created_at) VALUES ('operator','previous-hash','viewer',1)")
			exec("INSERT INTO revisions(id,created_at,config,state) VALUES (19,1,?,'active')", saved)
			if tc.version >= 3 {
				exec("UPDATE panel_access SET enabled=0 WHERE username='operator'")
			}
			if tc.version >= 4 {
				exec("INSERT INTO user_preferences VALUES ('operator',0)")
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}

			for attempt := 0; attempt < 2; attempt++ {
				s, err := Open(path)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = s.Close() })
				var version int
				if err := s.db.QueryRow("SELECT version FROM schema_version").Scan(&version); err != nil || version != schemaVersion {
					t.Fatalf("schema version %d: %v", version, err)
				}
				r, err := s.ActiveRevision()
				if err != nil || r.ID != 19 || r.Config.System.Hostname != "previous-router" {
					t.Fatalf("active revision: %v, %v", r, err)
				}
				panel := r.Config.System.Panel
				if r.Config.Version != config.Version || panel.Port != 8443 || panel.CommitTimeout != 90 || r.Config.Firewall.OutputPolicy != "accept" {
					t.Fatalf("loaded revision: version=%d port=%d timeout=%d output=%q", r.Config.Version, panel.Port, panel.CommitTimeout, r.Config.Firewall.OutputPolicy)
				}
				var raw string
				if err := s.db.QueryRow("SELECT config FROM revisions WHERE id=19").Scan(&raw); err != nil || raw != saved {
					t.Fatalf("stored revision changed: %q, %v", raw, err)
				}
				u, err := s.UserByName("operator")
				if err != nil || u.PasswordHash != "previous-hash" || u.Role != "viewer" || u.ShowHints != (tc.version < 4 && attempt == 0) {
					t.Fatal("account or preferences changed", err)
				}
				a, err := s.PanelAccess("operator")
				if err != nil || a.Enabled != (tc.version < 3) {
					t.Fatalf("panel access: %+v, %v", a, err)
				}
				if err := s.SetShowHints("operator", false); err != nil {
					t.Fatal(err)
				}
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
