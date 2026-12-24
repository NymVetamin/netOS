package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
)

type releaseResponseTransport struct{ status int }

func (tr *releaseResponseTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != "GET" || r.URL.String() != "https://api.github.com/repos/NymVetamin/netOS/releases?per_page=100" {
		return nil, fmt.Errorf("unexpected release request: %s %s", r.Method, r.URL)
	}
	return &http.Response{StatusCode: tr.status, Body: io.NopCloser(strings.NewReader(
		`[{"tag_name":"v0.12","body":"Changes"},{"tag_name":"v0.13","prerelease":true}]`))}, nil
}

func TestReleaseListHTTPRetry(t *testing.T) {
	// Scope the replacement of the standard HTTP transport to this process.
	const child = "NETOS_TEST_RELEASE_HTTP_CHILD"
	if os.Getenv(child) != "1" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestReleaseListHTTPRetry$")
		cmd.Env = append(os.Environ(), child+"=1")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("release route: %v: %s", err, output)
		}
		return
	}
	transport := &releaseResponseTransport{status: 403}
	http.DefaultTransport = transport
	s, cookie, _ := newAuthedServer(t)
	s.Version = "v0.11"
	h := s.Routes()
	const path = "/api/maintenance/releases"
	w := serveAuthed(h, "GET", path, nil, cookie, "")
	if w.Code != 502 || !strings.Contains(w.Body.String(), "GitHub временно ограничил запросы") {
		t.Fatal("upstream rate limit hidden", w.Code)
	}
	transport.status = 200
	w = serveAuthed(h, "GET", path, nil, cookie, "")
	var body struct {
		Current  string
		Releases []releaseInfo
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Current != s.Version ||
		len(body.Releases) != 1 || body.Releases[0].Tag != "v0.12" || body.Releases[0].Body != "Changes" {
		t.Fatalf("invalid release list after retry: %d %s", w.Code, w.Body.String())
	}
}

func TestReleaseListAndErrors(t *testing.T) {
	for _, status := range []int{200, 403, 500} {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			fmt.Fprint(w, `[{"tag_name":"v0.12","body":"Changes","published_at":"2026-10-14T00:00:00Z"},{"tag_name":"v0.13","draft":true},{"tag_name":"v0.14","prerelease":true},{"tag_name":"bad;tag"},{"tag_name":"v0.11","published_at":"2026-10-13T00:00:00Z"}]`)
		}))
		got, err := fetchReleases(context.Background(), ts.Client(), ts.URL)
		ts.Close()
		if status != 200 {
			if err == nil {
				t.Fatal("HTTP error accepted")
			}
			continue
		}
		if err != nil || len(got) != 2 || got[0].Tag != "v0.12" || got[0].Body != "Changes" {
			t.Fatalf("%+v %v", got, err)
		}
	}
}
func TestReleaseListLimit(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "[")
		for i := 1; i <= 15; i++ {
			if i > 1 {
				fmt.Fprint(w, ",")
			}
			fmt.Fprintf(w, `{"tag_name":"v0.%d","published_at":"2026-10-%02dT00:00:00Z"}`, i, i)
		}
		fmt.Fprint(w, "]")
	}))
	defer ts.Close()
	got, err := fetchReleases(context.Background(), ts.Client(), ts.URL)
	if err != nil || len(got) != 10 || got[0].Tag != "v0.15" || got[9].Tag != "v0.6" {
		t.Fatalf("%+v %v", got, err)
	}
}
func TestUpdateBackupSchedule(t *testing.T) {
	for _, backup := range []bool{false, true} {
		var flags []string
		if backup {
			flags = []string{"--backup"}
		}
		runner := &maintenanceRunner{}
		m := &Maintenance{Runner: runner, Binary: "netos", Unit: "test"}
		if err := m.Schedule(context.Background(), "update", "v0.12", flags...); err != nil {
			t.Fatal(err)
		}
		cmd := runner.commands[len(runner.commands)-1]
		if strings.Contains(cmd, "--backup") != backup {
			t.Fatal(cmd)
		}
	}
}

// The panel offers a release to a dev build, which the CLI cannot compare and
// refuses without --force. Other builds keep that refusal.
func TestUpdateAPIForcesOnlyOfferedReleaseOverDev(t *testing.T) {
	for _, c := range []struct {
		installed, target string
		force             bool
	}{
		{"dev", "v0.12", true}, {"dev-76b741a", "v0.12", true},
		{"dev", "latest", false}, {"dev", "v0.12-rc1", false},
		{"v0.11", "v0.12", false}, {"v0.12-rc1", "v0.12", false}, {"dev-custom", "v0.12", false},
	} {
		s, cookie, csrf := newAuthedServer(t)
		s.Version = c.installed
		runner := &maintenanceRunner{}
		s.Maintenance = &Maintenance{Runner: runner, Binary: "netos", Unit: "test"}
		w := serveAuthed(s.Routes(), http.MethodPost, "/api/maintenance/update", []byte(`{"version":"`+c.target+`","confirm":"UPDATE","backup":true}`), cookie, csrf)
		if w.Code != http.StatusAccepted {
			t.Fatalf("%+v: status=%d", c, w.Code)
		}
		cmd := runner.commands[len(runner.commands)-1]
		if strings.Contains(cmd, "--force") != c.force || !strings.Contains(cmd, "--backup") {
			t.Fatalf("%+v: %s", c, cmd)
		}
	}
}

func TestUpdateAPIRejectsDowngrade(t *testing.T) {
	s, cookie, csrf := newAuthedServer(t)
	s.Version = "v0.12"
	runner := &maintenanceRunner{}
	s.Maintenance = &Maintenance{Runner: runner, Binary: "netos", Unit: "test"}
	w := serveAuthed(s.Routes(), http.MethodPost, "/api/maintenance/update", []byte(`{"version":"v0.11","confirm":"UPDATE"}`), cookie, csrf)
	if w.Code != http.StatusConflict || len(runner.commands) != 0 {
		t.Fatalf("status=%d commands=%v", w.Code, runner.commands)
	}
}
