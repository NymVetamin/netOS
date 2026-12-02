package api

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/netos-router/netos/internal/subsys/components"
)

type componentInventoryRunner struct {
	maintenanceRunner
	inventory      chan error
	packageChanges int
}

func (r *componentInventoryRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	switch name {
	case "dpkg-query":
		select {
		case err := <-r.inventory:
			return "igmpproxy\tii\t1.0\n", err
		case <-ctx.Done():
			return "", ctx.Err()
		}
	case "apt-cache":
		return "igmpproxy:\n  Candidate: 2.0\n", nil
	case "apt-get":
		if len(args) == 0 || args[len(args)-1] != "update" {
			r.packageChanges++
			return "", errors.New("unexpected package operation")
		}
		return "", nil
	case "dpkg":
		if len(args) != 4 || args[0] != "--compare-versions" || args[2] != "gt" {
			return "", errors.New("unexpected version comparison")
		}
		return "", nil
	default:
		return "", errors.New("unavailable test command: " + name)
	}
}

func TestComponentCheckHTTPConflictAndRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, cookie, csrf, _ := transactionServer(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		runner := &componentInventoryRunner{inventory: make(chan error, 1)}
		s.StartComponentUpdates(ctx, components.New(runner, nil), filepath.Join(t.TempDir(), "updates.json"))
		h := s.Routes()
		start := func(want int) {
			t.Helper()
			w := serveAuthed(h, "POST", "/api/components/updates/check", nil, cookie, csrf)
			if w.Code != want {
				t.Fatalf("check: status %d, want %d: %s", w.Code, want, w.Body.String())
			}
		}
		status := func() components.UpdateSnapshot {
			t.Helper()
			w := serveAuthed(h, "GET", "/api/components/updates", nil, cookie, "")
			var snapshot components.UpdateSnapshot
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &snapshot) != nil {
				t.Fatalf("invalid check status: %d", w.Code)
			}
			return snapshot
		}
		start(202)
		synctest.Wait()
		if !status().Operation.Active {
			t.Fatal("pending inventory invisible")
		}
		start(409)
		runner.inventory <- errors.New("fixture inventory unavailable")
		synctest.Wait()
		if got := status(); got.Operation.Active || got.Error != "fixture inventory unavailable" {
			t.Fatalf("failed check: %+v", got)
		}
		start(202)
		runner.inventory <- nil
		synctest.Wait()
		got := status()
		row := got.Components["igmpproxy"]
		if got.Operation.Active || got.Error != "" || got.CheckedAt.IsZero() || !row.UpdateAvailable ||
			row.Installed != "1.0" || row.Available != "2.0" || row.Token == "" {
			t.Fatalf("retried check: %+v", got)
		}
	})
}

func TestComponentUpdateHTTPRejectsStaleVersion(t *testing.T) {
	for _, tc := range []struct{ path, body string }{
		{"/api/components/igmpproxy/update", `{"token":"old"}`},
		{"/api/components/updates/install", `{"components":[{"id":"igmpproxy","token":"old"}]}`},
	} {
		t.Run(tc.path, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, cookie, csrf, _ := transactionServer(t)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				runner := &componentInventoryRunner{inventory: make(chan error)}
				close(runner.inventory)
				s.StartComponentUpdates(ctx, components.New(runner, nil), filepath.Join(t.TempDir(), "updates.json"))
				h := s.Routes()
				if w := serveAuthed(h, "POST", tc.path, []byte(tc.body), cookie, csrf); w.Code != 202 {
					t.Fatalf("start: %d %s", w.Code, w.Body.String())
				}
				synctest.Wait()
				w := serveAuthed(h, "GET", "/api/components/updates", nil, cookie, "")
				var snapshot components.UpdateSnapshot
				if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &snapshot) != nil ||
					!strings.Contains(snapshot.Error, "igmpproxy: версии изменились") ||
					snapshot.Operations["igmpproxy"].Status != "cancelled" ||
					snapshot.Components["igmpproxy"].Available != "2.0" || runner.packageChanges != 0 {
					t.Fatalf("status=%d snapshot=%+v package changes=%d", w.Code, snapshot, runner.packageChanges)
				}
			})
		})
	}
}

func TestComponentScheduleRechecksConfigLock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		s := &Server{draftApplying: true}
		s.configOpMu.Lock()
		s.StartComponentUpdates(ctx, components.New(nil, nil), filepath.Join(t.TempDir(), "updates.json"))
		time.Sleep(time.Minute)
		synctest.Wait()
		first := s.ComponentUpdates.Snapshot()
		s.configOpMu.Unlock()
		time.Sleep(15 * time.Minute)
		synctest.Wait()
		second := s.ComponentUpdates.Snapshot()
		if first.Error != "идёт изменение конфигурации; повторите позже" ||
			second.Error != "идёт применение конфигурации" || !second.CheckedAt.IsZero() {
			t.Fatalf("first=%+v second=%+v", first, second)
		}
	})
}

func TestComponentUpdatePermissions(t *testing.T) {
	for _, section := range []string{"components", "system", "channels"} {
		for _, level := range []string{"view", "manage", "none"} {
			for _, method := range []string{"GET", "POST"} {
				r := limitedRequest(map[string]string{section: level})
				r.Method = method
				want := section == "components" && (level == "manage" || method == "GET" && level == "view")
				for _, path := range []string{"/api/components/updates", "/api/components/updates/install", "/api/components/xray/update"} {
					r.URL.Path = path
					if limitedEndpoint(r) != want {
						t.Fatalf("%s %s %s", section, level, method)
					}
				}
			}
		}
	}
}
