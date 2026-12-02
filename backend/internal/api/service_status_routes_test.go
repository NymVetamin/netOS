package api

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type statusRouteRunner struct {
	maintenanceRunner
	command, output string
	err             error
}

func (r *statusRouteRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	r.commands = append(r.commands, name+" "+strings.Join(args, " "))
	if name != r.command {
		return "", errors.New("unexpected command")
	}
	return r.output, r.err
}

func TestStorageDevicesHTTPFailureAndRecovery(t *testing.T) {
	s, cookie, _ := newAuthedServer(t)
	runner := &statusRouteRunner{command: "lsblk", err: errors.New("lsblk unavailable")}
	s.StorageRunner = runner
	h := s.Routes()
	const path = "/api/storage/devices"
	if w := serveAuthed(h, "GET", path, nil, cookie, ""); w.Code != 503 || !strings.Contains(w.Body.String(), "lsblk unavailable") {
		t.Fatal("collector failure hidden", w.Code)
	}
	runner.err = nil
	runner.output = `{"blockdevices":[{"type":"disk","tran":"usb","children":[{"type":"part","uuid":"data","fstype":"ext4"},{"type":"part","uuid":"root","fstype":"ext4","mountpoints":["/"]}]}]}`
	w := serveAuthed(h, "GET", path, nil, cookie, "")
	var body struct {
		Devices []struct {
			UUID, Tran, Reason string
			Available          bool
		}
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil || len(body.Devices) != 2 {
		t.Fatal("invalid device inventory", w.Code)
	}
	free, used := body.Devices[0], body.Devices[1]
	if free.UUID != "data" || free.Tran != "usb" || !free.Available || used.UUID != "root" || used.Available || used.Reason == "" {
		t.Fatalf("unexpected volumes: %+v", body.Devices)
	}
}

func TestSocksHTTPConfiguredAndRunning(t *testing.T) {
	s, cookie, _ := newAuthedServer(t)
	initializeAPIEngine(t, s)
	runner := &statusRouteRunner{command: "systemctl"}
	s.StorageRunner = runner
	h := s.Routes()
	for _, tc := range []struct {
		enabled, running bool
		unit             string
	}{
		{false, false, "active"}, {true, false, "inactive"}, {true, true, "active"},
	} {
		s.Engine.Current().Socks.Enabled = tc.enabled
		runner.output, runner.commands = tc.unit, nil
		w := serveAuthed(h, "GET", "/api/socks/status", nil, cookie, "")
		var body map[string]bool
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil {
			t.Fatal("invalid SOCKS response", w.Code)
		}
		enabled, hasEnabled := body["enabled"]
		running, hasRunning := body["running"]
		if !hasEnabled || !hasRunning || enabled != tc.enabled || running != tc.running {
			t.Fatalf("configured=%v unit=%s: %v", tc.enabled, tc.unit, body)
		}
		if tc.enabled && (len(runner.commands) != 1 || runner.commands[0] != "systemctl is-active netos-socks.service") ||
			!tc.enabled && len(runner.commands) != 0 {
			t.Fatalf("configured=%v: %v", tc.enabled, runner.commands)
		}
	}
}
