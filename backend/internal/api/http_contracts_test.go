package api

import (
	"encoding/csv"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"
)

func TestHTTPAnonymousContracts(t *testing.T) {
	s, _, _ := newAuthedServer(t)
	handler := s.Routes()
	registered := map[string]bool{}
	s.registerRoutes(func(pattern string, _ http.Handler) {
		if pattern != "/" {
			registered[pattern] = true
		}
	})
	f, err := os.Open(filepath.Join("..", "..", "..", "docs", "http-contracts.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	reader := csv.NewReader(f)
	reader.Comma = '\t'
	reader.FieldsPerRecord = 3
	if _, err := reader.Read(); err != nil {
		t.Fatal(err)
	}
	param := regexp.MustCompile(`\{[^}]+\}`)
	for {
		row, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		method, path := row[0], row[1]
		pattern := method + " " + path
		if !registered[pattern] {
			t.Fatalf("duplicate or unregistered HTTP contract %q", pattern)
		}
		delete(registered, pattern)
		want, err := strconv.Atoi(row[2])
		if err != nil {
			t.Fatal(err)
		}
		t.Run(pattern, func(t *testing.T) {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest(method, param.ReplaceAllString(path, "example"), nil))
			if w.Code != want {
				t.Fatalf("anonymous %s: got %d, want %d", pattern, w.Code, want)
			}
		})
	}
	for pattern := range registered {
		t.Errorf("missing HTTP contract: %s", pattern)
	}
}
