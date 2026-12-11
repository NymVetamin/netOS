package geodata_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/netos-router/netos/internal/geodata"
	"github.com/netos-router/netos/internal/geodata/geodatatest"
)

func TestIPv4KeepsOnlyIPv4AndReportsMissingLists(t *testing.T) {
	geodatatest.Install(t, nil, map[string][]string{
		"ru": {"5.8.0.0/16", "2a00::/12", "10.1.2.0/24"},
	})
	got, err := geodata.IPv4([]string{"ru"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"10.1.2.0/24", "5.8.0.0/16"}; !reflect.DeepEqual(got["ru"], want) {
		t.Fatalf("got %v, want %v", got["ru"], want)
	}
	if _, err := geodata.IPv4([]string{"ru", "zz"}); err == nil || !strings.Contains(err.Error(), "geoip:zz") {
		t.Fatalf("missing list error = %v", err)
	}
}

func TestLookupRereadsReplacedFile(t *testing.T) {
	geodatatest.Install(t, nil, map[string][]string{"ru": {"5.8.0.0/16"}})
	if got, _ := geodata.IPv4([]string{"ru"}); len(got["ru"]) != 1 {
		t.Fatalf("first read %v", got)
	}
	path := geodata.Path(geodata.IP)
	geodatatest.Write(t, path+".new", geodatatest.EncodeIPs(t, map[string][]string{"ru": {"5.8.0.0/16", "31.13.0.0/16"}}))
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
	if got, _ := geodata.IPv4([]string{"ru"}); len(got["ru"]) != 2 {
		t.Fatalf("replaced file not reread: %v", got)
	}
}

func TestEnsureDownloadsVerifiesAndKeepsStaleCopy(t *testing.T) {
	geodatatest.Install(t, nil, nil)
	good := geodatatest.EncodeSites(map[string][]string{"youtube": {"youtube.com"}})
	sum := sha256.Sum256(good)
	served := map[string][]byte{
		"geosite.dat":           good,
		"geosite.dat.sha256sum": []byte(hex.EncodeToString(sum[:]) + " *geosite.dat\n"),
	}
	var fail error
	calls := 0
	restore := geodata.SetFetchForTest(func(_ context.Context, url string, _ int64) ([]byte, error) {
		calls++
		if fail != nil {
			return nil, fail
		}
		return served[url[strings.LastIndex(url, "/")+1:]], nil
	})
	defer restore()

	if err := geodata.Ensure(context.Background(), geodata.Site); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(geodata.Path(geodata.Site)); err != nil || !reflect.DeepEqual(data, good) {
		t.Fatalf("downloaded file differs: %v", err)
	}
	calls = 0
	if err := geodata.Ensure(context.Background(), geodata.Site); err != nil || calls != 0 {
		t.Fatalf("fresh file refetched: calls=%d err=%v", calls, err)
	}

	// A day later a failing source keeps the previous file working.
	old := time.Now().Add(-25 * time.Hour)
	if err := os.Chtimes(geodata.Path(geodata.Site), old, old); err != nil {
		t.Fatal(err)
	}
	fail = errors.New("offline")
	if err := geodata.Ensure(context.Background(), geodata.Site); err != nil {
		t.Fatalf("stale copy rejected: %v", err)
	}

	// A corrupted download never replaces it either.
	fail = nil
	served["geosite.dat"] = append([]byte(nil), good[:len(good)-1]...)
	if err := geodata.Ensure(context.Background(), geodata.Site); err != nil {
		t.Fatalf("stale copy rejected after bad checksum: %v", err)
	}
	if data, _ := os.ReadFile(geodata.Path(geodata.Site)); !reflect.DeepEqual(data, good) {
		t.Fatal("checksum mismatch replaced the file")
	}

	// Without any file the failure is reported.
	if err := os.Remove(geodata.Path(geodata.Site)); err != nil {
		t.Fatal(err)
	}
	fail = errors.New("offline")
	if err := geodata.Ensure(context.Background(), geodata.Site); err == nil || !strings.Contains(err.Error(), "geosite.dat") {
		t.Fatalf("missing file error = %v", err)
	}
}
