package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func historyFrame(at, value float64) realtimeSnapshot {
	tx := value / 2
	return realtimeSnapshot{At: at, Values: []realtimeValue{{ID: "if:test", Name: "test", At: at, RXBPS: &value, TXBPS: &tx}}}
}

func TestSecondHistoryHTTPWindow(t *testing.T) {
	s, cookie, _ := newAuthedServer(t)
	handler := s.Routes()
	const path = "/api/statistics/realtime/history"
	if w := serveAuthed(handler, "GET", path, nil, cookie, ""); w.Code != 503 {
		t.Fatal("missing history", w.Code)
	}
	h, err := openSecondHistory(filepath.Join(t.TempDir(), "seconds.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	s.realtime.history = h
	start := time.Now().Unix() - 10
	for i := range 3 {
		if err := h.append(historyFrame(float64(start+int64(i)), float64(10+i))); err != nil {
			t.Fatal(err)
		}
	}
	if w := serveAuthed(handler, "GET", path+"?minutes=0", nil, cookie, ""); w.Code != 400 {
		t.Fatal("invalid window accepted", w.Code)
	}
	w := serveAuthed(handler, "GET", fmt.Sprintf("%s?from=%d&to=%d", path, start+1, start+2), nil, cookie, "")
	var body struct {
		Points    []realtimeSnapshot
		Interval  int `json:"interval_seconds"`
		Retention int `json:"retention_seconds"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil || len(body.Points) != 2 ||
		body.Interval != 1 || body.Retention != 7*86400 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("invalid history window: %d %s", w.Code, w.Body.String())
	}
	for i, point := range body.Points {
		if point.At != float64(start+1+int64(i)) || len(point.Values) != 1 ||
			point.Values[0].ID != "if:test" || point.Values[0].RXBPS == nil || *point.Values[0].RXBPS != float64(11+i) {
			t.Fatalf("wrong measurement: %+v", point)
		}
	}
}

func TestSecondHistoryFullWeek(t *testing.T) {
	if os.Getenv("NETOS_SECOND_HISTORY_SCALE") != "1" {
		t.Skip("explicit disk scale test")
	}
	path := filepath.Join(t.TempDir(), "week.sqlite")
	h, err := openSecondHistory(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.close() }()
	const base = 1700000000.0
	started := time.Now()
	for minute := 0; minute < 10080; minute++ {
		h.blockID = int64(minute + 1)
		h.tail = nil
		for second := 0; second < 60; second++ {
			at := base + float64(minute*60+second)
			f := realtimeSnapshot{At: at}
			for client := 0; client < 3; client++ {
				rx := float64((minute*7919 + second*104729 + client*31) % 10000000)
				tx := rx / 17
				f.Values = append(f.Values, realtimeValue{ID: fmt.Sprintf("client:%d", client), Name: "QA", At: at, RXBPS: &rx, TXBPS: &tx, Seconds: 1})
			}
			h.tail = append(h.tail, f)
		}
		if err = h.flushLocked(); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("generated 604800 seconds / 3 series in %s", time.Since(started))
	for _, span := range []float64{180, 300, 604800} {
		start := time.Now()
		rows, step, e := h.window(context.Background(), base+604800-span, base+604799)
		if e != nil {
			t.Fatal(e)
		}
		t.Logf("window %.0fs: %d frames step %d, query %s", span, len(rows), step, time.Since(start))
		if span <= 300 && len(rows) != int(span) {
			t.Fatal("lost seconds", len(rows))
		}
		if span > 300 && len(rows) > 1440 {
			t.Fatal("unbounded overview")
		}
	}
	if err = h.close(); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(path)
	t.Logf("database bytes %d", info.Size())
	h, err = openSecondHistory(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []float64{base + 1, base + 302400, base + 604798} {
		rows, step, e := h.window(context.Background(), at, at+1)
		if e != nil || step != 1 || len(rows) != 2 || rows[0].At != at {
			t.Fatal("raw second lookup after reopen", e, len(rows))
		}
	}
}

func TestSecondHistoryRestartTailAndOverlap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "seconds.sqlite")
	h, err := openSecondHistory(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 125; i++ {
		if err = h.append(historyFrame(1000+float64(i), float64(i))); err != nil {
			t.Fatal(err)
		}
	}
	verify := func(h *secondHistory, count int) {
		t.Helper()
		rows, step, e := h.window(context.Background(), 1000, 1200)
		if e != nil {
			t.Fatal(e)
		}
		if len(rows) != count || step != 1 {
			t.Fatalf("count %d step %d", len(rows), step)
		}
		for i, row := range rows {
			if row.At != 1000+float64(i) || *row.Values[0].RXBPS != float64(i) {
				t.Fatal("lost or duplicate second", i, row)
			}
		}
	}
	verify(h, 125)
	if err = h.close(); err != nil {
		t.Fatal(err)
	}
	h, err = openSecondHistory(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.close() }()
	verify(h, 125)
	if err = h.append(historyFrame(1125, 125)); err != nil {
		t.Fatal(err)
	}
	verify(h, 126)
}

func TestSecondHistoryRetainsFailuresAndPrunesSevenDays(t *testing.T) {
	h, err := openSecondHistory(filepath.Join(t.TempDir(), "seconds.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.close() }()
	if err = h.append(historyFrame(1000, 1)); err != nil {
		t.Fatal(err)
	}
	gap := historyFrame(1001, 0)
	gap.Values[0].RXBPS = nil
	if err = h.append(gap); err != nil {
		t.Fatal(err)
	}
	rows, _, err := h.window(context.Background(), 1000, 1003)
	if err != nil || len(rows) != 2 || rows[1].Values[0].RXBPS != nil {
		t.Fatal("gap was replaced", err, rows)
	}
	if err = h.append(historyFrame(1000+7*86400+61, 1)); err != nil {
		t.Fatal(err)
	}
	rows, _, err = h.window(context.Background(), 1000, 1003)
	if err != nil || len(rows) != 0 {
		t.Fatal("expired block retained", err, len(rows))
	}
}

func TestSecondHistoryWindowCancellation(t *testing.T) {
	h, err := openSecondHistory(filepath.Join(t.TempDir(), "seconds.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.close() }()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err = h.window(ctx, 0, 10); err == nil {
		t.Fatal("ignored cancellation")
	}
}

func TestSecondHistoryClipsMinuteAtWindowEdges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "seconds.sqlite")
	h, err := openSecondHistory(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if h != nil {
			h.close()
		}
	})
	const start = 10000
	for i := 0; i < 60; i++ {
		rate := 0.0
		if i >= 30 {
			rate = 1000
		}
		if err := h.append(historyFrame(start+float64(i), rate)); err != nil {
			t.Fatal(err)
		}
	}
	for _, phase := range []string{"memory", "reopened"} {
		if phase == "reopened" {
			if err := h.close(); err != nil {
				t.Fatal(err)
			}
			h, err = openSecondHistory(path)
			if err != nil {
				t.Fatal(err)
			}
		}
		for _, tc := range []struct {
			from, to, at, rate, seconds float64
		}{
			{-3600, 29, 0, 0, 30},
			{30, 3600, 30, 1000, 30},
			{-1, 0, 0, 0, 0}, // raw, exactly one sample
		} {
			rows, _, err := h.window(context.Background(), start+tc.from, start+tc.to)
			if err != nil || len(rows) != 1 {
				t.Fatalf("%s [%g,%g]: frames=%d err=%v", phase, tc.from, tc.to, len(rows), err)
			}
			v := rows[0].Values[0]
			if rows[0].At != start+tc.at || *v.RXBPS != tc.rate || v.Seconds != tc.seconds ||
				(tc.seconds > 0 && (v.RXPeak == nil || *v.RXPeak != tc.rate)) {
				t.Fatalf("%s [%g,%g]: at=%g rate=%g seconds=%g peak=%v", phase, tc.from, tc.to, rows[0].At, *v.RXBPS, v.Seconds, v.RXPeak)
			}
		}
	}
}

func TestSecondHistoryReaderDoesNotBlockSampler(t *testing.T) {
	h, err := openSecondHistory(filepath.Join(t.TempDir(), "seconds.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	if err = h.append(historyFrame(1000, 1)); err != nil {
		t.Fatal(err)
	}
	// Keep a real SQLite read transaction open, as window does while decoding.
	rows, err := h.reader.Query(`SELECT summary FROM seconds`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if !rows.Next() {
		t.Fatal("missing persisted sample", rows.Err())
	}
	done := make(chan error, 1)
	go func() { done <- h.append(historyFrame(1011, 2)) }()
	select {
	case err = <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		rows.Close()
		<-done
		t.Fatal("sampler waited for the history reader")
	}
	// Another reader waits for this bounded pool, but honours cancellation.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, _, err = h.window(ctx, 1000, 1011); err == nil {
		t.Fatal("waiting reader ignored cancellation")
	}
	rows.Close()
	frames, step, err := h.window(context.Background(), 1000, 1011)
	if err != nil || step != 1 || len(frames) != 2 {
		t.Fatalf("retry after cancellation: frames=%d step=%d err=%v", len(frames), step, err)
	}
	if frames[1].At != 1011 || *frames[1].Values[0].RXBPS != 2 {
		t.Fatal("concurrent flush lost the new sample", frames)
	}
}

func TestSecondHistorySummaryWeightsAndPeaks(t *testing.T) {
	a, b := historyFrame(1, 100), historyFrame(11, 1000)
	a.Values[0].Seconds = 10
	b.Values[0].Seconds = 1
	value := summarize([]realtimeSnapshot{a, b}).Values[0]
	if *value.RXBPS != 2000.0/11 || value.Seconds != 11 || *value.RXPeak != 1000 {
		t.Fatal(value)
	}
	merged := summarize([]realtimeSnapshot{summarize([]realtimeSnapshot{a}), summarize([]realtimeSnapshot{b})}).Values[0]
	if *merged.RXBPS != *value.RXBPS || *merged.RXPeak != 1000 {
		t.Fatal("overview changed weights or hid peak")
	}
}

func TestSecondHistoryClockRewindAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clock.sqlite")
	open := func() *secondHistory {
		t.Helper()
		h, err := openSecondHistory(path)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	write := func(h *secondHistory, at, value float64) {
		t.Helper()
		if err := h.append(historyFrame(at, value)); err != nil {
			t.Fatal(err)
		}
	}
	closeHistory := func(h *secondHistory) {
		t.Helper()
		if err := h.close(); err != nil {
			t.Fatal(err)
		}
	}
	h := open()
	write(h, 1000, 1)
	write(h, 1001, 2)
	write(h, 1002, 3)
	closeHistory(h)
	h = open()
	write(h, 1000, 4)
	write(h, 990, 5)
	write(h, 1002, 6)
	for _, stage := range []string{"live", "reopened"} {
		if stage == "reopened" {
			closeHistory(h)
			h = open()
		}
		points, _, err := h.window(context.Background(), 980, 1010)
		if err != nil {
			t.Fatal(err)
		}
		times := []float64{990, 1000, 1000, 1001, 1002, 1002}
		values := []float64{5, 1, 4, 2, 3, 6}
		if len(points) != len(times) {
			t.Errorf("%s retained %d of %d observations", stage, len(points), len(times))
			continue
		}
		for i, p := range points {
			if p.At != times[i] || *p.Values[0].RXBPS != values[i] {
				t.Errorf("%s observation %d: %v", stage, i, p)
			}
		}
	}
	closeHistory(h)
}

func TestSecondHistoryUpgradesLegacyBoundsAtomically(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.sqlite")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, err = db.Exec("CREATE TABLE seconds(start REAL PRIMARY KEY, finish REAL NOT NULL, data BLOB NOT NULL, summary BLOB NOT NULL); CREATE INDEX seconds_finish ON seconds(finish)")
	if err != nil {
		t.Fatal(err)
	}
	packed, summary, err := encodeHistoryBlock([]realtimeSnapshot{historyFrame(1000, 1), historyFrame(1200, 2), historyFrame(990, 3), historyFrame(1020, 4)})
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec("INSERT INTO seconds VALUES(?,?,?,?)", 1000, 1020, packed, summary)
	if err != nil {
		t.Fatal(err)
	}
	// Put the failure after a completed copy/delete batch. Rollback must
	// restore rows whose original pages were already reused.
	_, err = db.Exec(`WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<128)
 INSERT INTO seconds SELECT 2000+i,2000+i,?,? FROM n`, packed, summary)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec("INSERT INTO seconds VALUES(?,?,?,?)", 1500, 1500, []byte("truncated"), summary)
	if err != nil {
		t.Fatal(err)
	}
	if h, err := openSecondHistory(path); err == nil {
		h.close()
		t.Fatal("accepted truncated legacy block")
	}
	var count int
	if err := db.QueryRow("SELECT count(*) FROM seconds").Scan(&count); err != nil || count != 130 {
		t.Fatalf("migration rollback: %v rows %d", err, count)
	}
	if _, err = db.Exec("DELETE FROM seconds WHERE start>=1500"); err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		h, err := openSecondHistory(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct{ at, value float64 }{{990, 3}, {1000, 1}, {1020, 4}, {1200, 2}} {
			points, _, err := h.window(context.Background(), tc.at, tc.at)
			if err != nil || len(points) != 1 || *points[0].Values[0].RXBPS != tc.value {
				t.Fatalf("migration point %v: %v %v", tc, points, err)
			}
		}
		if err = h.close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSecondHistoryRepeatedClockBoundsAndOverview(t *testing.T) {
	h, err := openSecondHistory(filepath.Join(t.TempDir(), "same.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	// Repeated stamps must not leave an ever-growing unflushed minute.
	for i := 0; i < 130; i++ {
		if err := h.append(historyFrame(2000, float64(i))); err != nil {
			t.Fatal(err)
		}
		if len(h.tail) > secondsPerBlock || h.pending >= 10 {
			t.Fatalf("tail=%d pending=%d", len(h.tail), h.pending)
		}
	}
	if err := h.append(historyFrame(1200, 777)); err != nil {
		t.Fatal(err)
	}
	frames, _, err := h.window(context.Background(), 1000, 4000)
	if err != nil || len(frames) != 2 {
		t.Fatalf("overview %v, %v", frames, err)
	}
	if frames[0].At != 1200 || *frames[0].Values[0].RXBPS != 777 || frames[1].At != 2000 || *frames[1].Values[0].RXBPS != 64.5 || frames[1].Values[0].Seconds != 130 {
		t.Fatalf("overview timestamps or weights: %v", frames)
	}
}
