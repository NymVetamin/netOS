package render

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/netos-router/netos/internal/config"
)

// Пути под каталогом netOS (без пробелов) на Windows собираются с обратными слешами.
var windowsGenerated = regexp.MustCompile(`\\var\\lib\\netos\\generated\\[^\s"]*`)

var updateGolden = flag.Bool("update", false, "перезаписать эталоны testdata/golden")

// TestGoldenArtifacts сравнивает всё, что netOS сгенерировал бы для типовых
// конфигураций, с сохранёнными эталонами. Правка, задевшая чужой артефакт,
// видна здесь точным diff файла. Намеренное изменение: go test ./internal/render -run Golden -update
// и просмотреть git diff testdata/golden.
//
// Случай — каталог testdata/golden/<имя> с config.json: только отличия от
// config.Default(). Рядом лежит по файлу на каждый активный артефакт.
func TestGoldenArtifacts(t *testing.T) {
	cases, err := filepath.Glob(filepath.Join("testdata", "golden", "*", "config.json"))
	if err != nil || len(cases) == 0 {
		t.Fatalf("нет эталонных случаев: %v", err)
	}
	for _, path := range cases {
		dir := filepath.Dir(path)
		t.Run(filepath.Base(dir), func(t *testing.T) {
			got := renderGoldenCase(t, path)
			if again := renderGoldenCase(t, path); !equalArtifacts(got, again) {
				t.Fatal("два рендера одной конфигурации различаются: вывод недетерминирован")
			}
			if *updateGolden {
				writeGolden(t, dir, got)
				return
			}
			want := readGolden(t, dir)
			for name, text := range got {
				expected, ok := want[name]
				switch {
				case !ok:
					t.Errorf("новый артефакт %s (нет эталона; -update, если так и задумано)", name)
				case expected != text:
					t.Errorf("артефакт %s отличается от эталона:\n%s", name, firstDifference(expected, text))
				}
			}
			for name := range want {
				if _, ok := got[name]; !ok {
					t.Errorf("артефакт %s больше не генерируется", name)
				}
			}
		})
	}
}

func renderGoldenCase(t *testing.T, path string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(cfg); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	cfg.Normalize()
	if v := cfg.Validate(); v.HasErrors() {
		t.Fatalf("%s: конфигурация невалидна: %v", path, v)
	}
	out := map[string]string{}
	for _, artifact := range Active(cfg) {
		text, err := artifact.Render(cfg)
		if err != nil {
			t.Fatalf("render %s: %v", artifact.ID, err)
		}
		// Каталог netOS собирается через filepath.Join: на Windows, где тест
		// запускают разработчики, он печатается с обратными слешами.
		if runtime.GOOS == "windows" {
			text = windowsGenerated.ReplaceAllStringFunc(text, filepath.ToSlash)
		}
		out[artifact.ID+".golden"] = text
	}
	return out
}

func readGolden(t *testing.T, dir string) map[string]string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.golden"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		// Git на Windows может выдать файл с CRLF.
		out[filepath.Base(file)] = strings.ReplaceAll(string(data), "\r\n", "\n")
	}
	return out
}

func writeGolden(t *testing.T, dir string, artifacts map[string]string) {
	t.Helper()
	stale, _ := filepath.Glob(filepath.Join(dir, "*.golden"))
	for _, file := range stale {
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
	}
	for name, text := range artifacts {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func equalArtifacts(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// firstDifference показывает первую расходящуюся строку с соседними.
func firstDifference(want, got string) string {
	w, g := strings.Split(want, "\n"), strings.Split(got, "\n")
	i := 0
	for i < len(w) && i < len(g) && w[i] == g[i] {
		i++
	}
	line := func(lines []string, n int) string {
		if n < len(lines) {
			return lines[n]
		}
		return "<конец файла>"
	}
	var b strings.Builder
	for n := max(0, i-2); n < i; n++ {
		b.WriteString("    " + w[n] + "\n")
	}
	b.WriteString("  - " + line(w, i) + "\n  + " + line(g, i) + "\n")
	return "строка " + strconv.Itoa(i+1) + ":\n" + b.String()
}
