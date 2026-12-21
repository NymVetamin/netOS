package qos

import (
	"context"
	"strings"
	"testing"

	"github.com/netos-router/netos/internal/config"
)

func TestUploadOnlyRateUpdatePreservesQueues(t *testing.T) {
	for _, mode := range []string{"rate", "unchanged", "unknown root", "extra class", "wrong MAC", "missing ingress"} {
		t.Run(mode, func(t *testing.T) {
			outputs := map[string]string{
				"tc -j qdisc show dev lan0":               `[{"kind":"noqueue","handle":"0:","root":true,"refcnt":2,"options":{}},{"kind":"ingress","handle":"ffff:","parent":"ffff:fff1","options":{}}]`,
				"tc -j class show dev lan0":               `[]`,
				"tc -j filter show dev lan0 parent ffff:": `[{"protocol":"all","pref":100,"kind":"flower","chain":0,"options":{"handle":1,"keys":{"src_mac":"02:00:00:00:00:02"},"not_in_hw":true,"actions":[{"order":1,"kind":"police","index":1,"control_action":{"type":"drop"},"overhead":0,"ref":1,"bind":1}]}}]`,
				"tc filter show dev lan0 parent ffff:":    "filter protocol all pref 100 flower src_mac 02:00:00:00:00:02 action police rate 1000kbit burst 64Kb mtu 64Kb",
			}
			client := config.Client{MAC: "02:00:00:00:00:02", UpKbit: 500}
			switch mode {
			case "unchanged":
				client.UpKbit = 1000
			case "unknown root":
				outputs["tc -j qdisc show dev lan0"] = strings.ReplaceAll(outputs["tc -j qdisc show dev lan0"], "noqueue", "fq_codel")
			case "extra class":
				outputs["tc -j class show dev lan0"] = `[{"class":"htb","handle":"1:1"}]`
			case "wrong MAC":
				client.MAC = "02:00:00:00:00:03"
			case "missing ingress":
				outputs["tc -j qdisc show dev lan0"] = `[{"kind":"noqueue","handle":"0:","root":true,"options":{}}]`
			}
			runner := &fakeRunner{outputs: outputs}
			ok, err := New(runner, t.TempDir()).updateClientRates(context.Background(), clientInterface{Name: "lan0", Upload: []config.Client{client}})
			if err != nil || ok != (mode == "rate" || mode == "unchanged") {
				t.Fatalf("handled=%v err=%v", ok, err)
			}
			mutations := 0
			for _, command := range runner.commands {
				if strings.Contains(command, " replace ") {
					mutations++
					if !strings.HasPrefix(command, "tc filter replace ") {
						t.Fatal(command)
					}
				}
				if strings.Contains(command, " del ") {
					t.Fatal(command)
				}
			}
			want := 0
			if mode == "rate" {
				want = 1
			}
			if mutations != want {
				t.Fatalf("mutations=%d want=%d", mutations, want)
			}
		})
	}
}

// The pre-fq_codel topology (FIFO client leaves) must be rebuilt,
// not patched in place, so an upgraded router gains AQM on its next apply.
func TestDownloadRateUpdateRequiresFQCodelLeaves(t *testing.T) {
	const (
		root = `{"kind":"htb","handle":"1:","root":true,"refcnt":2,"options":{"r2q":10,"default":"0x1","direct_packets_stat":0,"direct_qlen":1000}}`
		leaf = `{"kind":"fq_codel","handle":"8002:","parent":"1:10","options":{"limit":10240,"flows":1024,"quantum":1514,"target":4999,"interval":99999,"memory_limit":33554432,"ecn":true,"drop_batch":64}}`
		// Captured from iproute2 6.15 on Debian 13.
		classes = `[{"class":"htb","handle":"1:10","parent":"1:1","leaf":"0x8002","prio":0,"rate":625000,"ceil":625000,"burst":32768,"cburst":1600},{"class":"htb","handle":"1:1","root":true,"rate":1250000000,"ceil":1250000000,"burst":1680,"cburst":1680}]`
		filters = `[{"protocol":"all","pref":100,"kind":"flower","chain":0},{"protocol":"all","pref":100,"kind":"flower","chain":0,"options":{"handle":1,"keys":{"dst_mac":"02:00:00:00:00:02"},"classid":"1:10","not_in_hw":true}}]`
	)
	for _, tt := range []struct {
		name, qdiscs, classes string
		ok                    bool
	}{
		{"current", "[" + root + "," + leaf + "]", classes, true},
		{"active fq_codel flows", "[" + root + "," + leaf + "]", strings.TrimSuffix(classes, "]") + `,{"class":"fq_codel","handle":"8002:29","parent":"8002:"},{"class":"fq_codel","handle":"8002:ab","parent":"8002:"}]`, true},
		{"client leaf FIFO", "[" + root + "]", classes, false},
		{"fq_codel on unknown class", "[" + root + "," + strings.Replace(leaf, `"1:10"`, `"1:11"`, 1) + "]", classes, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			runner := &fakeRunner{outputs: map[string]string{
				"tc -j qdisc show dev lan0":            tt.qdiscs,
				"tc -j class show dev lan0":            tt.classes,
				"tc -j filter show dev lan0 parent 1:": filters,
			}}
			client := config.Client{MAC: "02:00:00:00:00:02", DownKbit: 6000}
			updates, ok := New(runner, t.TempDir()).clientRateUpdates(context.Background(), clientInterface{Name: "lan0", Download: []config.Client{client}})
			if ok != tt.ok || (ok && len(updates) != 1) {
				t.Fatalf("ok=%v updates=%v", ok, updates)
			}
		})
	}
}
