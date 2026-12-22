import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import vm from "node:vm";
import ts from "typescript";

const load = (name, require) => {
  const exports = {};
  const source = readFileSync(new URL(`../src/${name}.ts`, import.meta.url), "utf8");
  vm.runInNewContext(ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText, { exports, require });
  return exports;
};
const access = load("access");
const exports = load("tunnels", () => access);
const { nextTunnel, peerAddress, publicAddress, farSideConfig, ROUTER_ADDRESS, trackArrivals, tunnelActivity, tunnelUplinks } = exports;

test("the other side gets the second address of the pair", () => {
  for (const [own, peer] of [
    ["10.255.255.1/30", "10.255.255.2/30"], ["10.255.255.2/30", "10.255.255.1/30"],
    ["10.0.0.0/31", "10.0.0.1/31"], ["10.0.0.1/31", "10.0.0.0/31"],
    ["10.0.0.254/24", "10.0.0.253/24"], ["10.0.0.255/16", "10.0.1.0/16"], ["200.0.0.1/30", "200.0.0.2/30"],
    ["", ""], ["10.0.0.1", ""], ["10.0.0.1/32", ""], ["10.0.0.300/30", ""],
  ]) assert.equal(peerAddress(own), peer, own);
});

test("a new tunnel reuses a free number and its own subnet", () => {
  assert.equal(nextTunnel([], "a").address, "10.255.255.1/30");
  const next = nextTunnel([{ index: 1 }, { index: 3 }], "b");
  assert.equal(next.index, 2);
  assert.equal(next.address, "10.255.255.5/30");
  assert.equal(next.enabled, false);
  assert.equal(nextTunnel(Array.from({ length: 64 }, (_, i) => ({ index: i + 1 })), "c").address, "");
});

test("private uplink addresses are not offered to the other side", () => {
  for (const ip of ["10.1.2.3/24", "172.20.0.1", "192.168.1.5/24", "100.70.0.1", ""]) assert.equal(publicAddress(ip), "", ip);
  for (const ip of ["203.0.113.5", "172.32.0.1", "100.128.0.1"]) assert.equal(publicAddress(ip + "/24"), ip);
});

test("far side configuration mirrors the tunnel", () => {
  const tunnel = { type: "gre", address: "10.255.255.1/30" };
  const text = farSideConfig(tunnel, "203.0.113.9", 1476);
  for (const part of ["ip addr add 10.255.255.2/30 dev gre-netos", "mtu 1476 up", "type gre remote 203.0.113.9 ttl 255", "-s 203.0.113.9 -p 47"]) assert.ok(text.includes(part), part);
  // A running service must be replaced, and stopped by its old definition.
  const last = text.trim().split("\n").at(-1);
  assert.match(last, /^systemctl stop gre-netos .*; grep -qs ' 10\.255\.255\.2\/30 ' \S+\/ipip-netos\.service && systemctl disable --now ipip-netos; systemctl daemon-reload; systemctl enable --now gre-netos$/);
  assert.ok(farSideConfig({ ...tunnel, type: "ipip" }, "", 1480).includes(`type ipip remote ${ROUTER_ADDRESS}`));
});

test("tunnel state follows new packets, not the lifetime counter", () => {
  const seen = [[0, 0, "silent"], [0, 5, "silent"], [3, 10, "arriving"], [3, 35, "arriving"], [3, 41, "idle"], [4, 45, "arriving"], [1, 50, "idle"], [0, 55, "silent"]];
  let arrivals;
  for (const [rx, seconds, want] of seen) {
    const now = 1_000_000 + seconds * 1000;
    arrivals = trackArrivals(arrivals, rx, now);
    assert.equal(tunnelActivity(arrivals, now), want, `${rx} at ${seconds}`);
  }
  assert.equal(tunnelActivity(trackArrivals(undefined, 9, 1), 1), "idle");
});

test("the other side is given the address of the uplink the tunnel uses", () => {
  const wans = [{ id: "a", metric: 100 }, { id: "b", metric: 50 }, { id: "c", metric: 10 }];
  const live = [
    { id: "a", interface: "eth0", address: "198.51.100.7/24", up: true, link_up: true },
    { id: "b", interface: "eth1", address: "192.0.2.7/24", up: true, link_up: true },
    { id: "c", interface: "eth2", address: "", up: false, link_up: false },
  ];
  const pick = (tunnel, routes = [], links = live) =>
    tunnelUplinks({ wans, routing: { static: routes.map((r) => ({ enabled: true, ...r })) } }, links)({ remote: "203.0.113.5", ...tunnel })?.id;
  assert.equal(pick({}), "b");
  assert.equal(pick({ wan: "a" }), "a");
  assert.equal(pick({}, [], []), undefined);
  assert.equal(pick({ remote: "" }), undefined);
  assert.equal(pick({ remote: "198.51.100.20" }), "a", "directly connected");
  const viaA = { destination: "203.0.113.5", gateway: "198.51.100.1" };
  assert.equal(pick({}, [viaA]), "a", "by gateway");
  assert.equal(pick({}, [{ destination: "203.0.113.0/24", interface: "eth0" }]), "a", "by interface");
  assert.equal(pick({ wan: "b" }, [viaA]), "b", "a pinned tunnel does not use the main table");
  for (const other of [{ enabled: false }, { table: "backup" }, { destination: "203.0.114.0/24" }]) assert.equal(pick({}, [{ ...viaA, ...other }]), "b");
  assert.equal(pick({}, [{ destination: "203.0.113.0/24", interface: "eth1" }, viaA]), "a", "narrowest first");
  assert.equal(pick({}, [{ ...viaA, metric: 20 }, { ...viaA, gateway: "192.0.2.1", metric: 10 }]), "b", "then metric");
  assert.equal(pick({}, [{ destination: "default", interface: "eth0", metric: 60 }]), "b");
  assert.equal(pick({}, [{ destination: "default", interface: "eth0", metric: 40 }]), "a");
  const overlapping = [
    { ...live[0], address: "198.51.100.10/24" },
    { ...live[1], address: "198.51.100.130/25" },
  ];
  for (const links of [overlapping, [...overlapping].reverse()]) {
    assert.equal(pick({}, [{ ...viaA, gateway: "198.51.100.129" }], links), "b", "the gateway is in the narrower network");
    assert.equal(pick({}, [viaA], links), "a");
  }
  assert.equal(pick({}, [{ destination: "203.0.113.5", interface: "br0" }]), undefined, "not an uplink");
  assert.equal(pick({}, [{ destination: "203.0.113.5", type: "blackhole", interface: "eth0" }]), undefined);
});
