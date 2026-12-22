import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import vm from "node:vm";
import ts from "typescript";

const exports = {};
const source = readFileSync(new URL("../src/tunnels.ts", import.meta.url), "utf8");
vm.runInNewContext(ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText, { exports });
const { nextTunnel, peerAddress, publicAddress, farSideConfig, ROUTER_ADDRESS, trackArrivals, tunnelActivity, tunnelUplink } = exports;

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
  const live = [{ id: "a", up: true }, { id: "b", up: true }, { id: "c", up: false }];
  assert.equal(tunnelUplink({}, wans, live).id, "b");
  assert.equal(tunnelUplink({ wan: "a" }, wans, live).id, "a");
  assert.equal(tunnelUplink({}, wans, []), undefined);
});
