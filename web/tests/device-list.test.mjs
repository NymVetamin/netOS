import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import vm from "node:vm";
import ts from "typescript";

const exports = {};
const source = readFileSync(new URL("../src/deviceList.ts", import.meta.url), "utf8");
vm.runInNewContext(ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText, { exports });
const { localDevices, policyClientChoices } = exports;
test("policy client choices merge live, reserved and named offline clients once", () => {
 const cfg={clients:[{mac:"AA:BB:CC:DD:EE:01",name:"ТВ"},{mac:"aa:bb:cc:dd:ee:09",name:"Ноутбук"},{mac:"aa:bb:cc:dd:ee:09",name:"дубль"},{mac:""}],dhcp:{reservations:[{mac:"aa:bb:cc:dd:ee:02",ip:"192.0.2.2",hostname:"nas"}]}};
 const got=policyClientChoices([{mac:"aa:bb:cc:dd:ee:01",ip:"192.0.2.1",hostname:"tv-host"},{mac:"aa:bb:cc:dd:ee:03",ip:"192.0.2.3"}],cfg);
 assert.equal(JSON.stringify(got.map(c=>c.mac)),JSON.stringify(["aa:bb:cc:dd:ee:01","aa:bb:cc:dd:ee:03","aa:bb:cc:dd:ee:02","aa:bb:cc:dd:ee:09"]));
 assert.equal(got[0].label,"ТВ · 192.0.2.1 · aa:bb:cc:dd:ee:01");
 assert.equal(got[1].label,"192.0.2.3 · aa:bb:cc:dd:ee:03");
 assert.equal(got[3].label,"Ноутбук · aa:bb:cc:dd:ee:09");
 assert.equal(policyClientChoices([],{}).length,0);
});
test("offline reservation remains visible and live MAC merges without duplication", () => {
 const cfg={dhcp:{reservations:[{mac:"AA:BB:CC:DD:EE:FF",ip:"192.0.2.10",hostname:"saved",network:"lan"}]},networks:[{id:"lan",interface:"bridge"}],interfaces:[{id:"bridge",name:"br-lan"}]};
 const offline=localDevices([],cfg); assert.equal(offline.length,1);assert.equal(offline[0].online,false);assert.equal(offline[0].interface,"br-lan");
 const live=localDevices([{mac:"aa:bb:cc:dd:ee:ff",ip:"192.0.2.11",online:true}],cfg);
 assert.equal(live.length,1);assert.equal(live[0].ip,"192.0.2.11");assert.equal(live[0].online,true);
 assert.equal(localDevices([],{}).length,0);
});
