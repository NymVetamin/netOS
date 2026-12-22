// Итог доступа «кто куда может ходить» для матрицы в «Защите сети».
//
// Считается в том же порядке, в каком backend/internal/subsys/firewall
// строит цепочки: изоляция сегментов, правила без зоны, правила зоны
// источника, проброшенные порты, запрет между сегментами по умолчанию,
// политика зоны. Для новых соединений: правила только для established,
// related или invalid на итог не влияют. Правило с портами, протоколом,
// расписанием или частью подсети решает не за весь трафик пары, поэтому даёт
// «частично». Модуль без зависимостей: его проверяют тесты в tests/.

export type Verdict = "y" | "n" | "p";

export type Access = {
  verdict: Verdict;
  // Что решает итог: правило, изоляция или политика зоны.
  reason: string;
  // Исключения — правила, решающие только часть трафика иначе, чем итог.
  exceptions: string[];
};

export type Entity = {
  id: string;
  title: string;
  kind: "segment" | "zone" | "router";
  zone: string;
  ifaces: string[];
  subnet?: Subnet;
  isolated?: boolean;
  vpn?: boolean;
};

export type Matrix = {
  sources: Entity[];
  destinations: Entity[];
  // cells[i][j] — из sources[i] в destinations[j]; null — та же точка.
  cells: (Access | null)[][];
};

type AddressRange = { first: number; last: number };
type ParsedAddresses = Map<string, { nets: Subnet[]; ranges: AddressRange[] } | null>;

type RuleGroups = { in: any[]; forward: any[] };

// The caller has already selected the chain and the NEW connection state.
// Logging, counters and rule names do not affect which packets terminate here.
function firstMatchingRules(rules: any[], seen: Set<string>, global?: Set<string>): any[] {
  return rules.filter(r => {
    const key = JSON.stringify([
      r.interface || "", r.out_interface || "", r.dst_zone || "", r.protocol || "any",
      r.src_ip || "", r.dst_ip || "", r.src_ipset || "", r.dst_ipset || "",
      r.src_mac || "", r.src_port || "", r.dst_port || "", r.schedule || null,
    ]);
    if (seen.has(key) || global?.has(key)) return false;
    seen.add(key);
    return true;
  });
}

type Subnet = { net: number; bits: number };

export function accessMatrix(config: any, zoneIfaces: Record<string, string[]>): Matrix {
  const byID = new Map<string, string>((config.interfaces || []).map((i: any) => [i.id, i.name]));
  const zones: any[] = config.firewall?.zones || [];
  const segments: Entity[] = (config.networks || [])
    .filter((n: any) => n.enabled)
    .map((n: any) => ({
      id: `segment:${n.id}`,
      title: n.name || n.id,
      kind: "segment" as const,
      zone: n.zone || "lan",
      ifaces: [byID.get(n.interface) || n.interface],
      subnet: parseCIDR(n.router_address),
      isolated: !!n.isolated,
    }));
  const vpnSegments: Entity[] = (config.vpn_servers || []).filter((s: any) => s.enabled).map((s: any) => ({
    id: `vpn:${s.id}`, title: s.name || s.id, kind: "segment" as const, zone: "vpn", vpn: true,
    ifaces: s.type === "wireguard" ? [`wg-srv${s.index}`] : s.type === "ikev2" ? [`xfrm-srv${s.index}`] : s.type === "ocserv" ? [`vpns${s.index}+`] : s.type === "l2tp" ? [`pp${s.index}-+`] : [],
    subnet: parseCIDR(s.subnet), isolated: !!s.isolated,
  }));
  const zoneEntity = (name: string): Entity[] => {
    const zone = zones.find((z) => z.name === name);
    if (!zone || !(zoneIfaces[name] || []).length) return [];
    return [{ id: `zone:${name}`, title: zone.title || name, kind: "zone", zone: name, ifaces: zoneIfaces[name] }];
  };
  const internet = zoneEntity("wan");
  const vpn = vpnSegments.length ? vpnSegments : zoneEntity("vpn");
  const router: Entity = { id: "router", title: "Роутер", kind: "router", zone: "", ifaces: [] };

  const sources = [...segments, ...vpn, ...internet];
  const destinations = [...internet, ...segments, ...vpn, router];
  const globalRules: RuleGroups = { in: [], forward: [] };
  const zoneRules = new Map<any, RuleGroups>();
  // The generator inserts HTTP-01 before saved global rules (Config.UsesACME).
  if (sources.length && config.firewall?.enabled && (
    config.system?.panel?.tls?.mode === "acme" || (config.vpn_servers || []).some((server: any) =>
      server.enabled && server.config?.tls?.mode === "acme" && (server.type === "ocserv" ||
        server.type === "xray" && ["vless", "trojan", "hysteria"].includes(server.config?.protocol)))
  )) globalRules.in.push({ name: "ACME HTTP-01", action: "accept", protocol: "tcp", dst_port: "80" });
  if (sources.length && config.firewall?.enabled) for (const r of config.firewall.rules || []) {
    if (!r.enabled || r.action === "continue" || !appliesToNew(r)) continue;
    if (r.zone === "global") {
      if (r.flow === "in" || r.flow === "any") globalRules.in.push(r);
      if (r.flow === "forward" || r.flow === "any") globalRules.forward.push(r);
      continue;
    }
    if (r.flow !== "in" && r.flow !== "forward") continue;
    let group = zoneRules.get(r.zone);
    if (!group) { group = { in: [], forward: [] }; zoneRules.set(r.zone, group); }
    group[r.flow as "in" | "forward"].push(r);
  }
  for (const flow of ["in", "forward"] as const) {
    const global = new Set<string>();
    globalRules[flow] = firstMatchingRules(globalRules[flow], global);
    for (const group of zoneRules.values()) {
      group[flow] = firstMatchingRules(group[flow], new Set(), global);
    }
  }
  const parsedAddresses: ParsedAddresses = new Map();
  const setSpecs = new Map<string, string | undefined>();
  const setSpec = (id: string): string | undefined => {
    if (!setSpecs.has(id)) {
      const entries: string[] = (config.firewall?.ipsets || []).find((s: any) => s.id === id)?.entries || [];
      setSpecs.set(id, entries.length ? entries.join(",") : undefined);
    }
    return setSpecs.get(id);
  };
  const cells = sources.map((src) =>
    destinations.map((dst) => (src.id === dst.id ? null : evaluate(config, src, dst, segments, globalRules, zoneRules, parsedAddresses, setSpec))),
  );
  return { sources, destinations, cells };
}

function evaluate(config: any, src: Entity, dst: Entity, segments: Entity[], globalRules: RuleGroups, zoneRules: Map<any, RuleGroups>, parsedAddresses: ParsedAddresses, setSpec: (id: string) => string | undefined): Access {
  const fw = config.firewall || {};
  if (!fw.enabled) return { verdict: "y", reason: "файрволл выключен", exceptions: [] };

  const flow = dst.kind === "router" ? "in" : "forward";
  const partial: { accept: boolean; text: string }[] = [];
  if (flow === "in" && config.samba?.enabled) {
    const local = src.kind === "segment" && (config.samba.networks || []).includes(src.id.replace("segment:", ""));
    const vpn = src.vpn ? (config.samba.vpns || []).includes(src.id.slice(4)) : src.zone === "vpn" && (config.samba.vpns || []).length > 0;
    partial.push({ accept: !!(local || vpn), text: local || vpn ? "Samba: TCP 445, выбранные сети и VPN-серверы, требуется пароль" : "Samba: доступ из этой сети запрещён" });
    if (vpn && !src.vpn) partial.push({ accept: false, text: "Samba: остальные VPN-серверы не имеют доступа" });
  }
  const finish = (accept: boolean, reason: string): Access => {
    const exceptions = partial.filter((p) => p.accept !== accept).map((p) => p.text);
    return { verdict: exceptions.length ? "p" : accept ? "y" : "n", reason, exceptions };
  };

  // Правило решает целиком, частично или не касается пары вовсе.
  const walk = (list: any[]): Access | null => {
    for (const r of list) {
      const match = matchRule(r, src, dst, flow, segments, setSpec, parsedAddresses);
      if (match === "none") continue;
      const accept = r.action === "accept";
      if (match === "part") partial.push({ accept, text: `«${r.name}»${conditions(r)}` });
      else return finish(accept, `правило «${r.name}»`);
    }
    return null;
  };

  if (flow === "forward" && src.kind === "segment" && dst.kind === "segment" && (src.isolated || dst.isolated)) {
    return finish(false, `изоляция сегмента «${src.isolated ? src.title : dst.title}»`);
  }

  const global = walk(globalRules[flow]);
  if (global) return global;

  const zone = (fw.zones || []).find((z: any) => z.name === src.zone);
  if (!zone) return finish(false, `зона «${src.zone}» не описана — ядро отбрасывает`);



  const own = walk(zoneRules.get(src.zone)?.[flow] || []);
  if (own) return own;

  if (flow === "forward" && src.zone === "wan" && dst.subnet) {
    for (const n of fw.nat || []) {
      const target = n.enabled && n.direction === "destination" ? parseCIDR(n.dest_ip) : undefined;
      if (target && within(target, dst.subnet)) {
        partial.push({ accept: true, text: `проброс «${n.name}»: ${String(n.protocol || "").toUpperCase()} ${n.ext_port} → ${n.dest_ip}` });
      }
    }
  }
  if (flow === "in" && src.zone === "wan") {
    for (const s of config.vpn_servers || []) {
      if (s.enabled) partial.push({ accept: true, text: `VPN-сервер «${s.name}»` });
    }
  }

  if (flow === "forward" && src.kind === "segment" && dst.kind === "segment" && !src.vpn && !dst.vpn) {
    return finish(false, "сегменты по умолчанию не видят друг друга");
  }
  return finish(zone.policy === "accept", `политика зоны «${zone.title || zone.name}»`);
}

// Правила для уже установленных соединений (ответы) и некорректных пакетов не
// решают, можно ли открыть новое соединение.
function appliesToNew(r: any): boolean {
  const states = String(r.conn_state || "").toLowerCase().split(",").map((s) => s.trim()).filter(Boolean);
  return states.length === 0 || states.includes("new");
}

function matchRule(r: any, src: Entity, dst: Entity, flow: string, segments: Entity[], setSpec: (id: string) => string | undefined, parsedAddresses: ParsedAddresses): "full" | "part" | "none" {
  let part = false;

  if (flow === "forward" && r.dst_zone && r.dst_zone !== dst.zone) return "none";

  if (r.interface) {
    const match = matchInterfaces(r.interface, src.ifaces);
    if (match === "none") return "none";
    if (match === "part") part = true;
  }

  if (r.out_interface) {
    // DstZone expansion in the generator selects exact output names first.
    const match = r.dst_zone ? (dst.ifaces.includes(r.out_interface) ? (dst.ifaces.length > 1 ? "part" : "full") : "none")
      : matchInterfaces(r.out_interface, dst.ifaces);
    if (match === "none") return "none";
    if (match === "part") part = true;
  }

  const from = side(r.src_ip, src, [], parsedAddresses);
  if (from === "none") return "none";
  const to = flow === "in" ? (r.dst_ip ? "part" : "full") : side(r.dst_ip, dst, segments, parsedAddresses);
  if (to === "none") return "none";
  if (from === "part" || to === "part") part = true;

  for (const [id, entity] of [[r.src_ipset, src], [r.dst_ipset, dst]] as [string, Entity][]) {
    if (!id) continue;
    const spec = setSpec(id);
    if (spec === undefined) return "none";
    const match = entity.kind === "router" ? "part" : side(spec, entity, segments, parsedAddresses);
    if (match === "none") return "none";
    if (match === "part") part = true;
  }

  if ((r.protocol && r.protocol !== "any") || r.src_port || r.dst_port || r.src_mac || r.schedule) part = true;
  return part ? "part" : "full";
}

function matchInterfaces(pattern: string, interfaces: string[]): "full" | "part" | "none" {
  if (typeof pattern !== "string") return "none";
  const prefix = pattern.endsWith("+");
  const name = prefix ? pattern.slice(0, -1) : pattern;
  let any = false, all = interfaces.length > 0;
  for (const iface of interfaces) {
    if (typeof iface !== "string") { all = false; continue; }
    const group = iface.endsWith("+");
    const current = group ? iface.slice(0, -1) : iface;
    const full = prefix ? current.startsWith(name) : !group && current === name;
    const overlap = full || group && name.startsWith(current);
    any ||= overlap;
    all &&= full;
  }
  return all ? "full" : any ? "part" : "none";
}

// side сравнивает адрес из правила с точкой матрицы. Про зоны без подсети
// (интернет, VPN) доказать ничего нельзя — такое условие сужает правило.
function side(spec: string, entity: Entity, segments: Entity[], parsedAddresses: ParsedAddresses): "full" | "part" | "none" {
  if (!spec) return "full";
  const key = String(spec);
  let parsed = parsedAddresses.get(key);
  if (parsed === undefined) {
    parsed = parseAddressList(key);
    parsedAddresses.set(key, parsed);
  }
  if (!parsed) return "part";
  if (entity.subnet) {
    const { net, bits } = entity.subnet;
    const last = net + 2 ** (32 - bits) - 1;
    const ranges = parsed.ranges;
    // First range whose end reaches the start of the segment.
    let lo = 0, hi = ranges.length;
    while (lo < hi) {
      const mid = Math.floor((lo + hi) / 2);
      if (ranges[mid].last < net) lo = mid + 1;
      else hi = mid;
    }
    const range = ranges[lo];
    if (!range || range.first > last) return "none";
    return range.first <= net && range.last >= last ? "full" : "part";
  }
  // Адрес внутри одного из сегментов в интернет или VPN не ведёт.
  if (parsed.nets.every(n => segments.some(s => s.subnet && within(n, s.subnet)))) return "none";
  return "part";
}

function conditions(r: any): string {
  const parts: string[] = [];
  if (r.protocol && r.protocol !== "any") parts.push(String(r.protocol).toUpperCase() + (r.dst_port ? ` ${r.dst_port}` : ""));
  else if (r.dst_port) parts.push(`порт ${r.dst_port}`);
  if (r.src_ip) parts.push(`из ${r.src_ip}`);
  if (r.dst_ip) parts.push(`в ${r.dst_ip}`);
  if (r.src_ipset || r.dst_ipset) parts.push("по набору адресов");
  if (r.src_mac) parts.push(`MAC ${r.src_mac}`);
  if (r.schedule) parts.push("по расписанию");
  return parts.length ? `: ${parts.join(", ")}` : "";
}

// --- IPv4 ---

// parseCIDR разбирает «10.0.0.1/24» или «10.0.0.1» и приводит адрес к адресу
// сети: адрес интерфейса роутера «192.168.10.1/24» означает подсеть.
export function parseCIDR(text: string): Subnet | undefined {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/.exec(String(text || "").trim());
  if (!m) return undefined;
  const octets = m.slice(1, 5).map(Number);
  const bits = m[5] === undefined ? 32 : Number(m[5]);
  if (octets.some((o) => o > 255) || bits > 32) return undefined;
  const ip = ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
  return { net: (ip & mask(bits)) >>> 0, bits };
}

function mask(bits: number): number {
  return bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
}

// within: вся подсеть a лежит внутри b.
export function within(a: Subnet, b: Subnet): boolean {
  return a.bits >= b.bits && ((a.net & mask(b.bits)) >>> 0) === b.net;
}

function parseAddressList(spec: string) {
  const nets: Subnet[] = [];
  for (const item of spec.split(",")) {
    const subnet = parseCIDR(item.trim());
    if (!subnet) return null;
    nets.push(subnet);
  }
  nets.sort((a, b) => a.net - b.net);
  const ranges: AddressRange[] = [];
  for (const { net, bits } of nets) {
    const last = net + 2 ** (32 - bits) - 1;
    const previous = ranges[ranges.length - 1];
    if (previous && net <= previous.last + 1) previous.last = Math.max(previous.last, last);
    else ranges.push({ first: net, last });
  }
  return { nets, ranges };
}
