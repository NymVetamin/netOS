// Reservations remain manageable even after a device disappears from DHCP/ARP.
export function localDevices(clients: any[], config: any): any[] {
  const rows = new Map(clients.map(c => [String(c.mac).toLowerCase(), { ...c, mac: String(c.mac).toLowerCase() }]));
  let networks: Map<string, any> | undefined;
  let interfaces: Map<string, any> | undefined;
  for (const r of config.dhcp?.reservations || []) {
    const mac = String(r.mac).toLowerCase();
    if (rows.has(mac)) continue;
    if (!networks) {
      networks = new Map();
      interfaces = new Map();
      // Preserve the first match, including in an incomplete draft.
      for (const n of config.networks || []) if (!networks.has(n.id)) networks.set(n.id, n);
      for (const i of config.interfaces || []) if (!interfaces.has(i.id)) interfaces.set(i.id, i);
    }
    rows.set(mac, { mac, ip: r.ip, hostname: r.hostname, online: false, source: "reservation",
      interface: interfaces!.get(networks.get(r.network)?.interface)?.name });
  }
  return [...rows.values()];
}

// Policy source picker: known devices plus named clients that are offline now.
export function policyClientChoices(live: any[], config: any): { mac: string; label: string }[] {
  const names = new Map<string, string>();
  for (const c of config.clients || []) {
    const mac = String(c.mac || "").toLowerCase();
    if (mac && !names.has(mac)) names.set(mac, c.name || "");
  }
  const out: { mac: string; label: string }[] = [];
  const seen = new Set<string>();
  const push = (mac: string, name: string, ip: string) => {
    if (!mac || seen.has(mac)) return;
    seen.add(mac);
    out.push({ mac, label: [name, ip, mac].filter(Boolean).join(" · ") });
  };
  for (const d of localDevices(live, config)) push(d.mac, names.get(d.mac) || d.hostname || "", d.ip || "");
  for (const [mac, name] of names) push(mac, name, "");
  return out;
}

// Row labels use the first matching network; reservation validation is separate.
export function clientNetworkLookup(config: any) {
  const interfaces = new Map<string, any>();
  const byID = new Map<string, any>();
  const byInterface = new Map<string | undefined, any>();
  for (const i of config.interfaces || []) if (!interfaces.has(i.id)) interfaces.set(i.id, i);
  for (const n of config.networks || []) {
    if (!byID.has(n.id)) byID.set(n.id, n);
    const name = interfaces.get(n.interface)?.name;
    if (!byInterface.has(name)) byInterface.set(name, n);
  }
  return (networkID: string | undefined, interfaceName: string | undefined) =>
    networkID ? byID.get(networkID) : byInterface.get(interfaceName);
}
