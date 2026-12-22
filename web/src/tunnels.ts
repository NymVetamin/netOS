import { parseCIDR, within } from "./access";

// Имя интерфейса задаёт backend (config.TunnelInterface).
export const tunnelInterface = (tunnel: any): string => `tnl${tunnel.index}`;

// Новый туннель: свободный номер и своя маленькая сеть на два адреса.
export function nextTunnel(tunnels: any[], id: string) {
  const used = new Set(tunnels.map((tunnel) => tunnel.index));
  let index = 1;
  while (used.has(index)) index++;
  return {
    id, index, name: `Туннель ${index}`, enabled: false, type: "gre", remote: "", zone: "wan",
    address: index <= 64 ? `10.255.255.${4 * (index - 1) + 1}/30` : "",
  };
}

// Адрес другой стороны: второй из двух в /30 и /31, иначе соседний.
export function peerAddress(address: string): string {
  const match = /^(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d+)$/.exec(address);
  if (!match) return "";
  const [a, b, c, d, bits] = match.slice(1).map(Number);
  if (a > 255 || b > 255 || c > 255 || d > 255 || bits < 8 || bits > 31) return "";
  const size = 2 ** (32 - bits);
  const value = ((a * 256 + b) * 256 + c) * 256 + d;
  const offset = value % size;
  const peer = bits === 31 ? value - offset + (1 - offset) : offset + 1 < size - 1 ? value + 1 : value - 1;
  return [24, 16, 8, 0].map((shift) => Math.floor(peer / 2 ** shift) % 256).join(".") + `/${bits}`;
}

// Аплинк, через который уходят внешние пакеты туннеля: закреплённый, иначе по
// основной таблице, как выбирает ядро: самый узкий маршрут до другой стороны,
// при равных — с меньшей метрикой. undefined — маршрут ведёт не в аплинк.
export function tunnelUplinks(config: any, live: any[]): (tunnel: any) => any {
  const byInterface = new Map(live.map((w) => [w.interface, w]));
  const metrics = new Map((config.wans || []).map((w: any) => [w.id, w.metric || 0]));
  const connected = live.flatMap((wan) => {
    const net = wan.link_up && parseCIDR(wan.address);
    return net ? [{ net, metric: 0, wan }] : [];
  }).sort((a, b) => b.net.bits - a.net.bits); // шлюз ищется в самой узкой подсети
  const routes: { net: any; metric: any; wan: any }[] = [
    ...connected,
    ...live.filter((w) => w.up && metrics.has(w.id)).map((wan) => ({ net: { net: 0, bits: 0 }, metric: metrics.get(wan.id), wan })),
  ];
  for (const r of config.routing?.static || []) {
    if (!r.enabled || r.table && r.table !== "main") continue;
    const net = parseCIDR(r.destination === "default" ? "0.0.0.0/0" : r.destination);
    if (!net) continue;
    const gateway = parseCIDR(r.gateway);
    const wan = r.type && r.type !== "unicast" ? undefined
      : r.interface ? byInterface.get(r.interface)
      : gateway && connected.find((c) => within(gateway, c.net))?.wan;
    routes.push({ net, metric: r.metric || 0, wan });
  }
  routes.sort((a, b) => b.net.bits - a.net.bits || a.metric - b.metric);
  return (tunnel) => {
    if (tunnel.wan) return live.find((w) => w.id === tunnel.wan);
    const remote = parseCIDR(tunnel.remote);
    return remote && routes.find((r) => within(remote, r.net))?.wan;
  };
}

// Адрес, по которому роутер видно из интернета. За NAT провайдера его не узнать.
export function publicAddress(address: string): string {
  const ip = (address || "").split("/")[0];
  const [a, b] = ip.split(".").map(Number);
  const isPrivate = a === 10 || a === 172 && b >= 16 && b < 32 || a === 192 && b === 168 || a === 100 && b >= 64 && b < 128;
  return !ip || isPrivate ? "" : ip;
}

export const ROUTER_ADDRESS = "АДРЕС_ЭТОГО_РОУТЕРА";

// Счётчик пакетов накопительный: жива ли другая сторона сейчас, видно только по
// его росту между опросами. at — когда рост замечен последний раз, 0 — ни разу.
export type Arrivals = { rx: number; at: number };
export const trackArrivals = (previous: Arrivals | undefined, rx: number, now: number): Arrivals =>
  ({ rx, at: !previous || rx < previous.rx ? 0 : rx > previous.rx ? now : previous.at });

export function tunnelActivity(arrivals: Arrivals | undefined, now: number): "arriving" | "idle" | "silent" {
  if (!arrivals?.rx) return "silent";
  return arrivals.at && now - arrivals.at < 30_000 ? "arriving" : "idle";
}

// Настройка другой стороны. Служба systemd, а не /etc/network/interfaces или
// networkd: она одинаково работает при любом способе настройки сети.
// Команды выполняют и повторно, после смены настроек. Прежняя служба
// останавливается первой: disable и daemon-reload перечитали бы файл, а ей нужны старые правила. Всё одной
// строкой, чтобы ssh через сам туннель не оборвался на середине.
export function farSideConfig(tunnel: any, router: string, mtu: number): string {
  const name = `${tunnel.type}-netos`;
  const other = `${tunnel.type === "ipip" ? "gre" : "ipip"}-netos`;
  const peer = peerAddress(tunnel.address);
  const remote = router || ROUTER_ADDRESS;
  const rule = `INPUT -s ${remote} -p ${tunnel.type === "ipip" ? 4 : 47} -j ACCEPT`;
  return `cat > /etc/systemd/system/${name}.service <<'EOF'
[Unit]
Description=Tunnel to netOS
After=network.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=ip link add ${name} type ${tunnel.type} remote ${remote} ttl 255
ExecStart=ip addr add ${peer} dev ${name}
ExecStart=ip link set ${name} mtu ${mtu} up
ExecStart=-iptables -I ${rule}
ExecStopPost=-iptables -D ${rule}
ExecStopPost=-ip link del ${name}

[Install]
WantedBy=multi-user.target
EOF
systemctl stop ${name} 2>/dev/null; grep -qs ' ${peer} ' /etc/systemd/system/${other}.service && systemctl disable --now ${other}; systemctl daemon-reload; systemctl enable --now ${name}
`;
}
