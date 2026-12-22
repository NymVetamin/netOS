import { useEffect, useMemo, useState } from "react";
import { formatBytes } from "../api";
import { CopyButton } from "../CopyButton";
import { newID } from "../id";
import { useStatusPolling } from "../StatusPollingContext";
import { Arrivals, farSideConfig, nextTunnel, peerAddress, publicAddress, trackArrivals, tunnelActivity, tunnelInterface, tunnelUplinks } from "../tunnels";
import { Badge, Card, Empty, Field, Notice, openOnCreate, Row, Rows, Switch } from "../ui";

type Patch = (mutate: (draft: any) => void) => void;

export function TunnelSection({ config, patch }: { config: any; patch: Patch }) {
  const tunnels: any[] = config.tunnels || [];
  const statusPolling = useStatusPolling();
  const [live, setLive] = useState<{ links: Record<string, any>; wans: any[]; arrivals: Record<string, Arrivals>; at: number } | null>(null);
  const [copyError, setCopyError] = useState("");
  const present = tunnels.length > 0;
  useEffect(() => {
    if (!present) return;
    let active = true;
    const unsubscribe = statusPolling.subscribe(5000, false, request => {
      void request.then((status) => {
        if (!active) return;
        const at = Date.now();
        const links: any[] = status.interfaces || [];
        setLive((previous) => ({
          links: Object.fromEntries(links.map((link) => [link.name, link])),
          wans: status.wans || [],
          arrivals: Object.fromEntries(links.map((link) => [link.name, trackArrivals(previous?.arrivals[link.name], link.rx_packets, at)])),
          at,
        }));
      }).catch(() => { if (active) setLive(null); });
    });
    return () => { active = false; unsubscribe(); };
  }, [statusPolling, present]);

  // У туннеля нет рукопожатия: «подключён» ядро не знает. Честный признак
  // жизни другой стороны — пришедшие от неё пакеты.
  const state = (tunnel: any) => {
    if (!tunnel.enabled) return <Badge>выключен</Badge>;
    if (!live) return <Badge>нет данных</Badge>;
    const link = live.links[tunnelInterface(tunnel)];
    if (!link?.up) return <Badge tone="warn">не поднят</Badge>;
    const activity = tunnelActivity(live.arrivals[link.name], live.at);
    if (activity === "arriving") return <Badge tone="ok">пакеты приходят</Badge>;
    return activity === "idle"
      ? <Badge><span title="Раньше пакеты приходили, сейчас новых нет: туннель простаивает или другая сторона пропала">новых пакетов нет</span></Badge>
      : <Badge tone="warn"><span title="С другой стороны не пришло ни одного пакета: проверьте её настройку и firewall">тишина</span></Badge>;
  };
  const traffic = (tunnel: any) => {
    const link = tunnel.enabled && live?.links[tunnelInterface(tunnel)];
    return link ? `↓ ${formatBytes(link.rx_bytes)}  ↑ ${formatBytes(link.tx_bytes)}` : "—";
  };

  const uplinkOf = useMemo(() => tunnelUplinks(config, live?.wans || []), [config, live?.wans]);
  const routedInterfaces = new Set((config.routing?.static || []).map((r: any) => r.interface));

  return (
    <Card
      tight
      title="Туннели"
      subtitle="Прямая связь с другой машиной по GRE или IPIP. Трафик не шифруется"
      actions={
        <button className="btn sm" onClick={() => {
          const id = newID("tunnel");
          openOnCreate(id);
          patch((d) => { d.tunnels = [...(d.tunnels || []), nextTunnel(d.tunnels || [], id)]; });
        }}>Добавить</button>
      }
    >
      {!present ? <Empty>Туннелей нет.</Empty> : (
        <Rows cols={["Туннель", "Другая сторона", "Адрес в туннеле", "Трафик", "Состояние"]}>
          {tunnels.map((t, idx) => {
            const set = (field: string, value: any) => patch((d) => { d.tunnels[idx][field] = value; });
            const name = tunnelInterface(t);
            const peer = peerAddress(t.address || "");
            const mtu = t.mtu || (t.enabled && live?.links[name]?.mtu) || (t.type === "ipip" ? 1480 : 1476);
            const uplink = uplinkOf(t);
            const router = publicAddress(uplink?.address || "");
            const routed = routedInterfaces.has(name);
            return (
              <Row
                key={t.id}
                id={t.id}
                icon="cable"
                className="subcard"
                cells={[<strong>{t.name}</strong>, <span className="mono">{t.remote || "—"}</span>, <span className="mono">{t.address || "—"}</span>, <span className="mono">{traffic(t)}</span>, state(t)]}
                toggle={<Switch checked={t.enabled} label="" ariaLabel={t.name} onChange={(v) => set("enabled", v)} />}
              >
                <div className="form-grid">
                  <Field label="Название"><input type="text" value={t.name} onChange={(e) => set("name", e.target.value)} /></Field>
                  <Field label="Тип" hint="Должен совпадать на обеих сторонах. GRE — обычный выбор; IPIP на 4 байта легче, но не везде доходит">
                    <select value={t.type} onChange={(e) => set("type", e.target.value)}>
                      <option value="gre">GRE</option><option value="ipip">IPIP</option>
                    </select>
                  </Field>
                  <Field label="Внешний адрес другой стороны" hint="IPv4-адрес машины в интернете">
                    <input type="text" className="mono" placeholder="203.0.113.5" value={t.remote} onChange={(e) => set("remote", e.target.value.trim())} />
                  </Field>
                  <Field label="Адрес роутера в туннеле" hint={peer ? `Другой стороне достанется ${peer}` : "Адрес с маской, например 10.255.255.1/30"}>
                    <input type="text" className="mono" value={t.address} onChange={(e) => set("address", e.target.value.trim())} />
                  </Field>
                  <Field label="Доверие" hint="Какие правила файрвола действуют для другой стороны. «Как интернет» — те же, что для аплинка">
                    <select value={t.zone} onChange={(e) => set("zone", e.target.value)}>
                      {(config.firewall?.zones || []).map((z: any) => <option key={z.name} value={z.name}>{z.name === "wan" ? "Как интернет" : z.title || z.name}</option>)}
                    </select>
                  </Field>
                  {(config.multiwan?.enabled || t.wan) && (
                    <Field label="Аплинк" hint="Другая сторона знает роутер по одному адресу, поэтому туннель лучше закрепить">
                      <select value={t.wan || ""} onChange={(e) => set("wan", e.target.value || undefined)}>
                        <option value="">Текущий основной</option>
                        {(config.wans || []).map((w: any) => <option key={w.id} value={w.id}>{w.name || w.id}{w.enabled ? "" : " — выключен"}</option>)}
                      </select>
                    </Field>
                  )}
                  <Field label="MTU" hint="Пусто — рассчитать по аплинку">
                    <input type="number" min={576} max={9000} value={t.mtu || ""} onChange={(e) => set("mtu", Number(e.target.value) || undefined)} />
                  </Field>
                </div>
                <div style={{ marginTop: "0.8rem" }}><Notice hint tone="info" title="Как пустить трафик в туннель">
                  Сеть за другой стороной: добавьте статический маршрут через {name}. WireGuard внутри туннеля: укажите в его канале адрес сервера {peer.split("/")[0] || "другой стороны"} и MTU не больше {mtu - 60}.
                </Notice></div>
                {peer && t.remote && (
                  <Field wide label="Настройка другой стороны" hint={router ? "Команды от root для любого Linux с systemd. Если там тоже netOS — создайте такой же туннель, поменяв адреса местами" : "Внешний адрес роутера определить не удалось: впишите его сами"}>
                    <div>
                      <pre className="output">{farSideConfig(t, router, mtu)}</pre>
                      <CopyButton text={farSideConfig(t, router, mtu)} onError={setCopyError} />
                      {copyError && <div className="reason" role="alert">{copyError}</div>}
                    </div>
                  </Field>
                )}
                <div className="row-actions">
                  {routed && <span className="reason">Через {name} идёт статический маршрут: сначала удалите его</span>}
                  <button className="btn ghost sm to-right" disabled={routed} onClick={() => patch((d) => { d.tunnels = d.tunnels.filter((x: any) => x.id !== t.id); })}>Удалить</button>
                </div>
              </Row>
            );
          })}
        </Rows>
      )}
    </Card>
  );
}
