import { SectionLink } from "../permissions";
import { useStatusPolling } from "../StatusPollingContext";
import { channelReferences, channelReferenceLookup, replacementChannelIDs } from "../channelReferences";
import { secretInput } from "../secrets";
import { createContext, Fragment, memo, ReactNode, useContext, useEffect, useMemo, useState } from "react";
import { api } from "../api";
import { channelComponents, channelComponentReady, channelKind, channelAWGServers } from "../channelComponents";
import { newID } from "../id";
import { policyClientChoices } from "../deviceList";
import { parseWireGuardConfig } from "../wireguardImport";
import { AMNEZIAWG_DEFAULTS } from "../amneziawg";
import { AmneziaWGFields } from "../AmneziaWGFields";
import { parseXrayLink } from "../xrayLink";
import { changeProbeType } from "../probeType";
import { channelNAT, setChannelNAT, removeChannelNAT } from "../channelNAT";
import { ListTextarea, AddMenu, Badge, Cap, Card, Empty, Field, Notice, openOnCreate, Row, Rows, Switch } from "../ui";
import { CHANNEL_ICONS, Icon } from "../icons";

type Props = {
  config: any;
  patch: (mutate: (draft: any) => void) => void;
};

const enabledChannels = (config: any) =>
  (config.channels || []).filter((channel: any) => channel.enabled);

const POLICY_DAYS = [
  ["Mon", "Пн"], ["Tue", "Вт"], ["Wed", "Ср"], ["Thu", "Чт"],
  ["Fri", "Пт"], ["Sat", "Сб"], ["Sun", "Вс"],
];

export function ChannelsPage({ config, patch }: Props) {
  const statusPolling = useStatusPolling();
  const [installed, setInstalled] = useState<Record<string, boolean> | null>(null);
  const [componentError, setComponentError] = useState(false);
  useEffect(() => {
    let active = true;
    let timer: number | undefined;
    let controller: AbortController | undefined;
    const load = async () => {
      controller = new AbortController();
      const timeout = window.setTimeout(() => controller?.abort(), 15000);
      try {
        const catalog = await api.componentStatus(channelComponents.map(c => c.id), controller.signal);
        if (active) { setInstalled(catalog.installed || {}); setComponentError(false); }
      } catch {
        if (active) { setInstalled(null); setComponentError(true); }
      } finally {
        window.clearTimeout(timeout);
        if (active) timer = window.setTimeout(load, 5000);
      }
    };
    void load();
    return () => { active = false; controller?.abort(); window.clearTimeout(timer); };
  }, []);
  const [liveChannels, setLiveChannels] = useState<any[] | null>(null);
  const [liveError, setLiveError] = useState(false);
  const liveByID = useMemo(() => {
    const byID = new Map<any, any>();
    for (const item of liveChannels || []) {
      const id = item.id;
      // Keep the first match, as Array.find did; NaN never matched ===.
      if (!Number.isNaN(id) && !byID.has(id)) byID.set(id, item);
    }
    return byID;
  }, [liveChannels]);
  useEffect(() => {
    let active = true;
    const unsubscribe = statusPolling.subscribe(5000, false, request => {
      void request.then(status => {
        if (active) { setLiveChannels(status.channels || []); setLiveError(false); }
      }).catch(() => {
        if (active) setLiveError(true);
      });
    });
    return () => { active = false; unsubscribe(); };
  }, [statusPolling]);
  const channels = config.channels || [];
  const isReferenced = useMemo(() => channelReferenceLookup(config), [config]);
  const awgServers = channelAWGServers(config);
  const policies = config.policies || [];
  const ready = (type: string) => channelComponentReady(config, installed, type);
  const openconnectInstalled = ready("openconnect");
  const xrayInstalled = ready("xray");
  const l2tpInstalled = ready("l2tp");
  const strongswanInstalled = ready("ikev2");

  const [disableID, setDisableID] = useState("");
  const [replacement, setReplacement] = useState("");
  const disabling = channels.find((c: any) => c.id === disableID);
  const replacements = disabling ? replacementChannelIDs(channels, disableID) : null;
  const dependencies = disabling ? channelReferences(config, disableID) : [];

  useEffect(() => {
    if (disableID) document.getElementById("channel-disable-choice")?.scrollIntoView({ block: "center" });
  }, [disableID]);

  function updateChannel(id: string, mutate: (channel: any) => void) {
    const current = channels.find((c: any) => c.id === id);
    if (!current) return;
    const next = structuredClone(current);
    mutate(next);
    if (current.enabled && !next.enabled && isReferenced(id)) {
      setDisableID(id);
      setReplacement("");
      return;
    }
    patch((draft) => mutate(draft.channels.find((channel: any) => channel.id === id)));
  }

  // AmneziaWG is a WireGuard channel with obfuscation; its values must match
  // the server, so they normally come from the imported .conf.
  function addWireGuard(amnezia = false) {
    if (!ready(amnezia ? "amneziawg" : "wireguard")) return;
    const id = newID("wg");
    openOnCreate(id);
    patch((draft) => {
      const used = new Set((draft.channels || []).map((channel: any) => channel.index));
      let index = 1;
      while (used.has(index)) index++;
      draft.channels.push({
        id,
        index,
        name: `${amnezia ? "AmneziaWG" : "WireGuard"} ${index}`,
        enabled: false,
        type: "wireguard",
        mode: "tun",
        fail_mode: "block",
        fallback: "",
        probe: { enabled: true, type: "icmp", targets: ["1.1.1.1"], interval: 10, timeout: 3, fail_threshold: 3, rise_threshold: 2 },
        config: {
          address: "",
          private_key: "",
          peer_public_key: "",
          preshared_key: "",
          endpoint: "",
          allowed_ips: ["0.0.0.0/0"],
          persistent_keepalive: 25,
          mtu: 1420,
          ...(amnezia ? { amneziawg: { ...AMNEZIAWG_DEFAULTS } } : {}),
        },
      });
    });
  }

  function addOpenConnect() {
    if (!ready("openconnect")) return;
    const id = newID("oc");
    openOnCreate(id);
    patch((draft) => {
      const used = new Set((draft.channels || []).map((channel: any) => channel.index));
      let index = 1;
      while (used.has(index)) index++;
      draft.channels.push({
        id, index, name: `OpenConnect ${index}`, enabled: false,
        type: "openconnect", mode: "tun", fail_mode: "block", fallback: "",
        probe: { enabled: true, type: "icmp", targets: ["1.1.1.1"], interval: 10, timeout: 3, fail_threshold: 3, rise_threshold: 2 },
        config: { server: "", username: "", password: "", protocol: "anyconnect", authgroup: "", servercert: "", mtu: 1400, no_dtls: false, no_system_trust: false },
      });
    });
  }

  function addXray() {
    if (!ready("xray")) return;
    const id = newID("xray");
    openOnCreate(id);
    patch((draft) => {
      const used = new Set((draft.channels || []).map((channel: any) => channel.index));
      let index = 1;
      while (used.has(index)) index++;
      draft.channels.push({
        id, index, name: `Xray ${index}`, enabled: false,
        type: "xray", mode: "tun", fail_mode: "block", fallback: "",
        probe: { enabled: true, type: "http", targets: ["https://www.cloudflare.com/cdn-cgi/trace"], interval: 10, timeout: 3, fail_threshold: 3, rise_threshold: 2 },
        config: { mtu: 1400, outbound: { protocol: "vless", settings: { address: "", port: 443, id: "", encryption: "none" }, streamSettings: { network: "tcp", security: "none" } } },
      });
    });
  }

  function addL2TP() {
    if (!ready("l2tp")) return;
    const id = newID("l2tp");
    openOnCreate(id);
    patch((draft) => {
      const used = new Set((draft.channels || []).map((channel: any) => channel.index));
      let index = 1;
      while (used.has(index)) index++;
      draft.channels.push({
        id, index, name: `L2TP ${index}`, enabled: false,
        type: "l2tp", mode: "tun", fail_mode: "block", fallback: "",
        probe: { enabled: true, type: "http", targets: ["https://www.cloudflare.com/cdn-cgi/trace"], interval: 10, timeout: 3, fail_threshold: 3, rise_threshold: 2 },
        config: { server: "", username: "", password: "", mtu: 1400 },
      });
    });
  }

	function addIKEv2() {
    if (!ready("ikev2")) return;
    const id = newID("ikev2");
    openOnCreate(id);
		patch((draft) => {
			const used = new Set((draft.channels || []).map((channel: any) => channel.index));
			let index = 1;
			while (used.has(index)) index++;
			draft.channels.push({
				id, index, name: `IKEv2 ${index}`, enabled: false,
				type: "ikev2", mode: "tun", fail_mode: "block", fallback: "",
				probe: { enabled: true, type: "http", targets: ["https://www.cloudflare.com/cdn-cgi/trace"], interval: 10, timeout: 3, fail_threshold: 3, rise_threshold: 2 },
				config: { server: "", server_identity: "", username: "", password: "", ca_cert: "", mtu: 1200 },
			});
		});
	}

  // В меню только те типы, чей компонент установлен: создать канал, который
  // нельзя включить, панель не даёт.
  const adders: Record<string, () => void> = { wireguard: () => addWireGuard(), amneziawg: () => addWireGuard(true), openconnect: addOpenConnect, xray: addXray, ikev2: addIKEv2, l2tp: addL2TP };
  // Тип без компонента остаётся в меню, но недоступен и помечен: так видно,
  // какие каналы бывают и что для них нужно, без отдельной плашки.
  const addItems = channelComponents.map(component => {
    const name = component.type === "ikev2" ? "IKEv2" : component.title;
    const available = ready(component.type);
    return { label: name, ariaLabel: name, icon: CHANNEL_ICONS[component.type], onSelect: adders[component.type],
      disabled: !available, note: available ? undefined : "нужен компонент" };
  });
  // Чего не хватает каналу в строке: показывается в его состоянии.
  const needFor = (type: string) => installed !== null && channelComponents.some(item => item.type === type) && !ready(type)
    ? channelComponents.find(item => item.type === type)?.title || type : null;
  const awaitingComponents = installed === null && !componentError && channelComponents.some(component =>
    (config.components || []).some((item: any) => item.id === component.id && item.installed));

  return (
    <>
      {disabling && replacements && <div id="channel-disable-choice"><Notice tone="warn" title={`Канал «${disabling.name || disabling.id}» используется`}>
        <p>Выберите, какой канал использовать вместо отключаемого.</p>
        <ul>{dependencies.map((ref, i) => <li key={i}>{ref.label}</li>)}</ul>
        <div className="form-grid"><Field label="Новый канал"><select aria-label="Новый канал вместо отключаемого" value={replacement} onChange={e => setReplacement(e.target.value)}>
          <option value="">— выберите —</option>
          {channels.filter((c: any) => replacements.has(c.id)).map((c: any) => <option key={c.id} value={c.id}>{c.name || c.id}</option>)}
        </select></Field></div>
        {replacement === "direct" && <p>Связанный трафик пойдёт напрямую, без этого VPN-канала.</p>}
        <div className="row wrap">
          <button type="button" className="btn" onClick={() => { setDisableID(""); setReplacement(""); }}>Отмена</button>
          <button type="button" className="btn danger" disabled={!replacements.has(replacement)} onClick={() => {
            patch(draft => {
              const target = draft.channels.find((c: any) => c.id === disableID);
              if (!target || !replacementChannelIDs(draft.channels, disableID).has(replacement)) return;
              for (const ref of channelReferences(draft, disableID)) ref.owner[ref.key] = replacement;
              target.enabled = false;
            });
            setDisableID(""); setReplacement("");
          }}>Переназначить и выключить</button>
        </div>
        <p className="hint">Изменения вступят в силу после применения. Можно также отменить действие и изменить назначения по отдельности.</p>
      </Notice></div>}
      <div className="page-head">
        <h1><Icon name="arrow-right-left" />Каналы и политики</h1>
        <p>Политики определяют, через какой канал направлять трафик в зависимости от источника, назначения и протокола.</p>
      </div>

      <Card
        tight
        title="Каналы"
        subtitle="Для каждого VPN-канала можно выбрать, что делать при потере связи"
        actions={!componentError && <div style={{ visibility: awaitingComponents || installed === null ? "hidden" : undefined }}>
          <AddMenu label="Добавить" items={installed === null ? [] : addItems} />
        </div>}
      >
        <div className="rows-notes">
        {componentError && <Notice tone="warn" title="Не удалось проверить компоненты">Создание и включение VPN-каналов временно недоступно. Проверка повторится автоматически.</Notice>}
        {liveError && <Notice tone="warn" title="Не удалось обновить состояние каналов">{liveChannels === null ? "Состояние пока неизвестно." : "Показаны последние полученные данные; они могут быть устаревшими."} Повторная попытка выполняется автоматически.</Notice>}
        </div>
        <NATSettings.Provider value={{config, patch, awgServers}}>
        <Live.Provider value={liveByID}>
        <NeedFor.Provider value={needFor}>
        <Rows cols={["Канал", "Тип", "Интерфейс", "Проверка", "Состояние"]}>
        {channels.map((channel: any) => <Fragment key={channel.id}>
          {channel.type === "direct" ? (
            <Row key={channel.id} icon="arrow-right-left" cells={[<strong>{channel.name}</strong>, <span className="dim">прямой</span>, "—", "—", <Badge tone="ok">активен</Badge>]} />
          ) : channel.type === "wireguard" ? (
            <WireGuardEditor
              key={channel.id}
              channel={channel}
              channels={channels}
              installed={ready(channelKind(channel, awgServers))}
              referenced={isReferenced(channel.id)}
              update={(mutate) => updateChannel(channel.id, mutate)}
              remove={() =>
                patch((draft) => {
                  draft.channels = draft.channels.filter((item: any) => item.id !== channel.id); removeChannelNAT(draft, channel.id);
                })
              }
            />
          ) : channel.type === "openconnect" ? (
            <OpenConnectEditor
              key={channel.id}
              channel={channel}
              channels={channels}
              installed={openconnectInstalled}
              referenced={isReferenced(channel.id)}
              update={(mutate) => updateChannel(channel.id, mutate)}
              remove={() => patch((draft) => { draft.channels = draft.channels.filter((item: any) => item.id !== channel.id); removeChannelNAT(draft, channel.id); })}
            />
          ) : channel.type === "xray" ? (
            <XrayEditor
              key={channel.id}
              channel={channel}
              channels={channels}
              installed={xrayInstalled}
              referenced={isReferenced(channel.id)}
              update={(mutate) => updateChannel(channel.id, mutate)}
              remove={() => patch((draft) => { draft.channels = draft.channels.filter((item: any) => item.id !== channel.id); removeChannelNAT(draft, channel.id); })}
            />
          ) : channel.type === "l2tp" ? (
            <L2TPEditor
              key={channel.id}
              channel={channel}
              channels={channels}
              installed={l2tpInstalled}
              referenced={isReferenced(channel.id)}
              update={(mutate) => updateChannel(channel.id, mutate)}
              remove={() => patch((draft) => { draft.channels = draft.channels.filter((item: any) => item.id !== channel.id); removeChannelNAT(draft, channel.id); })}
            />
		  ) : channel.type === "ikev2" ? (
			<IKEv2Editor key={channel.id} channel={channel} channels={channels} installed={strongswanInstalled}
				referenced={isReferenced(channel.id)} update={(mutate) => updateChannel(channel.id, mutate)}
				remove={() => patch((draft) => { draft.channels = draft.channels.filter((item: any) => item.id !== channel.id); removeChannelNAT(draft, channel.id); })} />
          ) : (
            <Notice key={channel.id} tone="warn" title={`Неподдерживаемый канал: ${channel.type || "без типа"}`}>
              <strong>{channel.name || channel.id}</strong>
              <p>Этот сохранённый канал нельзя включить в текущей версии. Его настройки сохранены; канал можно удалить.</p>
              {isReferenced(channel.id) && <p>Сначала уберите ссылки на канал в настройках устройств, сегментов, политик, запасных каналов, DNS и VPN-доступа.</p>}
              <button type="button" className="btn ghost sm" aria-label={`Удалить канал ${channel.name || channel.id}`} disabled={isReferenced(channel.id)} onClick={() => patch((draft) => {
                draft.channels = draft.channels.filter((item: any) => item.id !== channel.id); removeChannelNAT(draft, channel.id);
              })}>Удалить</button>
            </Notice>
          )}
        </Fragment>)}
        </Rows>
        </NeedFor.Provider>
        </Live.Provider>
        </NATSettings.Provider>
      </Card>

      <Policies config={config} patch={patch} policies={policies} />
    </>
  );
}

const TYPE_NAMES: Record<string, string> = { wireguard: "WireGuard", amneziawg: "AmneziaWG", openconnect: "OpenConnect", xray: "Xray", ikev2: "IKEv2", l2tp: "L2TP" };

// Живое состояние каналов из /api/status: его показывает строка самого канала.
const Live = createContext<ReadonlyMap<any, any> | null>(null);
const NATSettings = createContext<(Props & { awgServers: ReadonlySet<any> }) | null>(null);
// Компонент, без которого канал не работает (null — всё на месте).
const NeedFor = createContext<(type: string) => string | null>(() => null);

function ChannelRow({ channel, installed, referenced, blocked, update, remove, children }: {
  channel: any; installed: boolean; referenced: boolean; blocked?: boolean;
  update: (mutate: (channel: any) => void) => void; remove: () => void; children: ReactNode;
}) {
  const live = useContext(Live)?.get(channel.id);
  const settings = useContext(NATSettings);
  const nat = settings ? channelNAT(settings.config, channel) : null;
  const kind = channelKind(channel, settings?.awgServers);
  const need = useContext(NeedFor)(kind);
  // Пустые части не печатаются: без типа проверки строка начиналась с запятой.
  const probe = channel.probe?.enabled === false ? "выключена" : [String(channel.probe?.type || "").toUpperCase(), `каждые ${channel.probe?.interval || 10} с`].filter(Boolean).join(", ");
  // Переключатель включённого канала остаётся активным и без компонента:
  // иначе такой канал нельзя было бы выключить.
  const state = need ? <Badge tone="warn"><span title={`Установите компонент ${need} в разделе «Компоненты». Настройки канала сохранены.`}>нужен {need}</span></Badge>
    : !channel.enabled ? <Badge tone="neutral">выключен</Badge>
    : !live ? <Badge tone="ok">включён</Badge>
    : <Badge tone={live.up ? "ok" : "warn"}>{live.probe_down ? "проба не прошла" : live.up ? "поднят" : "нет связи"}</Badge>;
  return <Row as="form" className={`channel-row channel-${channel.type}`} icon={CHANNEL_ICONS[kind]} id={channel.id} data-channel-id={channel.id} onSubmit={(event: { preventDefault: () => void }) => event.preventDefault()}
    cells={[<strong>{channel.name}</strong>, TYPE_NAMES[kind] || channel.type, <span className="mono">{live?.interface || "—"}</span>, <span className="dim">{probe}</span>, state]}
    toggle={<Switch checked={!!channel.enabled} disabled={!channel.enabled && (!installed || !!blocked)} onChange={(enabled) => update((draft) => draft.enabled = enabled)} label="" ariaLabel="Использовать" />}>
    {children}
    {settings && nat?.iface && <div className="form-grid channel-nat-settings">
      <Field label="NAT канала" hint={channel.type === "xray" ? "Подмена адресов перед передачей трафика в Xray." : "Без NAT на другой стороне нужен маршрут к подсетям клиентов."}>
        <Switch label="Подменять адреса клиентов (NAT)" ariaLabel={`NAT канала ${channel.name}`} checked={nat.enabled} disabled={nat.manual}
          onChange={enabled => settings.patch(draft => setChannelNAT(draft, draft.channels.find((c: any) => c.id === channel.id), enabled))} />
        {nat.manual && <SectionLink className="hint" section="firewall">Маскарад задан ручным правилом — изменить в защите сети</SectionLink>}
      </Field>
    </div>}
    {channel.wireguard_peer ? <p className="hint">Удаление: выключите «Использовать как канал» у клиента WG-сервера.</p> : <div className="row-actions"><button type="button" className="btn ghost sm to-right" disabled={channel.enabled || referenced} onClick={remove}>Удалить</button></div>}
  </Row>;
}

function XrayEditor({ channel, channels, installed, referenced, update, remove }: {
  channel: any; channels: any[]; installed: boolean; referenced: boolean;
  update: (mutate: (channel: any) => void) => void; remove: () => void;
}) {
  const [raw, setRaw] = useState(() => JSON.stringify(channel.config?.outbound || {}, null, 2));
  const [link, setLink] = useState("");
  const [error, setError] = useState("");
  const setOutbound = (outbound: any) => {
    setRaw(JSON.stringify(outbound, null, 2));
    update((draft) => { draft.config = draft.config || {}; draft.config.outbound = outbound; });
  };
  const importLink = () => {
    try {
      setOutbound(parseXrayLink(link.trim()));
      setLink(""); setError("");
    } catch (err: any) { setError(err?.message || "Ссылка не распознана"); }
  };
  return <ChannelRow blocked={!!error} channel={channel} installed={installed} referenced={referenced} update={update} remove={remove}>
    {error && <Notice tone="warn" title="Конфигурация Xray не разобрана">{error}</Notice>}
    <div className="form-grid">
      <Field label="Название"><input value={channel.name || ""} onChange={(e) => update((draft) => draft.name = e.target.value)} /></Field>
      <Field label="MTU"><input type="number" min={576} max={9000} value={channel.config?.mtu || 1400} onChange={(e) => update((draft) => { draft.config.mtu = Number(e.target.value); })} /></Field>
      <Field label="При отказе"><select value={channel.fail_mode || "block"} onChange={(e) => update((draft) => draft.fail_mode = e.target.value)}><option value="block">Блокировать</option><option value="fallback">Запасной канал</option><option value="direct">Напрямую</option></select></Field>
      {channel.fail_mode === "fallback" && <Field label="Запасной канал"><select value={channel.fallback || ""} onChange={(e) => update((draft) => draft.fallback = e.target.value)}><option value="">Выберите канал</option>{channels.filter((item: any) => item.enabled && item.id !== channel.id).map((item: any) => <option key={item.id} value={item.id}>{item.name}</option>)}</select></Field>}
    </div>
    <section className="channel-link-import" aria-label="Импорт подключения">
      <h4>Импорт подключения из ссылки</h4>
      <p className="hint">VLESS, VMess, Trojan, Shadowsocks или Hysteria 2 — заполнить настройки подключения.</p>
      <div className="channel-link-actions"><input aria-label="Ссылка подключения" className="mono" value={link} onChange={(e) => setLink(e.target.value)} placeholder="vless://…" /><button type="button" className="btn primary" disabled={!link.trim()} onClick={importLink}>Импортировать</button></div>
    </section>
    <section className="channel-probe-settings" aria-label="Проверка канала">
      <div className="channel-probe-heading"><h4>Проверка канала</h4><Switch checked={channel.probe?.enabled !== false} label="Включена" onChange={(enabled) => update((draft) => { draft.probe = draft.probe || {}; draft.probe.enabled = enabled; })} /></div>
      {channel.probe?.enabled !== false && <><div className="form-grid">
        {channel.probe?.type === "icmp" && <Notice tone="warn" title="Выберите HTTP или TCP">ICMP получает локальный ответ Xray даже при недоступном VPN-сервере и не проверяет канал.</Notice>}
        <Field label="Тип проверки"><select value={channel.probe?.type || "tcp"} onChange={(e) => update((draft) => changeProbeType(draft.probe, e.target.value))}>{channel.probe?.type === "icmp" && <option value="icmp" disabled>ICMP (недоступно для Xray)</option>}<option value="tcp">TCP</option><option value="http">HTTP</option></select></Field>
        {channel.probe?.type === "tcp" && <>
          <Notice hint tone="info" title="Нужен ответ удалённой службы">Укажите запрос, понятный выбранной службе, и ожидаемое начало её ответа. Если служба сама присылает приветствие, запрос можно оставить пустым. Молчание до таймаута считается отказом.</Notice>
          <Field label="Запрос TCP" hint="Текст отправляется как введён, включая переводы строк. До 4096 байт."><textarea className="mono" value={channel.probe.tcp_request || ""} onChange={(e) => update((draft) => draft.probe.tcp_request = e.target.value)} /></Field>
          <Field label="Начало ответа TCP" hint="Обязательный точный текст в начале ответа удалённой службы. До 4096 байт."><textarea className="mono" value={channel.probe.tcp_response || ""} onChange={(e) => update((draft) => draft.probe.tcp_response = e.target.value)} /></Field>
        </>}
        <Field label="Цели" hint="По одной в строке"><ListTextarea className="mono" values={channel.probe?.targets || []} onValuesChange={(items) => update((draft) => draft.probe.targets = items)} /></Field>
      </div><div className="form-grid channel-probe-timing">
        <Field label="Интервал, сек"><input type="number" min={1} value={channel.probe?.interval || 10} onChange={(e) => update((draft) => draft.probe.interval = Number(e.target.value))} /></Field>
        <Field label="Таймаут, сек"><input type="number" min={1} value={channel.probe?.timeout || 3} onChange={(e) => update((draft) => draft.probe.timeout = Number(e.target.value))} /></Field>
        <Field label="Ошибок до отказа"><input type="number" min={1} value={channel.probe?.fail_threshold || 3} onChange={(e) => update((draft) => draft.probe.fail_threshold = Number(e.target.value))} /></Field>
        <Field label="Успехов до возврата"><input type="number" min={1} value={channel.probe?.rise_threshold || 2} onChange={(e) => update((draft) => draft.probe.rise_threshold = Number(e.target.value))} /></Field>
      </div></>}
    </section>
    <details className="more"><summary>Outbound Xray (JSON)</summary>
    {Object.values(channel.secrets_set || {}).some(Boolean) && <Notice hint tone="info" title="Секреты подключения сохранены">Пустые значения скрытых полей сохраняют прежние секреты. Для замены импортируйте новую ссылку или введите новое значение.
      <ul>{Object.entries(channel.secrets_set || {}).filter(([, saved]) => saved).map(([field]) => <li key={field}><span className="mono">{field}</span>: ••••••••</li>)}</ul>
    </Notice>}
    <Field label="Outbound Xray (JSON)" hint="Можно использовать любой поддержанный Xray transport: Reality, XTLS, XHTTP, WebSocket, gRPC, mKCP и другие.">
      <textarea className="mono" style={{ minHeight: 260 }} spellCheck={false} value={raw} onChange={(e) => {
        const value = e.target.value; setRaw(value);
        try { const parsed = JSON.parse(value); setError(""); update((draft) => { draft.config.outbound = parsed; }); }
        catch (err: any) { setError(err.message); }
      }} />
    </Field>
    </details>
  </ChannelRow>;
}

function IKEv2Editor({ channel, channels, installed, referenced, update, remove }: {
  channel: any; channels: any[]; installed: boolean; referenced: boolean;
  update: (mutate: (channel: any) => void) => void; remove: () => void;
}) {
  const cfg = channel.config || {};
  const setConfig = (key: string, value: unknown) => update((draft) => { draft.config = draft.config || {}; draft.config[key] = value; });
  return <ChannelRow channel={channel} installed={installed} referenced={referenced} update={update} remove={remove}>
    <div className="form-grid">
      <Field label="Название"><input value={channel.name || ""} onChange={(e) => update((draft) => draft.name = e.target.value)} /></Field>
      <Field label="VPN-сервер"><input className="mono" placeholder="vpn.example.com" value={cfg.server || ""} onChange={(e) => setConfig("server", e.target.value)} /></Field>
      <Field label="Идентификатор сервера" hint="Имя или IP из сертификата сервера"><input className="mono" placeholder="vpn.example.com" value={cfg.server_identity || ""} onChange={(e) => setConfig("server_identity", e.target.value)} /></Field>
      <Field label="EAP-логин"><input autoComplete="off" value={cfg.username || ""} onChange={(e) => setConfig("username", e.target.value)} /></Field>
      <Field label="EAP-пароль"><input type="password" autoComplete="new-password" {...secretInput(channel, "password")} value={cfg.password || ""} onChange={(e) => setConfig("password", e.target.value)} /></Field>
      <Field label="MTU"><input type="number" min={576} max={1400} value={cfg.mtu || 1400} onChange={(e) => setConfig("mtu", Number(e.target.value))} /></Field>
      <Field label="При отказе"><select value={channel.fail_mode || "block"} onChange={(e) => update((draft) => draft.fail_mode = e.target.value)}><option value="block">Блокировать</option><option value="fallback">Запасной канал</option><option value="direct">Напрямую</option></select></Field>
      {channel.fail_mode === "fallback" && <Field label="Запасной канал"><select value={channel.fallback || ""} onChange={(e) => update((draft) => draft.fallback = e.target.value)}><option value="">Выберите канал</option>{channels.filter((item: any) => item.enabled && item.id !== channel.id).map((item: any) => <option key={item.id} value={item.id}>{item.name}</option>)}</select></Field>}
      <Field label="Проверка канала"><Switch checked={channel.probe?.enabled !== false} label="Включена" onChange={(enabled) => update((draft) => { draft.probe.enabled = enabled; })} /></Field>
      {channel.probe?.enabled !== false && <><Field label="Тип проверки"><select value={channel.probe?.type || "http"} onChange={(e) => update((draft) => draft.probe.type = e.target.value)}><option value="icmp">ICMP</option><option value="tcp">TCP</option><option value="http">HTTP</option></select></Field><Field label="Цели"><ListTextarea className="mono" values={channel.probe?.targets || []} onValuesChange={(items) => update((draft) => draft.probe.targets = items)} /></Field></>}
    </div>
    <Field label="Доверенный CA-сертификат (PEM)" hint="Скачайте сертификат IKEv2-сервера и вставьте его целиком; соединение проверяет также идентификатор сервера."><textarea className="mono" style={{ minHeight: 160 }} value={cfg.ca_cert || ""} onChange={(e) => setConfig("ca_cert", e.target.value)} /></Field>
  </ChannelRow>;
}

function L2TPEditor({ channel, channels, installed, referenced, update, remove }: {
  channel: any; channels: any[]; installed: boolean; referenced: boolean;
  update: (mutate: (channel: any) => void) => void; remove: () => void;
}) {
  const cfg = channel.config || {};
  const setConfig = (key: string, value: unknown) => update((draft) => { draft.config = draft.config || {}; draft.config[key] = value; });
  return <ChannelRow channel={channel} installed={installed} referenced={referenced} update={update} remove={remove}>
    {!cfg.ipsec && <Notice tone="warn" title="L2TP без шифрования">Используйте этот канал только в доверенной сети или поверх отдельного защищённого транспорта.</Notice>}
    <div className="form-grid">
      <Field label="Защита IPsec"><Switch checked={!!cfg.ipsec} label="Включена" onChange={(value) => setConfig("ipsec", value)} /></Field>
      {cfg.ipsec && <Field label="Общий ключ IPsec" hint="Ключ из настроек VPN-сервера. Требуется компонент strongSwan."><input aria-label="Общий ключ IPsec" type="password" autoComplete="new-password" {...secretInput(channel, "preshared_key")} value={cfg.preshared_key || ""} onChange={(e) => setConfig("preshared_key", e.target.value)} /></Field>}
    </div>
    <div className="form-grid">
      <Field label="Название"><input value={channel.name || ""} onChange={(e) => update((draft) => draft.name = e.target.value)} /></Field>
      <Field label="VPN-сервер"><input className="mono" placeholder="vpn.example.com" value={cfg.server || ""} onChange={(e) => setConfig("server", e.target.value)} /></Field>
      <Field label="Пользователь"><input autoComplete="off" value={cfg.username || ""} onChange={(e) => setConfig("username", e.target.value)} /></Field>
      <Field label="Пароль"><input type="password" autoComplete="new-password" {...secretInput(channel, "password")} value={cfg.password || ""} onChange={(e) => setConfig("password", e.target.value)} /></Field>
      <Field label="MTU"><input type="number" min={576} max={1460} value={cfg.mtu || 1400} onChange={(e) => setConfig("mtu", Number(e.target.value))} /></Field>
      <Field label="При отказе"><select value={channel.fail_mode || "block"} onChange={(e) => update((draft) => draft.fail_mode = e.target.value)}><option value="block">Блокировать</option><option value="fallback">Запасной канал</option><option value="direct">Напрямую</option></select></Field>
      {channel.fail_mode === "fallback" && <Field label="Запасной канал"><select value={channel.fallback || ""} onChange={(e) => update((draft) => draft.fallback = e.target.value)}><option value="">Выберите канал</option>{channels.filter((item: any) => item.enabled && item.id !== channel.id).map((item: any) => <option key={item.id} value={item.id}>{item.name}</option>)}</select></Field>}
      <Field label="Проверка канала"><Switch checked={channel.probe?.enabled !== false} label="Включена" onChange={(enabled) => update((draft) => { draft.probe.enabled = enabled; })} /></Field>
      {channel.probe?.enabled !== false && <><Field label="Тип проверки"><select value={channel.probe?.type || "http"} onChange={(e) => update((draft) => draft.probe.type = e.target.value)}><option value="icmp">ICMP</option><option value="tcp">TCP</option><option value="http">HTTP</option></select></Field><Field label="Цели"><ListTextarea className="mono" values={channel.probe?.targets || []} onValuesChange={(items) => update((draft) => draft.probe.targets = items)} /></Field></>}
    </div>
  </ChannelRow>;
}

function OpenConnectEditor({ channel, channels, installed, referenced, update, remove }: {
  channel: any; channels: any[]; installed: boolean; referenced: boolean;
  update: (mutate: (channel: any) => void) => void; remove: () => void;
}) {
  const cfg = channel.config || {};
  const setConfig = (key: string, value: unknown) => update((draft) => { draft.config = draft.config || {}; draft.config[key] = value; });
  const [certificateError,setCertificateError] = useState("");
  const [certificateBusy,setCertificateBusy] = useState(false);
  const authMode = cfg.auth_mode || "password";
  async function loadCertificate(file?: File) {
    if (!file) return;
    setCertificateBusy(true); setCertificateError("");
    try {
      if (file.size===0 || file.size>1024*1024) throw new Error("Нужен P12/PFX размером до 1 МиБ.");
      const bytes = new Uint8Array(await file.arrayBuffer());
      const parts: string[] = [];
      for (let i=0;i<bytes.length;i+=8192) parts.push(String.fromCharCode(...bytes.subarray(i,i+8192)));
      update(draft=>{draft.config.client_certificate=btoa(parts.join(""));delete draft.config.certificate_password;if(draft.secrets_set)delete draft.secrets_set.certificate_password;});
    } catch(error:any) { setCertificateError(error.message || String(error)); }
    finally {setCertificateBusy(false);}
  }
  return (
    <ChannelRow channel={channel} installed={installed} referenced={referenced} update={update} remove={remove}>
      <section className="openconnect-connection" aria-label="Подключение">
      <div className="channel-probe-heading"><h4>Подключение</h4><span className="dim">AnyConnect</span></div>
      <div className="openconnect-grid">
        <Field label="Название"><input value={channel.name || ""} onChange={(e) => update((draft) => (draft.name = e.target.value))} /></Field>
        <Field label="VPN-сервер" wide><input className="mono" placeholder="https://vpn.example.com" value={cfg.server || ""} onChange={(e) => setConfig("server", e.target.value)} /></Field>
        <Field label="Авторизация"><select aria-label="Авторизация OpenConnect" value={authMode} onChange={e=>setConfig("auth_mode",e.target.value)}><option value="password">Логин и пароль</option><option value="certificate">Сертификат P12/PFX</option><option value="both">Сертификат и пароль</option></select></Field>
        {authMode!=="password" && <>
          <Field label="Клиентский сертификат" hint="P12/PFX с приватным ключом. При замене файла введите его пароль заново."><input aria-label="Клиентский сертификат P12" type="file" accept=".p12,.pfx" disabled={certificateBusy} onChange={e=>{void loadCertificate(e.target.files?.[0]);e.target.value="";}} /><span className="hint">{cfg.client_certificate ? "Новый файл загружен" : channel.secrets_set?.client_certificate ? "Сертификат сохранён" : "Файл не загружен"}</span>{(cfg.client_certificate || channel.secrets_set?.client_certificate) && <button type="button" className="btn sm" disabled={certificateBusy} onClick={()=>update(draft=>{delete draft.config.client_certificate;delete draft.config.certificate_password;if(draft.secrets_set){delete draft.secrets_set.client_certificate;delete draft.secrets_set.certificate_password;}})}>Удалить сертификат</button>}</Field>
          <Field label="Пароль P12/PFX" hint="Пароль контейнера, не пароль учётной записи."><input aria-label="Пароль P12/PFX" type="password" autoComplete="new-password" {...secretInput(channel,"certificate_password")} value={cfg.certificate_password||""} onChange={e=>setConfig("certificate_password",e.target.value)} /></Field>
          {certificateError && <p role="alert">{certificateError}</p>}
        </>}
        {authMode!=="certificate" && <>
        <Field label="Пользователь"><input autoComplete="off" value={cfg.username || ""} onChange={(e) => setConfig("username", e.target.value)} /></Field>
        <Field label="Пароль"><input type="password" autoComplete="new-password" {...secretInput(channel, "password")} value={cfg.password || ""} onChange={(e) => setConfig("password", e.target.value)} /></Field>
        </>}
        <Field label="Группа / realm"><input value={cfg.authgroup || ""} onChange={(e) => setConfig("authgroup", e.target.value)} /></Field>
      </div>
      </section>
      <details className="openconnect-advanced"><summary>Дополнительные параметры подключения</summary><div className="openconnect-grid">
        <Field wide label="Отпечаток сертификата" hint="Необязательно; pin-sha256:…"><input className="mono" value={cfg.servercert || ""} onChange={(e) => setConfig("servercert", e.target.value)} /></Field>
        <Field label="MTU"><input type="number" min={576} max={9000} value={cfg.mtu || 1400} onChange={(e) => setConfig("mtu", Number(e.target.value))} /></Field>
        <Field label="Транспорт"><Switch checked={!cfg.no_dtls} label="Использовать DTLS" onChange={(enabled) => setConfig("no_dtls", !enabled)} /></Field>
        <Field label="Доверие TLS"><Switch checked={!cfg.no_system_trust} label="Системные CA" onChange={(enabled) => setConfig("no_system_trust", !enabled)} /></Field>
      </div></details>
      <section className="channel-probe-settings openconnect-probe" aria-label="Проверка и отказ канала">
        <div className="channel-probe-heading"><h4>Проверка канала</h4>
          <Switch checked={channel.probe?.enabled !== false} label="Включена" onChange={(enabled) => update((draft) => { draft.probe.enabled = enabled; })} />
        </div>
      <div className="openconnect-grid">
        <Field label="При отказе"><select value={channel.fail_mode || "block"} onChange={(e) => update((draft) => (draft.fail_mode = e.target.value))}><option value="block">Блокировать</option><option value="fallback">Запасной канал</option><option value="direct">Напрямую</option></select></Field>
        {channel.fail_mode === "fallback" && <Field label="Запасной канал"><select value={channel.fallback || ""} onChange={(e) => update((draft) => (draft.fallback = e.target.value))}><option value="">Выберите канал</option>{channels.filter((item: any) => item.enabled && item.id !== channel.id).map((item: any) => <option key={item.id} value={item.id}>{item.name}</option>)}</select></Field>}
        {channel.probe?.enabled !== false && <>
          <Field label="Тип проверки"><select value={channel.probe?.type || "icmp"} onChange={(e) => update((draft) => (draft.probe.type = e.target.value))}><option value="icmp">ICMP</option><option value="tcp">TCP</option><option value="http">HTTP</option></select></Field>
          <Field label="Цели" wide><ListTextarea rows={2} className="mono" values={channel.probe?.targets || []} onValuesChange={(items) => update((draft) => (draft.probe.targets = items))} /></Field>
        </>}
      </div>
      {channel.probe?.enabled !== false && <details className="openconnect-probe-timing"><summary>Интервалы и пороги</summary><div className="openconnect-timing">
          <Field label="Интервал, сек"><input type="number" min={1} value={channel.probe?.interval || 10} onChange={(e) => update((draft) => (draft.probe.interval = Number(e.target.value)))} /></Field>
          <Field label="Таймаут, сек"><input type="number" min={1} value={channel.probe?.timeout || 3} onChange={(e) => update((draft) => (draft.probe.timeout = Number(e.target.value)))} /></Field>
          <Field label="Ошибок до отказа"><input type="number" min={1} value={channel.probe?.fail_threshold || 3} onChange={(e) => update((draft) => (draft.probe.fail_threshold = Number(e.target.value)))} /></Field>
          <Field label="Успехов до возврата"><input type="number" min={1} value={channel.probe?.rise_threshold || 2} onChange={(e) => update((draft) => (draft.probe.rise_threshold = Number(e.target.value)))} /></Field>
      </div></details>}
      </section>
    </ChannelRow>
  );
}

function WireGuardEditor({
  channel,
  channels,
  installed,
  referenced,
  update,
  remove,
}: {
  channel: any;
  channels: any[];
  installed: boolean;
  referenced: boolean;
  update: (mutate: (channel: any) => void) => void;
  remove: () => void;
}) {
  const cfg = channel.config || {};
  const setConfig = (key: string, value: unknown) =>
    update((draft) => {
      draft.config = draft.config || {};
      draft.config[key] = value;
    });

  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [keyError, setKeyError] = useState("");
  const [pair, setPair] = useState({source: "", publicKey: ""});
  const privateKey = cfg.private_key || "";
  const keySource = privateKey || (channel.secrets_set?.private_key ? `saved:${channel.id}` : "");
  useEffect(() => {
    if (!keySource || pair.source === keySource) return;
    let active = true;
    setKeyError("");
    if (!privateKey) setPair({source:"", publicKey:""});
    const timer = window.setTimeout(() => {
      const request = privateKey ? api.wireGuardKeypair(privateKey) : api.wireGuardChannelPublicKey(channel.id);
      request.then(value => { if (active) setPair({source:keySource, publicKey:value.public_key}); })
        .catch(error => { if (active) setKeyError(String(error.message || error)); });
    }, 300);
    return () => { active = false; window.clearTimeout(timer); };
  }, [keySource, privateKey, channel.id, cfg]);
  async function generateKey() {
    setBusy(true); setMessage("");
    try {
      const value = await api.wireGuardKeypair();
      setPair({source:value.private_key, publicKey:value.public_key});
      setKeyError(""); setConfig("private_key", value.private_key);
    } catch (error: any) { setMessage(error.message || String(error)); }
    finally { setBusy(false); }
  }
  async function importFile(file?: File) {
    if (!file) return;
    setBusy(true); setMessage("");
    try {
      if (file.size > 1024 * 1024) throw new Error("Файл конфигурации больше 1 МиБ.");
      const parsed = parseWireGuardConfig(await file.text());
      const kindChange = !!cfg.amneziawg === !!parsed.config.amneziawg ? []
        : [parsed.config.amneziawg ? "В файле есть параметры AmneziaWG — канал станет каналом AmneziaWG." : "Параметров AmneziaWG в файле нет — канал станет обычным WireGuard."];
      update(draft => { draft.config = parsed.config; draft.secrets_set = {}; });
      setMessage(["Конфигурация перенесена в форму. Проверьте её перед применением.", ...kindChange, ...parsed.warnings].join(" "));
    } catch (error: any) { setMessage(error.message || String(error)); }
    finally { setBusy(false); }
  }

  return (
    <ChannelRow channel={channel} installed={installed} referenced={referenced} update={update} remove={remove}>
      <fieldset disabled={busy} style={{border:0,padding:0,margin:0,minWidth:0}}>
      {!channel.wireguard_peer && <div className="row wrap" style={{marginBottom:"1rem"}}>
        <label className="btn sm">Импорт .conf<input aria-label="Импорт конфигурации WireGuard" type="file" accept=".conf,.txt" hidden onChange={e=>{void importFile(e.target.files?.[0]);e.target.value="";}} /></label>
      </div>}
      {message && <p role="status" className="hint">{message}</p>}
      <div className="form-grid">
        <Field label="Название">
          <input value={channel.name || ""} onChange={(e) => update((draft) => (draft.name = e.target.value))} />
        </Field>
        {!channel.wireguard_peer && <>
        <Field label="Адрес туннеля" hint="Адрес клиента из конфигурации провайдера">
          <input className="mono" placeholder="10.8.0.2/32" value={cfg.address || ""} onChange={(e) => setConfig("address", e.target.value)} />
        </Field>
        <Field label="Endpoint">
          <input className="mono" placeholder="vpn.example.com:51820" value={cfg.endpoint || ""} onChange={(e) => setConfig("endpoint", e.target.value)} />
        </Field>
        <Field label="Приватный ключ">
          <input aria-label="Приватный ключ WireGuard" type="password" className="mono" autoComplete="off" {...secretInput(channel, "private_key")} value={cfg.private_key || ""} onChange={(e) => setConfig("private_key", e.target.value.trim())} />
        </Field>
        <Field label="Ваш публичный ключ" hint="Передайте этот ключ администратору VPN-сервера. Новый приватный ключ меняет публичный ключ.">
          <input aria-label="Ваш публичный ключ WireGuard" className="mono" readOnly value={pair.source === keySource ? pair.publicKey : ""} placeholder="Появится после задания приватного ключа" />
          <button type="button" className="btn sm" onClick={()=>void generateKey()}>{keySource ? "Сгенерировать новые ключи" : "Сгенерировать ключи"}</button>
          {keySource && keyError && <span role="alert" className="hint">{keyError}</span>}
        </Field>
        <Field label="Публичный ключ сервера">
          <input type="password" className="mono" autoComplete="off" value={cfg.peer_public_key || ""} onChange={(e) => setConfig("peer_public_key", e.target.value.trim())} />
        </Field>
        <Field label="Preshared key" hint="Необязательно">
          <input type="password" className="mono" autoComplete="off" {...secretInput(channel, "preshared_key")} value={cfg.preshared_key || ""} onChange={(e) => setConfig("preshared_key", e.target.value.trim())} />
        </Field>
        <Field label="MTU">
          <input type="number" min={576} max={9000} value={cfg.mtu || 1420} onChange={(e) => setConfig("mtu", Number(e.target.value))} />
        </Field>
        <Field label="Persistent keepalive, сек">
          <input type="number" min={0} max={65535} value={cfg.persistent_keepalive || 0} onChange={(e) => setConfig("persistent_keepalive", Number(e.target.value))} />
        </Field>
        </>}
        {!channel.wireguard_peer && cfg.amneziawg && <AmneziaWGFields value={cfg.amneziawg} onChange={(next) => setConfig("amneziawg", next)} />}
        {channel.wireguard_peer && <p className="hint">Канал через клиента WireGuard на интерфейсе wg-srv{channel.wireguard_peer.server_index}. Ключи и подключение настраиваются в разделе «VPN-доступ».</p>}
        {!channel.wireguard_peer && <Field label="Транзит из туннеля" hint="Для доступа в локальные сети или другие VPN добавьте отдельное правило пересылки зоны «Интернет».">
          <Switch checked={!!channel.accept_inbound} label="Разрешить транзит через активные аплинки" onChange={(on) => update((draft) => { draft.accept_inbound = on; })} />
        </Field>}
        <Field label="При отказе">
          <select value={channel.fail_mode || "block"} onChange={(e) => update((draft) => (draft.fail_mode = e.target.value))}>
            <option value="block">Блокировать (kill-switch)</option>
            <option value="fallback">Запасной канал</option>
            <option value="direct">Напрямую</option>
          </select>
        </Field>
        {channel.fail_mode === "fallback" && (
          <Field label="Запасной канал">
            <select value={channel.fallback || ""} onChange={(e) => update((draft) => (draft.fallback = e.target.value))}>
              <option value="">Выберите канал</option>
              {channels.filter((item: any) => item.enabled && item.id !== channel.id).map((item: any) => <option key={item.id} value={item.id}>{item.name}</option>)}
            </select>
          </Field>
        )}
        <Field label="Проверка канала">
          <Switch checked={channel.probe?.enabled !== false} label="Включена" onChange={(enabled) => update((draft) => { draft.probe = draft.probe || {}; draft.probe.enabled = enabled; })} />
        </Field>
        {channel.probe?.enabled !== false && <>
          <Field label="Тип проверки">
            <select value={channel.probe?.type || "icmp"} onChange={(e) => update((draft) => (draft.probe.type = e.target.value))}>
              <option value="icmp">ICMP</option><option value="tcp">TCP</option><option value="http">HTTP</option>
            </select>
          </Field>
          <Field label="Цели" hint="По одной в строке">
            <ListTextarea className="mono" values={channel.probe?.targets || []} onValuesChange={(items) => update((draft) => (draft.probe.targets = items))} />
          </Field>
          <Field label="Интервал, сек"><input type="number" min={1} value={channel.probe?.interval || 10} onChange={(e) => update((draft) => (draft.probe.interval = Number(e.target.value)))} /></Field>
          <Field label="Таймаут, сек"><input type="number" min={1} value={channel.probe?.timeout || 3} onChange={(e) => update((draft) => (draft.probe.timeout = Number(e.target.value)))} /></Field>
          <Field label="Ошибок до отказа"><input type="number" min={1} value={channel.probe?.fail_threshold || 3} onChange={(e) => update((draft) => (draft.probe.fail_threshold = Number(e.target.value)))} /></Field>
          <Field label="Успехов до возврата"><input type="number" min={1} value={channel.probe?.rise_threshold || 2} onChange={(e) => update((draft) => (draft.probe.rise_threshold = Number(e.target.value)))} /></Field>
        </>}
      </div>
      <div className="hint">Проверка идёт через интерфейс самого туннеля; переключение выполняется только после заданного числа ошибок.</div>
      </fieldset>
    </ChannelRow>
  );
}

function Policies({ config, patch, policies }: Props & { policies: any[] }) {
  const { choices, channelNames } = useMemo(() => {
    const choices = [...enabledChannels(config), { id: "block", name: "Блокировать" }];
    const channelNames = new Map<string, string>();
    for (const item of choices) {
      if (!channelNames.has(item.id)) channelNames.set(item.id, item.name);
    }
    return { choices, channelNames };
  }, [config.channels]);
  const sourceNames = useMemo(() => {
    const networks = new Map<string, string>();
    const servers = new Map<string, { name: string; peers: Map<string, string> }>();
    for (const network of config.networks || []) networks.set(network.id, network.name || network.id);
    for (const server of config.vpn_servers || []) {
      const peers = new Map<string, string>();
      for (const peer of server.peers || []) peers.set(peer.id, peer.name || peer.id);
      servers.set(server.id, { name: server.name || server.id, peers });
    }
    const clients = new Map<string, string>();
    for (const client of config.clients || []) if (client.name) clients.set(String(client.mac).toLowerCase(), client.name);
    return { networks, servers, clients };
  }, [config.networks, config.vpn_servers, config.clients]);

  function sourceCell(policy: any) {
    const server = sourceNames.servers.get(policy.vpn_server);
    const parts = [policy.src_ip, sourceNames.clients.get(String(policy.src_mac || "").toLowerCase()) || policy.src_mac];
    if (policy.network) parts.push(`Сегмент ${sourceNames.networks.get(policy.network) || policy.network}`);
    if (policy.vpn_server) parts.push(`VPN ${server?.name || policy.vpn_server}`);
    if (policy.vpn_peer) parts.push(`Пир ${server?.peers.get(policy.vpn_peer) || policy.vpn_peer}`);
    const text = parts.filter(Boolean).join(", ");
    return text ? <span className="mono">{text}</span> : <span className="dim">любой</span>;
  }

  return (
    <Card tight title="Политики" subtitle="Чем меньше число, тем выше приоритет политики"
      actions={<button className="btn sm" onClick={() => patch((draft) => {
        const priority = Math.max(0, ...(draft.policies || []).map((item: any) => item.priority || 0)) + 100;
        draft.policies = draft.policies || [];
        draft.policies.push({ id: openOnCreate(newID("policy")), name: `Политика ${draft.policies.length + 1}`, enabled: false, priority, channel: "direct", src_ip: "", src_mac: "", network: "", vpn_server: "", vpn_peer: "", protocol: "any", dst_port: "", dst_ip: "", domains: [], comment: "" });
      })}>Добавить</button>}>
      {policies.length === 0 ? <Empty>Политик пока нет. Для доступа всех клиентов к удалённой сети добавьте политику, укажите сеть назначения и канал. Поле «Источник» оставьте пустым.</Empty> : (
        <Rows cols={["Политика", "Источник", "Назначение", "Канал", "Приоритет"]}>
          {policies.map((policy: any) => (
              <Row
                key={policy.id}
                lazyBody
                id={policy.id}
                cells={[<strong>{policy.name || "без названия"}</strong>,
                  sourceCell(policy),
                  policy.dst_ip || policy.dst_port || (policy.domains || []).length
                    ? <span className="mono">{[policy.dst_ip, policy.dst_port && `порт ${policy.dst_port}`, (policy.domains || []).length > 2 ? `${policy.domains[0]} и ещё ${policy.domains.length - 1}` : (policy.domains || []).join(", ")].filter(Boolean).join(", ")}</span>
                    : <span className="dim">любое</span>,
                  channelNames.get(policy.channel) || policy.channel,
                  <span className="mono">{policy.priority || 0}</span>]}
                toggle={<Switch checked={!!policy.enabled} label="" ariaLabel={`Политика ${policy.name || policy.id} включена`} onChange={(enabled) => updatePolicy(patch, policy.id, "enabled", enabled)} />}
              >
                <PolicyEditor policy={policy} config={config} choices={choices} patch={patch} />
              </Row>
          ))}
        </Rows>
      )}
    </Card>
  );
}

const PolicyEditor = memo(function PolicyEditor({ policy, config, choices, patch }: Props & { policy: any; choices: any[] }) {
  return <>
    <div className="form-grid">
      <Cap label="Приоритет"><input aria-label={`Приоритет политики ${policy.name || policy.id}`} type="number" value={policy.priority || 0} onChange={(e) => updatePolicy(patch, policy.id, "priority", Number(e.target.value))} /></Cap>
      <Cap label="Название"><input aria-label="Название политики" value={policy.name || ""} onChange={(e) => updatePolicy(patch, policy.id, "name", e.target.value)} /></Cap>
      <PolicyClientPicker policy={policy} config={config} patch={patch} />
      <Cap label="Источник"><input aria-label={`IP источника политики ${policy.name || policy.id}`} className="mono" placeholder="IP/CIDR" value={policy.src_ip || ""} onChange={(e) => updatePolicy(patch, policy.id, "src_ip", e.target.value)} /></Cap>
      <Cap label="Назначение"><input aria-label={`IP назначения политики ${policy.name || policy.id}`} className="mono" placeholder="IP/CIDR" value={policy.dst_ip || ""} onChange={(e) => updatePolicy(patch, policy.id, "dst_ip", e.target.value)} /></Cap>
      <Cap label="Протокол"><select aria-label={`Протокол политики ${policy.name || policy.id}`} value={policy.protocol || "any"} onChange={(e) => updatePolicy(patch, policy.id, "protocol", e.target.value)}><option value="any">any</option><option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP</option></select></Cap>
      <Cap label="Порт назначения"><input aria-label={`Порт назначения политики ${policy.name || policy.id}`} className="mono" placeholder="порт" value={policy.dst_port || ""} onChange={(e) => updatePolicy(patch, policy.id, "dst_port", e.target.value)} /></Cap>
      <Cap label="Канал"><select aria-label={`Канал политики ${policy.name || policy.id}`} value={policy.channel} onChange={(e) => updatePolicy(patch, policy.id, "channel", e.target.value)}>{choices.map((item: any) => <option key={item.id} value={item.id}>{item.name}</option>)}</select></Cap>
    </div>
    <details className="advanced">
      <summary>Все условия и служебные поля</summary>
      <div className="form-grid" style={{ marginTop: ".8rem" }}>
        <Field label="MAC источника">
          <input className="mono" value={policy.src_mac || ""} onChange={(e) => updatePolicy(patch, policy.id, "src_mac", e.target.value)} />
        </Field>
        <Field label="Сегмент-источник">
          <select value={policy.network || ""} onChange={(e) => updatePolicy(patch, policy.id, "network", e.target.value)}>
            <option value="">Любой сегмент</option>
            {(config.networks || []).map((network: any) => <option key={network.id} value={network.id}>{network.name || network.id}</option>)}
          </select>
        </Field>
        <Field label="Входящий VPN-сервер">
          <select value={policy.vpn_server || ""} onChange={(e) => {
            updatePolicy(patch, policy.id, "vpn_server", e.target.value);
            updatePolicy(patch, policy.id, "vpn_peer", "");
          }}>
            <option value="">Любой / не VPN</option>
            {(config.vpn_servers || []).map((server: any) => <option key={server.id} value={server.id}>{server.name || server.id}</option>)}
          </select>
        </Field>
        <Field label="VPN-пир">
          <select disabled={!policy.vpn_server} value={policy.vpn_peer || ""} onChange={(e) => updatePolicy(patch, policy.id, "vpn_peer", e.target.value)}>
            <option value="">Любой пир</option>
            {((config.vpn_servers || []).find((server: any) => server.id === policy.vpn_server)?.peers || []).map((peer: any) => <option key={peer.id} value={peer.id}>{peer.name || peer.id}</option>)}
          </select>
        </Field>
        <Field label="Домены и списки" hint="По одному в строке: домен, geosite:категория (geosite:youtube) или geoip:код страны (geoip:ru). Домены и geosite работают через DNS роутера: адреса добавляются при ответе, запись живёт до 5 минут. Списки загружаются при применении и обновляются, если им больше суток.">
          <ListTextarea aria-label={`Домены политики ${policy.name || policy.id}`} className="mono" placeholder={"example.com\ngeosite:youtube\ngeoip:ru"} values={policy.domains || []} onValuesChange={(items) => updatePolicy(patch, policy.id, "domains", items)} />
        </Field>
        <Field label="Комментарий">
          <input value={policy.comment || ""} onChange={(e) => updatePolicy(patch, policy.id, "comment", e.target.value)} />
        </Field>
      </div>
      <div style={{ marginTop: ".8rem" }}>
        <Switch checked={!!policy.schedule} label="Ограничить расписанием" onChange={(enabled) => updatePolicy(patch, policy.id, "schedule", enabled ? { days: [], time_start: "", time_stop: "" } : null)} />
      </div>
      {policy.schedule && <div className="form-grid" style={{ marginTop: ".8rem" }}>
        <Field label="Дни недели" hint="Пусто — каждый день">
          <div className="row wrap">
            {POLICY_DAYS.map(([day, title]) => <label key={day} className="row" style={{ gap: ".25rem" }}>
              <input type="checkbox" aria-label={title} checked={(policy.schedule.days || []).includes(day)} onChange={(e) => updatePolicyDay(patch, policy.id, day, e.target.checked)} /> {title}
            </label>)}
          </div>
        </Field>
        <Field label="Начало (UTC)"><input type="time" value={policy.schedule.time_start || ""} onChange={(e) => updatePolicySchedule(patch, policy.id, "time_start", e.target.value)} /></Field>
        <Field label="Окончание (UTC)"><input type="time" value={policy.schedule.time_stop || ""} onChange={(e) => updatePolicySchedule(patch, policy.id, "time_stop", e.target.value)} /></Field>
      </div>}
    </details>
    <div className="row-actions end"><button className="btn ghost sm" onClick={() => patch((draft) => { draft.policies = draft.policies.filter((item: any) => item.id !== policy.id); })}>Убрать</button></div>
  </>;
});

// Loaded once when the editor opens: a picker needs a list, not live status.
function PolicyClientPicker({ policy, config, patch }: Props & { policy: any }) {
  const [live, setLive] = useState<any[]>([]);
  useEffect(() => {
    let stopped = false;
    api.clients().then((r) => { if (!stopped) setLive(r.clients || []); }).catch(() => {}); // offline: configured clients still listed
    return () => { stopped = true; };
  }, []);
  const choices = useMemo(() => policyClientChoices(live, config), [live, config.clients, config.dhcp?.reservations, config.networks, config.interfaces]);
  const value = String(policy.src_mac || "").toLowerCase();
  return <Cap label="Клиент">
    <select aria-label={`Клиент политики ${policy.name || policy.id}`} value={value} onChange={(e) => updatePolicy(patch, policy.id, "src_mac", e.target.value)}>
      <option value="">Любой</option>
      {value && !choices.some((c) => c.mac === value) && <option value={value}>{policy.src_mac}</option>}
      {choices.map((c) => <option key={c.mac} value={c.mac}>{c.label}</option>)}
    </select>
  </Cap>;
}

function updatePolicy(patch: Props["patch"], id: string, key: string, value: unknown) {
  patch((draft) => { draft.policies.find((policy: any) => policy.id === id)[key] = value; });
}

function updatePolicySchedule(patch: Props["patch"], id: string, key: string, value: string) {
  patch((draft) => {
    const policy = draft.policies.find((item: any) => item.id === id);
    policy.schedule = policy.schedule || { days: [], time_start: "", time_stop: "" };
    policy.schedule[key] = value;
  });
}

function updatePolicyDay(patch: Props["patch"], id: string, day: string, checked: boolean) {
  patch((draft) => {
    const policy = draft.policies.find((item: any) => item.id === id);
    policy.schedule = policy.schedule || { days: [], time_start: "", time_stop: "" };
    const days: string[] = policy.schedule.days || [];
    policy.schedule.days = checked ? [...days, day] : days.filter((item) => item !== day);
  });
}
