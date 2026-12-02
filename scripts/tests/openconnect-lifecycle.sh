#!/bin/bash
# Run from backend on the disposable Linux integration runner.
set -euo pipefail
: "${RUNNER_TEMP:?runner required}"
root=$(mktemp -d "$RUNNER_TEMP/oc-peer.XXXXXX")
unit="netos-qa-oc-peer-$$"
trap 'sudo systemctl stop "$unit" 2>/dev/null || true; rm -rf "$root"' EXIT
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
    -addext subjectAltName=IP:127.0.0.1 -keyout "$root/key" -out "$root/cert" 2>"$root/openssl.log"
pin=$(openssl x509 -in "$root/cert" -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | openssl base64 -A)
password=$(openssl rand -hex 16)
printf '%s\n%s\n' "$password" "$password" | ocpasswd -c "$root/passwd" netos-test >/dev/null
cat > "$root/ocserv.conf" <<EOF
auth = "plain[passwd=$root/passwd]"
listen-host = 127.0.0.1
tcp-port = 19443
udp-port = 19443
run-as-user = nobody
run-as-group = nogroup
socket-file = /run/$unit/ocserv.sock
server-cert = $root/cert
server-key = $root/key
device = qa-oc
ipv4-network = 10.253.97.0
ipv4-netmask = 255.255.255.0
max-clients = 2
max-same-clients = 1
keepalive = 30
dpd = 30
EOF
since=$(date +%s)
sudo systemd-run --quiet --collect --unit="$unit" -p "RuntimeDirectory=$unit" \
    "$(command -v ocserv)" -f -c "$root/ocserv.conf"
for _ in $(seq 1 50); do
    if ss -H -ltn 'sport = :19443' | grep -q '127.0.0.1:19443'; then break; fi
    sleep 0.1
done
ss -H -ltn 'sport = :19443' | grep -q '127.0.0.1:19443'
sudo -u nobody test -x "/run/$unit"
if sudo -u nobody test -r "$root/key"; then exit 1; fi
if ! sudo --preserve-env=PATH env NETOS_INTEGRATION=1 NETOS_OC_SERVER=https://127.0.0.1:19443 \
    NETOS_OC_SERVERCERT="pin-sha256:$pin" NETOS_OC_PASSWORD="$password" \
    "$(command -v go)" test ./internal/subsys/channels -run '^TestIntegrationOpenConnectLifecycle$' -count=1 -json \
    > "$RUNNER_TEMP/openconnect.jsonl"; then
    for service in "$unit" netos-openconnect-ch997; do
        echo "$service"
        sudo journalctl -b --since="@$since" -u "$service" --no-pager -o cat -n 100 | grep -Eio \
            'failed to open (tun device|HTTPS connection|socket)|failed to bind local tun device|set up tun (script|device) failed|operation not permitted|address already in use|connection timed out|network is unreachable|host is unreachable|received (fatal alert|BYE packet)|error connecting to sec-mod socket|user disconnected|could not connect to proxy|temporary failure in name resolution|permission denied|no such file or directory|connection refused|connection reset|certificate verification failed|server certificate verify failed|authentication (failed|error|succeeded)|failed to (connect|open|read|write|execute)|cannot (open|connect)|TLS handshake failed|failed to complete authentication|HTTP/1\.[01] [0-9]{3}|connected to HTTPS|CSTP connected|got CONNECT response|sec-mod socket|worker process|script failed' | sort | uniq -c || true
    done
    jq -r 'select(.Test=="TestIntegrationOpenConnectLifecycle" and .Action=="output") | .Output' \
        "$RUNNER_TEMP/openconnect.jsonl" | grep -Fo 'OpenConnect не подготовил интерфейс tun-ch997 (UP и IPv4-адрес)' || true
    exit 1
fi
