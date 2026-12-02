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
socket-file = $root/ocserv.sock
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
sudo systemd-run --quiet --collect --unit="$unit" "$(command -v ocserv)" -f -c "$root/ocserv.conf"
for _ in $(seq 1 50); do
    if ss -H -ltn 'sport = :19443' | grep -q '127.0.0.1:19443'; then break; fi
    sleep 0.1
done
ss -H -ltn 'sport = :19443' | grep -q '127.0.0.1:19443'
sudo --preserve-env=PATH env NETOS_INTEGRATION=1 NETOS_OC_SERVER=https://127.0.0.1:19443 \
    NETOS_OC_SERVERCERT="pin-sha256:$pin" NETOS_OC_PASSWORD="$password" \
    "$(command -v go)" test ./internal/subsys/channels -run '^TestIntegrationOpenConnectLifecycle$' -count=1 -json \
    > "$RUNNER_TEMP/openconnect.jsonl"
