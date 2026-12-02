#!/bin/bash
# Full installer exercise in a disposable Debian guest, never on the runner OS.
set -euo pipefail
: "${RUNNER_TEMP:?GitHub runner required}"
: "${NETOS_TEST_BINARY:?prebuilt Linux binary required}"
system_test="$RUNNER_TEMP/netos-system.test"
[[ -s "$system_test" ]] || { echo "Missing guest system test binary: $system_test" >&2; exit 1; }
repo=$(pwd)
test_root=$(mktemp -d "$RUNNER_TEMP/netos-install.XXXXXX")
http_pid=""
cleanup() {
    [ -z "$http_pid" ] || kill "$http_pid" 2>/dev/null || true
    if [ -s "$test_root/qemu.pid" ]; then
        kill "$(cat "$test_root/qemu.pid")" 2>/dev/null || true
    fi
}
trap cleanup EXIT
cd "$test_root"
arch=$(dpkg --print-architecture)
asset="netosd-linux-$arch"
read -r image_path expected_digest < <(awk -v arch="$arch" '$1 == arch {print $2, $3}' "$repo/scripts/tests/debian-images.tsv")
image=${image_path##*/}
curl -fSL --retry 3 "https://cloud.debian.org/images/cloud/bookworm/$image_path" -o "$image"
image_sum=$(sha512sum "$image")
echo "$image_sum"
[[ "${image_sum%% *}" == "$expected_digest" ]]
echo "image_sha512=${image_sum%% *}" >> "$GITHUB_OUTPUT"
qemu-img create -f qcow2 -F qcow2 -b "$test_root/$image" guest.qcow2 12G
ssh-keygen -q -t ed25519 -N '' -f key
cat > user-data <<EOF
#cloud-config
ssh_authorized_keys:
  - $(cat key.pub)
ssh_pwauth: false
EOF
printf 'instance-id: netos-install-test\nlocal-hostname: netos-install-test\n' > meta-data
cloud-localds seed.img user-data meta-data
accel=tcg
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then accel=kvm; fi
case "$arch" in
    amd64) qemu=(qemu-system-x86_64 -machine "accel=$accel") ;;
    arm64)
        cpu=max
        if [[ "$accel" == kvm ]]; then cpu=host; fi
        qemu=(qemu-system-aarch64 -machine "virt,accel=$accel" -cpu "$cpu" -bios /usr/share/qemu-efi-aarch64/QEMU_EFI.fd)
        ;;
    *) echo "Unsupported guest architecture $arch" >&2; exit 1 ;;
esac
"${qemu[@]}" -m 2048 -smp 2 \
    -drive file=guest.qcow2,if=virtio,format=qcow2 \
    -drive file=seed.img,if=virtio,format=raw \
    -netdev user,id=net,hostfwd=tcp:127.0.0.1:10022-:22 -device virtio-net-pci,netdev=net \
    -display none -serial file:console.log -daemonize -pidfile qemu.pid
ssh_args=(-i "$test_root/key" -p 10022 -o BatchMode=yes -o ConnectTimeout=5
    -o StrictHostKeyChecking=accept-new -o "UserKnownHostsFile=$test_root/known_hosts")
guest() { ssh "${ssh_args[@]}" debian@127.0.0.1 "$@"; }
boot_status=255
for _ in $(seq 1 90); do
    boot_status=0
    guest 'set -e; sudo cloud-init status --wait; . /etc/os-release; test "$VERSION_ID" = 12; mawk -W version' 2>boot-ssh.log || boot_status=$?
    if (( boot_status != 255 )); then break; fi
    sleep 2
done
if (( boot_status )); then
    cat boot-ssh.log >&2
    echo "Debian $arch readiness failed ($boot_status)" >&2
    exit "$boot_status"
fi
guest "test \"\$(dpkg --print-architecture)\" = '$arch'"
default_path() {
    guest 'ip -j -4 route get 192.0.2.1' | python3 -c 'import json,sys; r=json.load(sys.stdin)[0]; print(r["gateway"], r["dev"])'
}
network_owners() {
    guest 'sudo bash -se' <<'GUEST'
set -o pipefail
for unit in networking.service systemd-networkd.service systemd-networkd.socket; do
    if systemctl is-active --quiet "$unit"; then active=yes; else
        case $? in 3|4) active=no ;; *) exit 1 ;; esac
    fi
    printf '%s=%s ' "$unit" "$active"
done
dev=$(ip -j -4 route get 192.0.2.1 | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["dev"])')
if command -v ifquery >/dev/null && ifquery --state "$dev" >/dev/null 2>&1; then echo 'uplink-ifup=yes'; else echo 'uplink-ifup=no'; fi
GUEST
}
if [[ "$arch" == amd64 ]]; then
    initial_route=$(default_path)
    initial_owners=$(network_owners)
    echo "Initial network owners: $initial_owners"
fi
guest 'cat > /tmp/install.sh' < "$repo/install.sh"
mkdir served
cp "$NETOS_TEST_BINARY" "served/$asset"
digest=$(sha256sum "served/$asset" | awk '{print $1}')
printf '%064d  %s\n' 0 "$asset" > "served/$asset.sha256"
python3 -m http.server 18080 --bind 127.0.0.1 --directory served > http.log 2>&1 &
http_pid=$!
for _ in $(seq 1 20); do
    if curl -fsS "http://127.0.0.1:18080/$asset.sha256" >/dev/null; then break; fi
    sleep 1
done
guest "sudo bash -s" <<'GUEST'
set -euo pipefail
if NETOS_BINARY_URL="http://10.0.2.2:18080/netosd-linux-$(dpkg --print-architecture)" bash /tmp/install.sh >/root/install-bad.log 2>&1; then
    echo 'FAIL: invalid checksum accepted'; exit 1
fi
grep -q 'контрольная сумма не совпадает' /root/install-bad.log
test ! -e /usr/local/bin/netosd
echo 'Invalid checksum rejected before binary installation PASS'
GUEST
printf '%s  %s\n' "$digest" "$asset" > "served/$asset.sha256"
modes=(fresh repeat)
if [[ "${NETOS_UPGRADE_FROM_V01:-false}" == true ]]; then
    mkdir served/v0.1
    cp "$RUNNER_TEMP/v0.1/$asset"{,.sha256} served/v0.1/
    previous_digest=$(cut -d' ' -f1 "$RUNNER_TEMP/v0.1/$asset.sha256")
    guest 'cat > /tmp/install-v01.sh' < "$RUNNER_TEMP/v0.1/install.sh"
    # The historical installer validates checksums using awk interval expressions.
    guest 'sudo apt-get update -qq && sudo apt-get install -y -qq gawk'
    guest "sudo env EXPECTED_PREVIOUS=$previous_digest bash -se" <<'GUEST'
# v0.1 archives pre-existing component packages during its first network apply.
cache=/var/lib/netos-package-state/original-components/download
install -d -m 0700 /var/lib/netos-package-state "${cache%/*}" "$cache" "$cache/partial"
mapfile -t installed < <(dpkg-query -W -f='${db:Status-Abbrev} ${Package}=${Version}\n' iputils-ping tcpdump traceroute 2>/dev/null | awk '$1 == "ii" {print $2}')
if (( ${#installed[@]} )); then
    apt-get -o Dir::Cache::archives="$cache" --download-only --reinstall --no-remove --no-install-recommends -y install "${installed[@]}"
    missing=$(comm -23 <(printf '%s\n' "${installed[@]}" | sort) \
      <(find "$cache" -maxdepth 1 -name '*.deb' -exec dpkg-deb --showformat='${Package}=${Version}\n' -W {} \; | sort))
    [[ -z "$missing" ]] || { echo "Missing historical Debian archives: $missing"; exit 1; }
fi
if NETOS_BINARY_URL="http://10.0.2.2:18080/v0.1/netosd-linux-$(dpkg --print-architecture)" bash /tmp/install-v01.sh >/root/install-v01.log 2>&1; then
    echo 'Historical installer v0.1 finished'
else
    status=$?
    # This guest has only factory settings. Keep credential output and the full journal private.
    sed -E 's/\x1b\[[0-9;]*m//g' /root/install-v01.log | grep '^Ошибка:' | tail -1 || true
    systemctl show netosd -p ActiveState -p SubState -p NRestarts
    journalctl -u netosd -b --no-pager -o cat \
      -g 'применение не удалось|предварительная проверка не удалась|панель остановлена с ошибкой|не удалось получить конфигурацию|не удалось открыть базу|Failed at step|Failed to execute' \
      | sed -E '/[Пп]ароль|[Pp]assword|[Tt]oken|[Ss]ecret|[Pp]rivate[Kk]ey/d' | tail -5 || true
    echo "Historical installer exited $status" >&2
    exit "$status"
fi
actual=$(sha256sum /usr/local/bin/netosd | cut -d' ' -f1)
[[ "$actual" == "$EXPECTED_PREVIOUS" ]] || { echo "Unexpected v0.1 digest $actual"; exit 1; }
version=$(/usr/local/bin/netosd -version)
[[ "$version" == 'netOS v0.1' ]] || { echo "Unexpected v0.1 version: $version"; exit 1; }
install -m 600 /var/lib/netos/initial-credentials /root/v01-credentials
GUEST
    guest 'sudo env NETOS_DISPOSABLE_INSTALLER_VM=1 NETOS_UPGRADE_PHASE=seed python3 -' < "$repo/scripts/tests/debian-rollback-client.py"
    modes=(upgrade repeat)
fi
upgrade_failed=0
install_guest() {
    guest "sudo env EXPECTED_SHA=$digest EXPECTED_PREVIOUS=${previous_digest:-} MODE=$1 bash -s" <<'GUEST'
set -euo pipefail
# The installer prints credentials; keep its complete log inside the guest.
(
    deadline=$((SECONDS + 120))
    while [ "$SECONDS" -lt "$deadline" ]; do
        date -u +%T
        readlink /etc/resolv.conf || true
        sed '/^[[:space:]]*#/d; /^[[:space:]]*$/d' /etc/resolv.conf || true
        resolvectl dns 2>&1 || true
        ip -4 route
        if timeout 2 getent ahostsv4 deb.debian.org; then
            echo 'DNS lookup PASS'
        else
            echo 'DNS lookup FAIL'
        fi
        sleep 1
    done
) >"/root/network-$MODE.log" 2>&1 &
monitor_pid=$!
trap 'kill "$monitor_pid" 2>/dev/null || true; wait "$monitor_pid" 2>/dev/null || true' EXIT
if ! NETOS_BINARY_URL="http://10.0.2.2:18080/netosd-linux-$(dpkg --print-architecture)" bash /tmp/install.sh >"/root/install-$MODE.log" 2>&1; then
    systemctl show netosd -p ActiveState -p SubState -p NRestarts
    # Only synthetic guest data exists here; still omit credential-bearing lines.
    sed -E '/[Пп]ароль|[Pp]assword|[Tt]oken|[Ss]ecret|[Pp]rivate[Kk]ey/d' \
        "/root/install-$MODE.log" | tail -80
    cat "/root/network-$MODE.log"
    if [[ "$MODE" == upgrade ]]; then
        # Diagnose the failed download on this disposable guest without installing packages.
        packages=$(sed -n 's/^Ошибка: не удалось установить пакеты: //p' "/root/install-$MODE.log" | tail -1)
        if [[ "$packages" =~ ^[a-z0-9][a-z0-9+.-]*(\ [a-z0-9][a-z0-9+.-]*)*$ ]]; then
            read -ra package_list <<< "$packages"
            dns_failed=0
            for attempt in original saved_packages qemu_dns; do
                cache_options=()
                if [[ "$attempt" == saved_packages ]]; then
                    if (( ! dns_failed )); then continue; fi
                    cache=$(mktemp -d)
                    mkdir "$cache/partial"
                    apt-get --print-uris -y install "${package_list[@]}" > "$cache/plan"
                    while read -r uri archive bytes checksum; do
                        [[ "$uri" == \'* && "$archive" =~ ^[a-z0-9][A-Za-z0-9_+.%:~-]*\.deb$ ]] || continue
                        source="/var/lib/netos-package-state/original-components/$archive"
                        if [[ -f "$source" && ! -L "$source" ]]; then
                            cp --reflink=auto "$source" "$cache/$archive"
                            echo "Original package cache contains $archive"
                        else
                            echo "Original package cache lacks $archive"
                        fi
                    done < "$cache/plan"
                    cache_options=(-o "Dir::Cache::archives=$cache")
                fi
                if [[ "$attempt" == qemu_dns ]]; then
                    device=$(ip -4 route show default | awk 'NR==1 {for(i=1;i<NF;i++) if($i=="dev") print $(i+1)}')
                    resolvectl dns "$device" 10.0.2.3
                fi
                if LC_ALL=C timeout 60 apt-get "${cache_options[@]}" --download-only --no-remove -o Acquire::Retries=0 -y install "${package_list[@]}" >"/root/apt-$attempt.log" 2>&1; then
                    echo "Upgrade dependency download $attempt PASS"
                    if [[ "$attempt" == qemu_dns && "$dns_failed" == 1 ]]; then
                        test "$(sha256sum /usr/local/bin/netosd | cut -d' ' -f1)" = "$EXPECTED_PREVIOUS"
                        test ! -e /var/lib/netos-package-state/pending
                        exit 75
                    fi
                else
                    echo "Upgrade dependency download $attempt failed ($?)"
                    if grep -Eq 'Temporary failure resolving|Could not resolve' "/root/apt-$attempt.log"; then
                        echo "APT reported DNS resolution failure"
                        if [[ "$attempt" == original ]]; then dns_failed=1; fi
                    fi
                fi
                if [[ "$attempt" == saved_packages ]]; then rm -rf "$cache"; fi
            done
        fi
    fi
    echo "FAIL: $MODE install (private log retained inside guest)"; exit 1
fi
test "$(sha256sum /usr/local/bin/netosd | awk '{print $1}')" = "$EXPECTED_SHA"
systemctl is-active --quiet netosd
systemctl is-enabled --quiet netosd
test -s /run/netosd.ready
test "$(curl -kfsS --max-time 10 https://127.0.0.1:8443/api/ping)" = '{"ok":true,"service":"netos"}'
echo "Debian12 $MODE install: SHA, service, readiness and API PASS"
GUEST
}
for mode in "${modes[@]}"; do
    failure=0
    install_guest "$mode" || failure=$?
    if (( failure )); then
        if [[ "$mode" != upgrade || "$failure" != 75 ]]; then exit "$failure"; fi
        upgrade_failed=1
        echo 'upgrade_retry=failure' >> "$GITHUB_OUTPUT"
        guest 'sudo env NETOS_DISPOSABLE_INSTALLER_VM=1 NETOS_UPGRADE_PHASE=verify python3 -' < "$repo/scripts/tests/debian-rollback-client.py"
        install_guest upgrade-retry
    fi
    if [[ "${NETOS_UPGRADE_FROM_V01:-false}" == true ]]; then
        guest 'sudo env NETOS_DISPOSABLE_INSTALLER_VM=1 NETOS_UPGRADE_PHASE=verify python3 -' < "$repo/scripts/tests/debian-rollback-client.py"
        if [[ "$mode" == upgrade && "$upgrade_failed" == 1 ]]; then
            echo 'upgrade_retry=success' >> "$GITHUB_OUTPUT"
        fi
    fi
done

guest 'sudo bash -s' <<'GUEST'
set -euo pipefail
systemctl stop netosd
# Keep the first failed start observable before letting the guest retry.
mkdir -p /run/systemd/system/netosd.service.d
printf '[Service]\nRestart=no\n' >/run/systemd/system/netosd.service.d/activation-test.conf
systemctl daemon-reload
python3 - <<'PY'
import sqlite3
with sqlite3.connect("/var/lib/netos/netos.db") as db:
    assert db.execute("UPDATE revisions SET state='draft' WHERE state='active'").rowcount == 1
    db.execute("""CREATE TRIGGER reject_active BEFORE UPDATE OF state ON revisions
                  WHEN NEW.state='active' BEGIN SELECT RAISE(ABORT,'guest activation refused'); END""")
PY
systemctl start netosd || true
for _ in $(seq 1 180); do
    systemctl is-failed --quiet netosd && break
    test ! -s /run/netosd.ready
    sleep 1
done
systemctl is-failed --quiet netosd
journalctl -u netosd -b --no-pager | grep -F 'guest activation refused' >/dev/null
test ! -s /run/netosd.ready
python3 - <<'PY'
import sqlite3
with sqlite3.connect("/var/lib/netos/netos.db") as db:
    assert db.execute("SELECT COUNT(*) FROM revisions WHERE state='active'").fetchone() == (0,)
    db.execute("DROP TRIGGER reject_active")
PY
rm /run/systemd/system/netosd.service.d/activation-test.conf
systemctl daemon-reload
systemctl start netosd
for _ in $(seq 1 180); do
    test -s /run/netosd.ready && break
    sleep 1
done
python3 - <<'PY'
import pathlib, sqlite3
revision = int(pathlib.Path("/run/netosd.ready").read_text())
with sqlite3.connect("/var/lib/netos/netos.db") as db:
    assert db.execute("SELECT id FROM revisions WHERE state='active'").fetchall() == [(revision,)]
PY
test "$(curl -kfsS --max-time 10 https://127.0.0.1:8443/api/ping)" = '{"ok":true,"service":"netos"}'
echo 'Debian12 activation failure and retry: SQLite, service, readiness and API PASS'
GUEST

module=$(go -C "$repo/backend" list -m)
system_failed=0
guest 'sudo iptables-save -c' > "$test_root/firewall.snapshot"
NETOS_FIREWALL_SNAPSHOT="$test_root/firewall.snapshot" go -C "$repo/backend" test ./internal/api \
    -run '^TestLiveFirewallCapturedSnapshot$' -count=1 -json >> "$RUNNER_TEMP/debian-system.jsonl" || system_failed=1
for pkg in system eventlog; do
    guest "cat >/tmp/netos-$pkg.test && chmod 700 /tmp/netos-$pkg.test" < "$RUNNER_TEMP/netos-$pkg.test"
    go tool test2json -p "$module/internal/$pkg" ssh "${ssh_args[@]}" debian@127.0.0.1 \
        "sudo env NETOS_JOURNAL_LINUX_TEST=1 NETOS_PACKAGE_CGROUP=/sys/fs/cgroup/system.slice/netosd.service/packages /tmp/netos-$pkg.test -test.v=test2json -test.run '^Test(PackageCancellationStopsDetachedChild|ExecTimeoutStopsDescendants|JournalHistoryLinux|SSHJournalLinuxTrustedOrigin)$'" \
        | tee -a "$RUNNER_TEMP/debian-system.jsonl" | jq -rj '.Output // empty' || system_failed=1
done
if [[ "${NETOS_CHECK_INSTALLED_UI:-false}" == true ]]; then
    guest 'sudo install -m 600 /var/lib/netos/initial-credentials /run/netos-ui-credentials'
fi
guest "sudo env NETOS_DISPOSABLE_INSTALLER_VM=1 NETOS_UPGRADE_FROM_V01=${NETOS_UPGRADE_FROM_V01:-false} python3 -" < "$repo/scripts/tests/debian-rollback-client.py" | awk -v output="${GITHUB_OUTPUT:-/dev/null}" -v arch="$arch" -v upgrade="${NETOS_UPGRADE_FROM_V01:-false}" '
    { print; fflush() }
    /^scheduled_conflict=(PASS|FAIL)$/ { print >> output; passed = ($0 == "scheduled_conflict=PASS") }
    END { if (arch == "arm64" && upgrade == "false" && !passed) exit 1 }
'
if [[ "$arch" == amd64 && "${NETOS_UPGRADE_FROM_V01:-false}" == true ]]; then
    echo 'backup_restore=FAIL' >> "$GITHUB_OUTPUT"
    guest 'sudo env SSH_CONNECTION="$SSH_CONNECTION" NETOS_DISPOSABLE_INSTALLER_VM=1 NETOS_UPGRADE_PHASE=backup-restore python3 -' < "$repo/scripts/tests/debian-rollback-client.py"
    echo 'backup_restore=PASS' >> "$GITHUB_OUTPUT"
fi
if [[ "${NETOS_CHECK_INSTALLED_UI:-false}" == true ]]; then
    ssh "${ssh_args[@]}" -o ExitOnForwardFailure=yes -fN -L 127.0.0.1:18443:127.0.0.1:8443 debian@127.0.0.1
    guest 'sudo test ! -e /var/lib/netos/initial-credentials && sudo cat /run/netos-ui-credentials && sudo rm /run/netos-ui-credentials' | PLAYWRIGHT_CHROMIUM_EXECUTABLE="$(command -v google-chrome)" \
        "$RUNNER_TEMP/installed-ui/bin/python" "$repo/scripts/tests/debian-panel.py" "$RUNNER_TEMP/installed-pages.json" "$digest"
fi
if [[ "$arch" == amd64 ]]; then
    recovery=${NETOS_UPGRADE_FROM_V01:-false}
    units=(qa-netos-removal)
    if [[ "$recovery" == true ]]; then
        units+=(qa-netos-removal-still-no-gateway)
        echo 'uninstall_recovery=FAIL' >> "$GITHUB_OUTPUT"
        guest 'sudo bash -se' <<'GUEST'
set -o pipefail -o noclobber
dev=$(ip -j -4 route get 192.0.2.1 | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["dev"])')
[[ "$dev" =~ ^[[:alnum:]_.-]+$ && -d "/sys/class/net/$dev/device" ]]
mkdir -p /run/systemd/network
printf '[Match]\nName=%s\n[Network]\nDHCP=ipv4\n[DHCPv4]\nUseRoutes=no\nUseGateway=no\n' "$dev" >/run/systemd/network/00-qa-without-default.network
GUEST
    else
        echo 'uninstall=FAIL' >> "$GITHUB_OUTPUT"
        guest 'sudo bash -se' <<'GUEST'
set -o pipefail
dev=$(ip -j -4 route get 192.0.2.1 | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["dev"])')
systemd-run --unit=qa-dhcp-default --property=Type=exec /usr/bin/stdbuf -oL /usr/sbin/ip -o -4 monitor route dev "$dev"
GUEST
    fi
    # Keep the CLI exit status across a possible SSH disconnect during network restoration.
    for unit in "${units[@]}" qa-netos-removal-retry; do
        guest "sudo systemd-run --no-block --unit=$unit --property=Type=oneshot --property=RemainAfterExit=yes --setenv=\"SSH_CONNECTION=\$SSH_CONNECTION\" /usr/local/bin/netos uninstall --yes --no-backup"
        deadline=$((SECONDS + 480))
        state=""
        while (( SECONDS < deadline )); do
            state=$(guest "systemctl show $unit -p SubState --value") || state=""
            case "$state" in exited|failed) break ;; esac
            sleep 3
        done
        if [[ "$state" == exited ]]; then
            if [[ "$recovery" == true && "$unit" != qa-netos-removal-retry ]]; then
                echo "Uninstall unexpectedly completed during the missing-gateway scenario: $unit" >&2
                guest 'sudo bash -se' <<'GUEST'
if test -s /var/lib/netos/netos.db; then echo 'Recovery database present'; else echo 'Recovery database absent'; fi
dev=$(ip -j -4 route get 192.0.2.1 | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["dev"])')
if LC_ALL=C networkctl --no-pager status "$dev" | grep -F 'Network File: /run/systemd/network/00-qa-without-default.network' >/dev/null; then echo 'Missing-gateway profile still selected'; fi
ip -j -4 route show default | python3 -c 'import json,sys; print("Default route protocols:", [r.get("protocol", "boot") for r in json.load(sys.stdin)])'
GUEST
                exit 1
            fi
            break
        fi
        guest "systemctl show $unit -p Result -p ExecMainStatus" || true
        summary=$(guest 'sudo awk -f - /var/log/netos-uninstall.log' < "$repo/scripts/tests/uninstall-result.awk") || summary=unavailable
        echo "$summary"
        network_owners || true
        guest "sudo bash -s -- $unit" <<'GUEST' || true
since=$(systemctl show "$1" -p ExecMainStartTimestamp --value)
if [[ -n "$since" ]]; then
    journalctl -b --since="$since" --no-pager -o cat SYSLOG_IDENTIFIER=dhclient + _SYSTEMD_UNIT=networking.service + _SYSTEMD_UNIT=systemd-networkd.service |
        grep -Eo 'DHCPDISCOVER|DHCPOFFER|DHCPREQUEST|DHCPACK|DHCPNAK|No DHCPOFFERS received|Gained carrier|Lost carrier|DHCPv4 lease lost|DHCPv4 address' | uniq -c
fi
GUEST
        if route=$(default_path); then
            if [[ "$route" == "$initial_route" ]]; then echo 'Original default route present'; else echo 'Original default route missing'; fi
        else
            echo 'Original default route could not be checked'
        fi
        echo "Uninstall did not finish successfully: $state" >&2
        [[ "$state" == failed && "$unit" != qa-netos-removal-retry ]] || exit 1
        guest 'sudo test -x /usr/local/bin/netos && sudo test -x /usr/local/bin/netosd && sudo test -s /var/lib/netos/netos.db && sudo test -s /var/lib/netos-system-baseline/state.json'
        if [[ "$recovery" == true ]]; then
            [[ "$summary" == 'Uninstall result=default-route-timeout handover=1 '* && "$summary" == *' temporary-gateway=1 '* && "$route" == "$initial_route" ]]
            guest 'sudo bash -se' <<'GUEST'
set -o pipefail
dev=$(ip -j -4 route get 192.0.2.1 | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["dev"])')
LC_ALL=C networkctl --no-pager status "$dev" | grep -F 'Network File: /run/systemd/network/00-qa-without-default.network' >/dev/null
GUEST
            if [[ "$unit" == qa-netos-removal-still-no-gateway ]]; then
                guest 'sudo rm /run/systemd/network/00-qa-without-default.network'
            fi
        else
            echo 'uninstall_retry=FAIL' >> "$GITHUB_OUTPUT"
        fi
    done
    guest "sudo bash -se -- $unit" <<'GUEST'
test "$(systemctl show "$1" -p ExecMainStatus --value)" = 0
test "$(systemctl show netosd.service -p LoadState --value)" = not-found
test "$(stat -c '%a' /var/log/netos-uninstall.log)" = 600
grep -q 'Завершение удаления: <nil>$' /var/log/netos-uninstall.log
listeners=$(ss -H -ltn 'sport = :8443')
test -z "$listeners"
for path in /usr/local/bin/netos /usr/local/bin/netosd /etc/systemd/system/netosd.service /var/lib/netos /etc/netos /var/log/netos; do
    if [[ -e "$path" || -L "$path" ]]; then echo "Uninstall left $path" >&2; exit 1; fi
done
GUEST
    check_original_uplink() {
        [[ "$(default_path)" == "$initial_route" ]] || { echo "Default gateway or interface changed after uninstall" >&2; return 1; }
        local owners remote_digest
        owners=$(network_owners) || return 1
        echo "Restored network owners: $owners"
        [[ "$owners" == "$initial_owners" ]] || return 1
        remote_digest=$(guest "python3 -c 'from urllib.request import urlopen; print(urlopen(\"http://10.0.2.2:18080/$asset.sha256\", timeout=10).read().decode().split()[0])'") || return 1
        [[ "$remote_digest" == "$digest" ]]
    }
    check_original_uplink
    if [[ "$recovery" == true ]]; then
        echo 'Original communication path restored after the controlled failure'
    elif [[ "$unit" == qa-netos-removal-retry ]]; then
        echo 'uninstall_retry=PASS' >> "$GITHUB_OUTPUT"
        echo 'Debian12 full uninstall recovered on retry after initial failure'
    else
        guest 'sudo bash -se' <<'GUEST'
set -o pipefail
systemctl is-active --quiet qa-dhcp-default
journalctl -b -u qa-dhcp-default --no-pager -o cat | awk '
    / proto dhcp( |$)/ && $1 == "default" { returned = 1 }
    / proto dhcp( |$)/ && $1 == "Deleted" && $2 == "default" && returned { lost = 1 }
    END { print "DHCP default returned=" returned+0 " lost-after-return=" lost+0; exit (!returned || lost) }
'
GUEST
        echo 'uninstall=PASS' >> "$GITHUB_OUTPUT"
        echo 'Debian12 full uninstall: CLI, cleanup, original uplink, SSH and external fixture PASS'
    fi
    if [[ "$recovery" != true ]]; then echo 'uninstall_reboot=FAIL' >> "$GITHUB_OUTPUT"; fi
    previous_boot=$(guest 'cat /proc/sys/kernel/random/boot_id')
    [[ -n "$previous_boot" ]]
    guest 'sudo systemd-run --on-active=1s --unit=qa-reboot-after-uninstall systemctl reboot'
    deadline=$((SECONDS + 240))
    while :; do
        if boot=$(guest 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null) && [[ -n "$boot" && "$boot" != "$previous_boot" ]]; then break; fi
        if (( SECONDS >= deadline )); then echo 'Guest did not return over SSH with a new boot ID' >&2; exit 1; fi
        sleep 2
    done
    guest 'set -e; sudo timeout 90 cloud-init status --wait; test "$(systemctl show netosd.service -p LoadState --value)" = not-found'
    check_original_uplink
    echo 'Debian12 after uninstall: new boot, SSH, original uplink and external fixture PASS'
    if [[ "$recovery" == true ]]; then
        echo 'uninstall_recovery=PASS' >> "$GITHUB_OUTPUT"
    else
        echo 'uninstall_reboot=PASS' >> "$GITHUB_OUTPUT"
        [[ "$unit" != qa-netos-removal-retry ]] || exit 1
    fi
fi
exit "$((system_failed || upgrade_failed))"
