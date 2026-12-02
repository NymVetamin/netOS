#!/bin/bash
# Read the generated DHCP configuration on stdin. The CI runner supplies private namespaces.
set -euo pipefail
for kind in net mnt; do
    self=$(readlink "/proc/self/ns/$kind")
    init=$(readlink "/proc/1/ns/$kind")
    [[ -n "$self" && -n "$init" && "$self" != "$init" ]] || exit 1
done
mount --make-rprivate /
mount -t sysfs sysfs /sys
mount -t tmpfs -o mode=0755 tmpfs /run
ip netns add lease-client
ip link add qa-lan type veth peer name qa-client netns lease-client
ip addr add 192.168.50.1/24 dev qa-lan
ip link set lo up
ip link set qa-lan up
ip -n lease-client link set lo up
ip -n lease-client link set qa-client address 02:00:00:00:00:01 up
case "$1" in
    dnsmasq)
        cat > /run/dnsmasq-test.conf
        dnsmasq --keep-in-foreground --log-facility=- --conf-file=/run/dnsmasq-test.conf &
        ;;
    isc-dhcp-server)
        mount -t tmpfs -o mode=0755 tmpfs /etc/dhcp
        mount -t tmpfs -o mode=0755 tmpfs /var/lib/dhcp
        cat > /etc/dhcp/dhcpd.conf
        touch /var/lib/dhcp/dhcpd.leases
        dhcpd -4 -d --no-pid -cf /etc/dhcp/dhcpd.conf -lf /var/lib/dhcp/dhcpd.leases qa-lan &
        ;;
    kea)
        [[ ${NETOS_DISPOSABLE_KEA_PROFILE:-} == 1 && -d ${2:-} ]]
        profile=/etc/apparmor.d/usr.sbin.kea-dhcp4
        # The private sysfs above hides the runner's securityfs submount.
        mount -t securityfs securityfs /sys/kernel/security
        grep -Fxq 'kea-dhcp4 (enforce)' /sys/kernel/security/apparmor/profiles
        mount --bind "$2" /etc/apparmor.d
        restore_profile() {
            umount /etc/apparmor.d && apparmor_parser -r -T "$profile"
        }
        trap restore_profile EXIT
        apparmor_parser -r -T "$profile"
        mount -t tmpfs -o mode=0755 tmpfs /etc/kea
        mount -t tmpfs -o mode=0755 tmpfs /var/lib/kea
        mkdir /run/kea
        cat > /etc/kea/kea-dhcp4.conf
        kea-dhcp4 -c /etc/kea/kea-dhcp4.conf &
        ;;
    *) exit 2 ;;
esac
server=$!
cleanup() {
    kill "$server" 2>/dev/null || true
    wait "$server" 2>/dev/null || true
    if [[ $1 == kea ]]; then restore_profile || exit 1; fi
    ip netns del lease-client || exit 1
}
trap 'cleanup "$1"' EXIT
cat > /run/check-lease <<'HOOK'
#!/bin/sh
set -eu
[ "$1" = bound ] || exit 0
printf '%s\n' "$ip" "$subnet" "$router" "$dns" > /run/observed-lease
ip addr add "$ip/24" dev "$interface"
HOOK
chmod 0700 /run/check-lease
ip netns exec lease-client busybox udhcpc -f -q -n -t 6 -T 2 -i qa-client -s /run/check-lease
diff -u <(printf '%s\n' 192.168.50.10 255.255.255.0 192.168.50.1 192.168.50.1) /run/observed-lease
ip netns exec lease-client ping -I 192.168.50.10 -c 1 -W 2 192.168.50.1
