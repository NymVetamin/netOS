"""Print only fixed event labels from the disposable guest."""

import json
import re
import subprocess
import sys
from datetime import datetime


def event(unit, message):
    if unit == "qa-uplink-events.service":
        change = "lost" if "Deleted" in message else "set"
        if "[ADDR]" in message and " inet " in message:
            return "address-" + change
        if "[ROUTE]" in message:
            kind = "default" if re.search(r"\bdefault\b", message) else "connected" if "scope link" in message else ""
            if kind:
                proto = next((p for p in ("dhcp", "kernel", "201", "netos", "static") if "proto " + p + " " in message + " "), "other")
                return f"{kind}-{change}-{proto}"
        return ""
    labels = [word for word in ("DHCPv4 address", "DHCPv4 lease lost", "Configuring with", "Reconfiguring with",
              "Gained carrier", "Lost carrier", "Failed", "Could not", "Ignoring", "Nexthop has invalid gateway",
              "Network is unreachable", "File exists", "Invalid argument", "Cannot assign requested address",
              "DHCPv4 route", "DHCPv4 client", "timed out") if word.lower() in message.lower()]
    if "DHCPv4 address" in labels:
        labels.append("with-gateway" if "gateway " in message else "no-gateway-reported")
    if ".network" in message:
        labels.append("netos-profile" if "05-netos-" in message else "os-profile")
    return " ".join(labels)


if __name__ == "__main__":
    unit = sys.argv[1]
    since = subprocess.check_output(["systemctl", "show", unit, "-p", "ExecMainStartTimestamp", "--value"], text=True).strip()
    start = int(subprocess.check_output(["date", "-d", since, "+%s"]))
    data = subprocess.check_output(["journalctl", "-b", "--since", since, "-o", "json", "--no-pager",
                                    "-u", "systemd-networkd.service", "-u", "qa-uplink-events.service"], text=True)
    for line in data.splitlines():
        row = json.loads(line)
        label = event(row.get("_SYSTEMD_UNIT"), row.get("MESSAGE", ""))
        if label:
            seconds = int(row["__REALTIME_TIMESTAMP"]) / 1e6 - start
            print(f"Network event +{seconds:.3f}s: {label}")
    with open("/var/log/netos-uninstall.log") as transcript:
        for line in transcript:
            stamp, _, message = line.partition(" ")
            label = next((p for p in ("> networkctl reload", "> networkctl reconfigure", "> ip -4 route flush",
                          "> ip -4 route show default", "> ip -4 route add default", "> ip -4 addr replace",
                          "> ip -4 addr del", "> ip addr del") if message.startswith(p)), "")
            if message.startswith("< networkctl:"):
                label = "networkctl-ok" if "<nil>" in message else "networkctl-error"
            if label:
                seconds = int(datetime.fromisoformat(stamp).timestamp()) - start
                if seconds >= 0:
                    print(f"Worker event +{seconds}s: {label}")
