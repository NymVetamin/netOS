"""Exercise timed rollback from a second network namespace in the installer VM."""

import copy
import http.cookiejar
import json
import os
from pathlib import Path
import sqlite3
import ssl
import subprocess
import time
import urllib.error
import urllib.request


if os.environ.get("NETOS_DISPOSABLE_INSTALLER_VM") != "1":
    raise SystemExit("requires the disposable installer guest")

client = "qa-client"
bridge = "qaretry"
http = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
    urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
csrf = ""


def api(method, path, body=None, version=None):
    headers = {"Content-Type": "application/json", "X-NetOS-CSRF": csrf}
    if version is not None:
        headers["If-Match"] = str(version)
    req = urllib.request.Request("https://127.0.0.1:8443/api/" + path, method=method,
                                 data=None if body is None else json.dumps(body).encode(), headers=headers)
    with http.open(req, timeout=180) as response:
        return json.load(response)


def save_draft(cfg, before, *, allow_scheduled_check=False, release_check=None):
    version = before["draft_version"]
    try:
        draft = api("PUT", "config", cfg, version)
    except urllib.error.HTTPError as error:
        if error.code == 409:
            reasons = {"дождитесь подтверждения применения": "pending",
                       "идёт применение конфигурации": "applying",
                       "черновик уже изменён; обновите страницу": "stale",
                       "конфигурация изменена другим пользователем; отмените свой черновик и повторите изменения": "base_changed",
                       "черновик или применённая конфигурация изменились; обновите страницу и повторите изменения": "changed_during_validation"}
            try:
                reason = reasons.get(json.load(error).get("error"), "unknown")
            except (OSError, ValueError, TypeError, AttributeError):
                reason = "unreadable"
            print("PUT config conflict:", reason, "expected", version,
                  "pending before", before["pending_confirmation"], flush=True)
            checking = False
            if reason in {"applying", "changed_during_validation"}:
                try:
                    op = api("GET", "components/updates")["operation"]
                    checking = op["active"] is True and op.get("kind") == "check"
                    print("Component operation after conflict: active", op["active"] is True,
                          "checking", op.get("kind") == "check", flush=True)
                except (OSError, ValueError, TypeError, KeyError) as read_error:
                    print("Component snapshot unavailable", type(read_error).__name__, flush=True)
            try:
                after = api("GET", "config")
                print("After conflict: draft", after["draft_version"], "dirty", after["dirty"],
                      "pending", after["pending_confirmation"], flush=True)
            except (OSError, ValueError, KeyError) as read_error:
                print("After conflict: snapshot unavailable", type(read_error).__name__, flush=True)
                after = None
            if allow_scheduled_check and reason == "applying" and checking and after is not None:
                def check_unchanged(snapshot):
                    assert not snapshot["pending_confirmation"] and not snapshot["dirty"]
                    assert snapshot["draft_version"] == version and snapshot["config"] == before["config"]

                check_unchanged(before)
                check_unchanged(after)
                if release_check is not None:
                    release_check()
                wait_for(lambda: not api("GET", "components/updates")["operation"]["active"],
                         240, "scheduled check did not finish")
                check_unchanged(api("GET", "config"))
                return api("PUT", "config", cfg, version)
        raise
    assert release_check is None, "saved a draft while component check held the configuration"
    return draft


def apply(cfg, *, allow_scheduled_check=False):
    draft = save_draft(cfg, api("GET", "config"), allow_scheduled_check=allow_scheduled_check)
    result = api("POST", "config/apply", {"draft_version": draft["draft_version"]})
    assert result["needs_confirm"], "segment change lost confirmation"
    return result["revision"]


def ip(*args):
    subprocess.run(["ip", *args], check=True)


def client_connected():
    ping = subprocess.run(["ip", "netns", "exec", client, "curl", "--noproxy", "*", "-kfs",
                           "--max-time", "2", "https://198.18.97.1:8443/api/ping"], capture_output=True)
    return ping.returncode == 0 and json.loads(ping.stdout).get("service") == "netos"


def wait_for(check, seconds, message):
    deadline = time.monotonic() + seconds
    while not check():
        if time.monotonic() >= deadline:
            raise RuntimeError(message)
        time.sleep(2)


phase = os.environ.get("NETOS_UPGRADE_PHASE", "")
upgraded = bool(phase) or os.environ.get("NETOS_UPGRADE_FROM_V01") == "true"
credentials = Path("/root/v01-credentials" if upgraded else "/var/lib/netos/initial-credentials").read_text()
password = next(line.partition(":")[2].strip() for line in credentials.splitlines() if line.startswith("Пароль:"))


def login():
    return api("POST", "login", {"username": "admin", "password": password})


session = login()
csrf = session["csrf_token"]
base = api("GET", "config")["config"]
if phase == "backup-restore":
    assert session["show_hints"] is False, "expected the preference saved before upgrade"
    ready = Path("/run/netosd.ready")
    with sqlite3.connect("file:/var/lib/netos/netos.db?mode=ro", uri=True) as db:
        active_revisions = db.execute("SELECT id FROM revisions WHERE state='active'").fetchall()
    directory = Path("/var/backups/netos")
    previous = set(directory.glob("netos-*.tar.gz"))
    subprocess.run(["netos", "backup"], check=True, stdout=subprocess.DEVNULL)
    archives = set(directory.glob("netos-*.tar.gz")) - previous
    assert len(archives) == 1, "expected one new backup"
    archive = archives.pop()
    assert archive.is_file() and archive.stat().st_mode & 0o777 == 0o600, "backup permissions changed"
    csrf = login()["csrf_token"]
    assert api("PUT", "preferences", {"show_hints": True})["show_hints"] is True
    assert api("GET", "session")["show_hints"] is True
    subprocess.run(["netos", "restore", str(archive), "--yes"], check=True, stdout=subprocess.DEVNULL)
    assert login()["show_hints"] is False, "selected backup did not restore account settings"
    restored = api("GET", "config")
    assert not restored["dirty"] and not restored["pending_confirmation"] and restored["config"] == base
    assert active_revisions == [(int(ready.read_text()),)], "restored revision differs from backup"
    print("Debian12 upgraded CLI backup/restore: original login, saved preference, configuration and revision PASS")
    raise SystemExit(0)
if phase:
    snapshot = Path("/root/v01-upgrade-state.json")
    state = dict(hostname=base["system"]["hostname"], networks=[n["id"] for n in base["networks"]],
                 revision=int(Path("/run/netosd.ready").read_text()))
    if phase == "seed":
        assert session["show_hints"] is True
        assert api("PUT", "preferences", {"show_hints": False})["show_hints"] is False
        snapshot.write_text(json.dumps(state))
    elif phase == "verify":
        assert session["show_hints"] is False, "lost previous user's saved preference"
        assert state == json.loads(snapshot.read_text()), "previous active configuration changed"
        print("Debian12 v0.1 upgrade: original login, saved preference, networks and active revision PASS")
    else:
        raise ValueError("unknown guest upgrade phase")
    raise SystemExit(0)
ip("netns", "add", client)
ip("link", "add", "qaport", "type", "veth", "peer", "name", "qapeer", "netns", client)
ip("-n", client, "link", "set", "qapeer", "up")
ip("-n", client, "addr", "add", "198.18.97.2/24", "dev", "qapeer")
with_segment = copy.deepcopy(base)
with_segment["interfaces"] += [
    dict(id="qa-port", name="qaport", type="physical", enabled=True),
    dict(id="qa-bridge", name=bridge, type="bridge", members=["qa-port"], enabled=True)]
with_segment["networks"].append(dict(id="qa-net", name="QA", interface="qa-bridge", enabled=True,
                                     router_address="198.18.97.1/24", zone="lan"))
clean_arm64 = not upgraded and os.uname().machine == "aarch64"
confirmed = apply(with_segment, allow_scheduled_check=clean_arm64)
api("POST", "config/confirm", version=confirmed)
try:
    wait_for(client_connected, 30, "client had no access before provisional change")
except RuntimeError:
    for args in (["ip", "-br", "addr", "show", bridge], ["ip", "-br", "link", "show", "qaport"],
                 ["bridge", "link", "show", "dev", "qaport"], ["ip", "-n", client, "route"],
                 ["ip", "-n", client, "neigh"], ["ip", "route", "get", "198.18.97.2"],
                 ["ip", "netns", "exec", client, "curl", "--noproxy", "*", "-kfsS",
                  "--max-time", "3", "-o", "/dev/null", "https://198.18.97.1:8443/api/ping"]):
        subprocess.run(args)
    raise

provisional = apply(base)
ip("link", "add", bridge, "type", "dummy")
assert not client_connected(), "removing segment did not disconnect the client"
since = str(int(time.time()) - 1)


def restore_failed():
    journal = subprocess.run(["journalctl", "-u", "netosd", "--since", "@" + since,
                              "-g", "автоматический откат не удался", "--no-pager"],
                             stdout=subprocess.PIPE, text=True)
    if journal.returncode not in (0, 1):
        raise RuntimeError(f"journalctl failed with {journal.returncode}")
    return bridge in journal.stdout


wait_for(restore_failed, base["system"]["panel"]["commit_timeout"] + 150,
         "did not observe the temporary bridge conflict during timed rollback")
ip("link", "del", bridge)
wait_for(client_connected, 210, "client did not regain HTTPS access automatically")
wait_for(lambda: not api("GET", "config")["pending_confirmation"], 120, "revision remained pending")
with sqlite3.connect("file:/var/lib/netos/netos.db?mode=ro", uri=True) as db:
    def history_recorded():
        # Runtime clears pending before its rollback callback commits the history transaction.
        state = db.execute("SELECT state FROM revisions WHERE id=?", (provisional,)).fetchone()
        if state == ("applying",):
            return False
        assert state == ("rolled_back",), f"unexpected rollback revision state: {state}"
        return True

    wait_for(history_recorded, 30, "rollback revision still applying after runtime recovery")
    assert db.execute("SELECT id FROM revisions WHERE state='active'").fetchall() == [(confirmed,)]
    events = db.execute("SELECT count(*) FROM audit WHERE user='system' AND action='rollback' "
                        "AND target=? AND success=1", (str(provisional),)).fetchone()
    assert events == (1,), f"expected one rollback event for revision {provisional}, got {events}"
api("POST", "config/confirm", version=apply(base))
print("Debian12 timed rollback: observed failure, client HTTPS restored, revision restored, next apply PASS")

# Force the first-save conflict even when the ordinary rollback run missed the scheduling window.
if clean_arm64:
    print("scheduled_conflict=FAIL", flush=True)
    hook = Path("/etc/apt/apt.conf.d/99netos-qa-check")
    hold = Path("/run/netos-qa-hold-check")
    assert not hook.exists() and not hold.exists()
    subprocess.run(["systemctl", "stop", "netosd"], check=True)
    Path("/var/lib/netos/component-updates.json").unlink(missing_ok=True)
    hold.touch()
    try:
        hook.write_text('APT::Update::Pre-Invoke { "i=0; while [ -e /run/netos-qa-hold-check ] && [ $i -lt 90 ]; do sleep 1; i=$((i+1)); done"; };\n')
        subprocess.run(["systemctl", "start", "netosd"], check=True)
        wait_for(Path("/run/netosd.ready").is_file, 180, "daemon not ready for scheduled check")
        csrf = api("POST", "login", {"username": "admin", "password": password})["csrf_token"]
        before = api("GET", "config")
        assert not before["dirty"] and not before["pending_confirmation"]
        assert not client_connected(), "client still reached the removed segment"

        def checking_packages():
            op = api("GET", "components/updates")["operation"]
            return op["active"] and op.get("kind") == "check" and op.get("stage") == "Проверка репозиториев Debian"

        wait_for(checking_packages, 150, "first scheduled package check did not start")
        saved = save_draft(with_segment, before, allow_scheduled_check=True, release_check=hold.unlink)
    finally:
        hold.unlink(missing_ok=True)
        hook.unlink(missing_ok=True)
    assert saved["dirty"]
    result = api("POST", "config/apply", {"draft_version": saved["draft_version"]})
    assert result["needs_confirm"]
    wait_for(client_connected, 30, "client could not reach segment after scheduled check")
    api("POST", "config/confirm", version=result["revision"])
    active = api("GET", "config")
    assert not active["dirty"] and not active["pending_confirmation"] and active["config"] == saved["config"]
    removal = api("PUT", "config", base, active["draft_version"])
    assert removal["dirty"]
    api("POST", "config/discard", version=removal["draft_version"])
    restored = api("GET", "config")
    assert not restored["dirty"] and restored["config"] == active["config"] and client_connected()
    api("POST", "config/confirm", version=apply(base))
    assert not client_connected(), "client retained access after segment removal"
    print("Debian12 arm64 scheduled package check: segment PUT 409, same version applied, client HTTPS, confirm and discard PASS")
    print("scheduled_conflict=PASS", flush=True)

ip("netns", "del", client)
