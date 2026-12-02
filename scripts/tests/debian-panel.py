"""Verify navigation in the installed Debian guest using the production UI and API."""

import csv
import hashlib
import json
import os
from pathlib import Path
import sys
from urllib.parse import quote, urlsplit

from playwright.sync_api import expect, sync_playwright


ROOT = Path(__file__).resolve().parents[2]
ORIGIN = "https://127.0.0.1:18443"


def main(output, digest):
    with (ROOT / "docs/page-contracts.tsv").open(encoding="utf-8") as registry:
        rows = list(csv.DictReader(registry, delimiter="\t"))
    pages = {r["page"]: {"label": r["label"], "status": "NOT RUN"} for r in rows}
    labels = {r["label"] for r in rows}
    if not pages or len(pages) != len(rows) or len(labels) != len(rows):
        raise ValueError("invalid page registry")
    result = dict(sha=os.environ["GITHUB_SHA"], sha256=digest, pages=pages, status="FAIL", draft_discard="NOT RUN")
    stage = "login"
    try:
        password = next(line.partition(":")[2].strip() for line in sys.stdin if line.startswith("Пароль:"))
        with sync_playwright() as pw:
            browser = pw.chromium.launch(executable_path=os.environ["PLAYWRIGHT_CHROMIUM_EXECUTABLE"])
            page = browser.new_page(ignore_https_errors=True, viewport={"width": 1440, "height": 1000})
            page.set_default_timeout(12000)
            errors = []
            page.on("pageerror", lambda _: errors.append(True))
            page.goto(ORIGIN)
            page.get_by_label("Пользователь", exact=True).fill("admin")
            page.get_by_label("Пароль", exact=True).fill(password)
            with page.expect_response(lambda r: urlsplit(r.url).path == "/api/config" and r.request.method == "GET") as config:
                page.get_by_role("button", name="Войти", exact=True).click()
            assert config.value.ok, "configuration unavailable"
            before = config.value.json()
            original = before["config"]["system"]["hostname"]
            stage = "menu"
            menu = page.locator("aside.sidebar").get_by_role("navigation")
            nav = menu.get_by_role("button")
            expect(nav.first).to_be_visible()
            actual = [button.get_attribute("aria-label") for button in nav.all()]
            if len(actual) != len(labels) or set(actual) != labels:
                result["missing"] = sorted(labels - set(actual))
                result["extra"] = sorted(str(label) for label in set(actual) - labels)
                raise ValueError("menu differs from page registry")
            for key, row in pages.items():
                stage = key
                try:
                    button = menu.get_by_role("button", name=row["label"], exact=True)
                    button.click()
                    expect(button).to_have_attribute("aria-current", "page")
                    expect(page).to_have_url(ORIGIN + "/#" + key)
                    expect(page.get_by_role("heading", level=1, name=row["label"], exact=True)).to_be_visible()
                    row["status"] = "PASS"
                except Exception as exc:
                    row.update(status="FAIL", reason=type(exc).__name__)
            result["page_errors"] = len(errors)
            stage = "assets"
            expected = json.loads((output.parent / "panel-assets.json").read_text(encoding="utf-8"))
            actual_hashes = result["assets_sha256"] = {}
            for name in expected:
                if any(part in {"", ".", ".."} for part in name.split("/")):
                    raise ValueError("invalid asset path")
                path = "/" if name == "index.html" else "/" + quote(name)
                response = page.request.get(ORIGIN + path, max_redirects=0)
                try:
                    if response.status == 200:
                        actual_hashes[name] = hashlib.sha256(response.body()).hexdigest()
                finally:
                    response.dispose()
            if not {"index.html", "app.js"} <= expected.keys() or actual_hashes != expected:
                raise ValueError("served assets differ from build")
            stage = "draft_discard"
            result[stage] = "FAIL"
            menu.get_by_role("button", name=pages["system"]["label"], exact=True).click()
            hostname = page.get_by_label("Имя хоста", exact=True)
            assert not before["dirty"] and not before["pending_confirmation"], "expected a clean initial configuration"
            expect(hostname).to_have_value(original)
            edited = "qa-draft" if original != "qa-draft" else "qa-draft-alt"
            with page.expect_response(lambda r: urlsplit(r.url).path == "/api/config" and r.request.method == "PUT") as saved:
                hostname.fill(edited)
            assert saved.value.ok, f"draft save returned {saved.value.status}"
            with page.expect_response(lambda r: urlsplit(r.url).path == "/api/config" and r.request.method == "GET") as loaded:
                page.reload()
            draft = loaded.value.json()
            assert draft["dirty"] and draft["config"]["system"]["hostname"] == edited
            expect(hostname).to_have_value(edited)
            with page.expect_response(lambda r: urlsplit(r.url).path == "/api/config/discard" and r.request.method == "POST") as discard:
                page.get_by_role("button", name="Отменить", exact=True).click()
            assert discard.value.ok, f"discard returned {discard.value.status}"
            expect(hostname).to_have_value(original)
            restored = page.request.get(ORIGIN + "/api/config").json()
            assert not restored["dirty"] and not restored["pending_confirmation"] and restored["config"]["system"]["hostname"] == original
            result[stage] = "PASS"
            result["page_errors"] = len(errors)
            if not errors and all(row["status"] == "PASS" for row in pages.values()):
                result["status"] = "PASS"
            browser.close()
    except Exception as exc:
        result.update(stage=stage, reason=type(exc).__name__)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for key, row in pages.items():
        print(row["status"], key)
    print("Installed panel:", result["status"], result.get("stage", ""), result.get("reason", ""))
    return int(result["status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main(Path(sys.argv[1]), sys.argv[2]))
