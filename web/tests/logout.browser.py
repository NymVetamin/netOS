"""Failed logout keeps the session and says so; all APIs are local fixtures."""
import asyncio, importlib.util
from pathlib import Path
from playwright.async_api import async_playwright, expect

spec = importlib.util.spec_from_file_location("fixture", Path(__file__).with_name("ui-review-regressions.browser.py"))
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)


async def main():
    async with async_playwright() as p:
        browser = await p.chromium.launch()
        page, state = await shared.fixture(browser, {"role": "admin"})
        status, tokens = {"code": 500}, []

        async def logout(r):
            tokens.append(r.request.headers.get("x-netos-csrf"))
            await r.fulfill(status=status["code"], json={"error": "диск недоступен"} if status["code"] >= 400 else {"ok": True})

        await page.route("**/api/logout", logout)
        await page.goto("http://netos.test/#services")
        button = page.get_by_role("button", name="Выйти", exact=True)
        await button.click()
        await expect(page.get_by_text("Не удалось выйти")).to_be_visible()
        await expect(button).to_be_visible()
        status["code"] = 200
        await button.click()
        await expect(page.get_by_role("button", name="Войти")).to_be_visible()
        # The retry must still carry the CSRF token of the surviving session.
        assert tokens == ["test", "test"], tokens
        page, state = await shared.fixture(browser, {"role": "admin"})
        await page.route("**/api/logout", lambda r: r.fulfill(status=401, json={"error": "сессия истекла"}))
        await page.goto("http://netos.test/#services")
        await page.get_by_role("button", name="Выйти", exact=True).click()
        await expect(page.get_by_role("button", name="Войти")).to_be_visible()
        assert not state["errors"], state["errors"]
        await browser.close()
    print("logout failure/retry/expired PASS")


asyncio.run(main())
