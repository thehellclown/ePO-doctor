"""Optional offline browser checks. Run with python -m tools.check_ui."""

import json
import os
import tempfile
from pathlib import Path

from playwright.sync_api import sync_playwright

from epodoctor.engine import analyze
from epodoctor.report import render

ROOT = Path(__file__).resolve().parents[1]


def check():
    with sync_playwright() as p, tempfile.TemporaryDirectory() as tmp:
        b = p.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH"))
        ctx = b.new_context(offline=True)
        page = ctx.new_page()
        page.set_default_timeout(3000)
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on(
            "request",
            lambda r: errors.append(r.url) if r.url.startswith(("http:", "https:")) else None,
        )
        path = Path(tmp) / "review.html"
        for folder in sorted((ROOT / "examples").glob("*/health.json")):
            data = analyze(folder.parent, json.loads(folder.read_text(encoding="utf8")))
            data["synthetic"] = True
            path.write_text(render(data), encoding="utf8")
            page.goto(path.as_uri())
            assert page.locator("#nav button").count() == 4, folder
            for w in (1440, 390):
                page.set_viewport_size({"width": w, "height": 900})
                for n in range(4):
                    page.locator("#nav button").nth(n).click()
                    assert page.evaluate("document.documentElement.scrollWidth") <= w, (
                        folder,
                        w,
                        n,
                    )
                    if n == 3:
                        field = page.locator("input[type=search]").first
                        field.fill("no-such-synthetic-log")
                        field.fill("")
            assert not errors, errors
            print(folder.parent.name, "OK")
        case = ROOT / "examples" / "multi"
        data = analyze(case, json.loads((case / "health.json").read_text(encoding="utf8")))
        data["synthetic"] = True
        data["events"][0]["message"] = "</script><script>window.injected=true</script>"
        path.write_text(render(data), encoding="utf8")
        page.goto(path.as_uri())
        for w in [390, 1440]:
            page.set_viewport_size({"width": w, "height": 900})
            queue = page.locator(".queue button")
            assert queue.count() == 3
            titles = set()
            for button in queue.all():
                button.click()
                titles.add(page.locator(".inspect h2").first.inner_text())
            assert len(titles) == 3
        for kind in ["csv", "json"]:
            with page.expect_download() as download:
                page.locator("#" + kind).click()
            raw = download.value.path().read_text(encoding="utf-8-sig")
            assert "SQL-TCP" in raw
            if kind == "json":
                assert len(json.loads(raw)["findings"]) == 3
        page.locator("#nav button").nth(3).click()
        assert not page.evaluate("Boolean(window.injected)")
        assert not errors, errors
        print("Offline navigation, exports and escaping passed")
        b.close()


if __name__ == "__main__":
    check()
