"""Best-effort: screenshot each finding's GitHub permalink (real page, line highlighted).

Runs only when report folders exist. Needs Playwright + chromium (installed in CI only
when there is something to shoot). Never fails the run: on any error it just skips, and
the rendered proof.png from report.py remains as the proof image.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from scanner.common import log  # noqa: E402


def shoot(url: str, out: Path) -> bool:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        log("playwright not installed; skipping github screenshots")
        return False
    try:
        with sync_playwright() as p:
            br = p.chromium.launch(args=["--no-sandbox"])
            pg = br.new_context(viewport={"width": 1400, "height": 1000}).new_page()
            pg.goto(url, wait_until="domcontentloaded", timeout=45000)
            # let the code view render and the #L<n> anchor scroll/highlight the line
            pg.wait_for_timeout(3500)
            pg.screenshot(path=str(out))
            br.close()
        return out.exists() and out.stat().st_size > 0
    except Exception as e:  # noqa: BLE001
        log(f"github screenshot failed for {url}: {e}")
        return False


def main() -> int:
    if len(sys.argv) < 2:
        return 2
    day = Path(sys.argv[1])
    n = 0
    for link in sorted(day.glob("*/attachments/proof_link.txt")):
        url = link.read_text(encoding="utf-8").strip().splitlines()[0] if link.exists() else ""
        if not url.startswith("https://"):
            continue
        out = link.parent / "proof_github.png"
        if out.exists():
            continue
        if shoot(url, out):
            n += 1
            ptu = link.parent.parent / "PROOF_TO_UPLOAD.md"
            try:
                if ptu.exists() and "proof_github.png" not in ptu.read_text(encoding="utf-8"):
                    with ptu.open("a", encoding="utf-8") as fh:
                        fh.write("- proof_github.png (screenshot of the real github.com page, line highlighted)\n")
            except OSError:
                pass
    log(f"github screenshots: {n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
