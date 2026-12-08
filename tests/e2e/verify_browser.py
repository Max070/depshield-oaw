#!/usr/bin/env python3
"""
Real headless Google Chrome Playwright E2E suite verifying:
1. DepShield Desk zero-key workbench, Privacy Firewall, ECDSA P-256 chain + 1-byte tamper,
   <oaw-trust-badge> Shadow DOM drawer, and Live §6 Conformance Lab (7/7 PASS).
2. LicenseLedger Peer standalone SPDX matrix workbench & <oaw-trust-badge>.
3. Full cross-origin peer linking across http://127.0.0.1:8080 <-> http://localhost:8081:
   - Consent Card appears BEFORE any network request hits LicenseLedger Peer
   - Declining Consent leaves Site B request log at 0
   - Allowing Consent executes Site B locally in Chrome, calls bridged evaluate_license_matrix,
     and guarantees ZERO Authorization header / BYOK key / private package names hit Site B
   - Irreversible seal_security_attestation opens custom confirmation dialog, respects decline,
     and seals an ECDSA P-256 record upon confirmation
4. Mobile viewport (390x844) layout check with zero horizontal overflow.
"""

import json
import os
import subprocess
import time
import urllib.request
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
SHOTS = ROOT / "docs" / "screenshots"
SHOTS.mkdir(parents=True, exist_ok=True)

LOG_A = Path("/tmp/e2e-site-a.jsonl")
LOG_B = Path("/tmp/e2e-site-b.jsonl")


def wait_http(url: str, timeout: float = 8.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as res:
                if res.status == 200:
                    return
        except Exception:
            time.sleep(0.15)
    raise RuntimeError(f"Timed out waiting for {url}")


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


def clear_file(path: Path) -> None:
    path.write_text("", encoding="utf-8")


def main() -> int:
    for p in (LOG_A, LOG_B):
        if p.exists():
            p.unlink()

    proc_a = subprocess.Popen(
        [
            "node",
            str(ROOT / "vendor/agentic-web/scripts/serve_site.mjs"),
            str(ROOT / "sites/depshield-desk"),
            "--port", "8080",
            "--open-as", "127.0.0.1",
            "--log", str(LOG_A),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    proc_b = subprocess.Popen(
        [
            "node",
            str(ROOT / "vendor/agentic-web/scripts/serve_site.mjs"),
            str(ROOT / "sites/licenseledger-peer"),
            "--port", "8081",
            "--open-as", "localhost",
            "--log", str(LOG_B),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    proc_llm = subprocess.Popen(
        ["node", str(ROOT / "scripts/mock-router.mjs"), "8089"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    try:
        wait_http("http://127.0.0.1:8080/")
        wait_http("http://localhost:8081/")
        wait_http("http://127.0.0.1:8089/v1/models")

        console_errors: list[str] = []
        page_errors: list[str] = []

        with sync_playwright() as p:
            browser = p.chromium.launch(
                executable_path="/usr/bin/google-chrome",
                headless=True,
                args=["--no-sandbox", "--disable-gpu"],
            )
            context = browser.new_context(viewport={"width": 1440, "height": 900})
            page = context.new_page()

            def on_console(msg):
                if msg.type == "error":
                    txt = msg.text
                    # Ignore known benign password-field DOM hint if logged as error
                    if "Password field is not contained in a form" in txt:
                        return
                    console_errors.append(txt)

            page.on("console", on_console)
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            # --- TEST 1: Site A Zero-Key Interactive Workbench ---
            page.goto("http://127.0.0.1:8080/", wait_until="networkidle")
            page.wait_for_function("() => document.querySelector('#kpi-total-pkgs')?.textContent === '10'")
            assert page.locator("#kpi-private-redacted").inner_text() == "2"
            assert page.locator("#findings-tbody tr").count() >= 5
            assert page.locator("#severity-chart svg").count() == 1
            page.screenshot(path=str(SHOTS / "00-depshield-workbench.png"), full_page=False)

            # Open <oaw-trust-badge> Shadow DOM drawer
            badge_pill = page.locator("oaw-trust-badge").locator(".oaw-pill")
            badge_pill.click()
            drawer = page.locator("oaw-trust-badge").locator("#oaw-trust-drawer")
            assert drawer.is_visible()
            assert "http://localhost:8081" in drawer.inner_text()
            page.screenshot(path=str(SHOTS / "01-depshield-workbench-trust.png"), full_page=False)
            page.locator("oaw-trust-badge").locator(".oaw-close").click()
            assert not drawer.is_visible()

            # Privacy Vault & Firewall tab
            page.click("#tab-btn-privacy")
            assert page.locator("#panel-privacy").is_visible()
            pub_text = page.locator("#firewall-public-preview").inner_text()
            priv_text = page.locator("#firewall-private-preview").inner_text()
            assert "@acme-internal/ledger-core" not in pub_text
            assert "@acme-internal/ledger-core" in priv_text
            assert "secops-lead@acme-internal.example" in priv_text
            page.screenshot(path=str(SHOTS / "02-privacy-firewall.png"), full_page=False)

            # Cryptographic Attestations tab + Tamper Test
            page.click("#tab-btn-attestations")
            page.fill("#seal-auditor-input", "Ada Lovelace")
            page.select_option("#seal-env-select", "staging")
            page.fill("#seal-note-input", "Verified safe upgrade path")
            page.click("#seal-submit-btn")
            page.wait_for_function("() => document.querySelectorAll('#attestations-list .attestation-card').length === 1")
            page.click("#verify-chain-btn")
            page.wait_for_function("() => document.querySelector('#chain-status-banner')?.textContent.includes('verified intact')")
            page.click("#tamper-test-btn")
            page.wait_for_function("() => document.querySelector('#chain-status-banner')?.textContent.includes('TAMPER DETECTED')")
            page.screenshot(path=str(SHOTS / "03-attestations-ledger.png"), full_page=False)
            page.click("#restore-chain-btn")
            page.wait_for_function("() => document.querySelector('#chain-status-banner')?.textContent.includes('verified intact')")

            # Spec §6 Conformance Lab tab
            page.click("#tab-btn-conformance")
            page.click("#run-conformance-btn")
            page.wait_for_function("() => document.querySelector('#conformance-summary')?.textContent.includes('7/7')")
            assert page.locator("#conformance-list .conf-item.pass").count() == 7
            page.screenshot(path=str(SHOTS / "04-conformance-lab.png"), full_page=False)

            # --- TEST 2: Site B Standalone Workbench ---
            page.goto("http://localhost:8081/", wait_until="networkidle")
            page.wait_for_function("() => document.querySelector('#matrix-tbody tr') !== null")
            assert page.locator("#count-conflict").inner_text() == "1"
            assert page.locator("#matrix-chart svg").count() == 1
            page.locator("oaw-trust-badge").locator(".oaw-pill").click()
            assert page.locator("oaw-trust-badge").locator("#oaw-trust-drawer").is_visible()
            page.screenshot(path=str(SHOTS / "05-licenseledger-peer.png"), full_page=False)
            page.locator("oaw-trust-badge").locator(".oaw-close").click()

            # --- TEST 3: Cross-Origin Peer Linking + Consent Card + BYOK Isolation + Irreversible Dialog ---
            page.goto("http://127.0.0.1:8080/", wait_until="networkidle")
            page.wait_for_selector("#ns-input")
            clear_file(LOG_B)

            # Configure BYOK settings against local SSE Mock Router
            page.locator(".ns-settings").evaluate("el => el.open = true")
            page.locator(".ns-settings-advanced").evaluate("el => el.open = true")
            page.fill("#ns-key", "sk-test-oaw-secret-9999")
            page.fill("#ns-router", "http://127.0.0.1:8089/v1")
            page.fill("#ns-model", "alibaba/qwen3.8-flash")
            page.click("#ns-apply")
            page.wait_for_function(
                "() => document.querySelector('#assistant-status')?.textContent.includes('connected') || document.querySelector('#ns-in-use')?.textContent.includes('9999')"
            )

            # Trigger peer call -> Consent card MUST appear BEFORE Site B receives any HTTP request
            page.fill("#ns-input", "Ask LicenseLedger Peer whether our scanned SPDX licenses conflict with proprietary-saas.")
            page.click("#ns-send")
            consent_card = page.locator("#ns-msgs .ns-consent").last
            consent_card.wait_for(state="visible", timeout=10000)

            assert len(read_jsonl(LOG_B)) == 0, "Site B was contacted BEFORE user answered Consent Card!"
            consent_card.scroll_into_view_if_needed()
            page.screenshot(path=str(SHOTS / "06-consent-card.png"), full_page=False)

            # Decline first -> Site B log must remain empty
            consent_card.locator('button[data-d="decline"]').click()
            page.wait_for_function("() => !document.querySelector('#ns-input')?.disabled && document.querySelectorAll('#ns-msgs .ns-msg.bot').length >= 3")
            assert len(read_jsonl(LOG_B)) == 0, "Site B was contacted after user clicked Decline!"

            # Send again and Allow -> Site B runs locally in browser with bridged tools
            page.fill("#ns-input", "Ask LicenseLedger Peer whether our scanned SPDX licenses conflict with proprietary-saas.")
            page.click("#ns-send")
            consent_card_2 = page.locator("#ns-msgs .ns-consent").last
            consent_card_2.wait_for(state="visible", timeout=10000)
            consent_card_2.locator('button[data-d="allow"]').click()

            page.wait_for_function(
                """() => {
                    const msgs = [...document.querySelectorAll('#ns-msgs .ns-msg.bot:not(.ns-consent):not(.ns-turn-status)')];
                    return msgs.some(m => m.textContent.includes('LicenseLedger Peer reported:') && (m.textContent.includes('conflict-detected') || m.textContent.includes('AGPL-3.0-only')));
                }""",
                timeout=20000,
            )

            site_b_reqs = read_jsonl(LOG_B)
            assert len(site_b_reqs) >= 3, f"Expected Site B manifest/network/bridge requests, got {site_b_reqs}"
            paths_b = {r["path"] for r in site_b_reqs}
            assert "/agent-manifest.json" in paths_b
            assert "/license_policy_desk.network.json" in paths_b
            assert "/bridge/action-bridge.html" in paths_b
            for req in site_b_reqs:
                assert req["authorization"] is False, f"BYOK key leaked to Site B in {req}"
            raw_b_log = LOG_B.read_text(encoding="utf-8")
            assert "sk-test-oaw-secret-9999" not in raw_b_log
            assert "@acme-internal" not in raw_b_log

            # Trigger irreversible seal_security_attestation through runtime
            page.click("#tab-btn-attestations")
            before_att_count = page.locator("#attestations-list .attestation-card").count()

            page.fill("#ns-input", "Seal a production security attestation now.")
            page.click("#ns-send")
            review_dialog = page.locator("dialog.assistant-review")
            review_dialog.wait_for(state="visible", timeout=10000)
            dialog_text = review_dialog.inner_text()
            assert "Jordan Vance" in dialog_text
            assert "production" in dialog_text
            assert "Private Packages Kept Local" in dialog_text
            page.screenshot(path=str(SHOTS / "07-confirm-dialog.png"), full_page=False)

            # Decline custom confirmation dialog -> attestation count unchanged
            review_dialog.locator("button.assistant-decline").click()
            page.wait_for_function("() => !document.querySelector('dialog.assistant-review')")
            page.wait_for_function("() => !document.querySelector('#ns-input')?.disabled")
            assert page.locator("#attestations-list .attestation-card").count() == before_att_count

            # Trigger again and Confirm -> new ECDSA P-256 attestation sealed
            page.fill("#ns-input", "Seal a production security attestation now.")
            page.click("#ns-send")
            review_dialog_2 = page.locator("dialog.assistant-review")
            review_dialog_2.wait_for(state="visible", timeout=10000)
            review_dialog_2.locator("button:not(.assistant-decline)").first.click()
            page.wait_for_function(
                f"() => document.querySelectorAll('#attestations-list .attestation-card').length === {before_att_count + 1}",
                timeout=10000,
            )

            # --- TEST 4: Mobile Viewport Responsive Check ---
            page.set_viewport_size({"width": 390, "height": 844})
            page.click("#tab-btn-workbench")
            page.evaluate("() => window.scrollTo(0, 0)")
            overflow = page.evaluate("() => document.documentElement.scrollWidth > window.innerWidth + 2")
            assert not overflow, "Detected horizontal overflow at 390px mobile viewport!"
            page.screenshot(path=str(SHOTS / "08-mobile-depshield.png"), full_page=False)

            browser.close()

        assert len(page_errors) == 0, f"Uncaught page errors: {page_errors}"
        assert len(console_errors) == 0, f"Console errors: {console_errors}"
        print("E2E OK: All browser assertions, consent checks, BYOK isolation, confirmation dialogs, and mobile checks passed!")
        return 0
    finally:
        for proc in (proc_a, proc_b, proc_llm):
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
