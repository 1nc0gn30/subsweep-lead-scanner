"""Tests for Shareable Scan Links (v2.6.0).

Pins the ?target=&preset= contract between the copy control, the one-shot
applier (prefill only — a replayed target must never auto-run the recon
simulation), the target character allowlist + cap, the direct click wiring
(no new inline handlers), the real control IDs in public/index.html, plus
the 2.6.0 release version pins.
"""

from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
HTML = (REPO / "public" / "index.html").read_text()


def test_share_button_present_and_wired():
    assert 'id="copyScanLinkBtn"' in HTML
    assert 'aria-label="Copy shareable scan link"' in HTML
    assert "getElementById('copyScanLinkBtn')" in HTML
    assert "addEventListener('click'" in HTML
    assert 'id="targetDomainInput"' in HTML
    assert 'id="presetSelect"' in HTML
    assert 'id="scanBtn"' in HTML


def test_oneshot_applier_prefill_only():
    assert "function applyScanFromURL()" in HTML
    assert "function copyScanLink(" in HTML
    assert "function buildScanLink()" in HTML
    assert "function validReplayTarget(" in HTML
    assert "__scanConsumed" in HTML
    assert "applyScanFromURL();" in HTML
    # A replayed target must never auto-fire the recon simulation: the only
    # submit path is the form's onsubmit + the Scan button.
    assert "handleScanSubmit" in HTML
    after = HTML.split("function applyScanFromURL(")[1].split("function buildScanLink(")[0]
    assert "handleScanSubmit" not in after
    assert "performScan" not in after


def test_values_validated_and_bounded():
    assert "REPLAY_PRESETS.includes(preset)" in HTML
    assert ".slice(0, 253)" in HTML
    assert "/^[a-z0-9.\\-:[\\]]+$/" in HTML
    for preset in ("acme-cloud.io", "stripe-checkout-demo.net",
                   "cyber-defense-labs.com", "green-energy-tech.org"):
        assert f'value="{preset}"' in HTML, f"missing preset {preset}"


def test_no_new_inline_handlers_for_scan_link():
    assert HTML.count('id="copyScanLinkBtn"') == 1
    assert "onclick=\"copyScanLink" not in HTML
    assert "onclick=\"buildScanLink" not in HTML
    assert "onclick=\"applyScanFromURL" not in HTML


def test_version_pinned():
    assert "v2.6.0" in HTML
    assert "v2.5.0" not in HTML
    assert '"version": "2.6.0"' in (REPO / "package.json").read_text()
