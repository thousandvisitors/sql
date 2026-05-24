"""Reflected XSS detection for GET parameters."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

import payloads
from core.utils import c_info, c_ok, c_err, c_warn, make_request, print_success_banner


@dataclass
class XssResult:
    param: str
    payload_label: str
    payload: str
    context: str          # how the marker was found: "script", "event", "tag", "uri", "plain"
    evidence: str         # the matched snippet from the response


def _inject(base_url, params, param, value, cookies, timeout):
    injected = dict(params)
    injected[param] = value
    resp, _ = make_request(base_url, injected, cookies, timeout)
    return resp


def _check_reflection(html: str, marker: str) -> tuple[str, str] | None:
    """
    Return (context_label, evidence_snippet) if marker appears reflected
    in an executable context, or ("plain", snippet) if reflected at all.
    Returns None if not reflected.
    """
    if marker not in html:
        return None

    for pattern_tmpl, label in [
        (r'<script[^>]*>[^<]*{marker}[^<]*</script>', "script-block"),
        (r'on\w+\s*=\s*["\']?[^"\'<>]*{marker}',     "event-handler"),
        (r'javascript:[^"\'<>\s]*{marker}',            "js-uri"),
        (r'<[^>]*{marker}[^>]*>',                      "tag-attribute"),
    ]:
        pattern = pattern_tmpl.replace("{marker}", re.escape(marker))
        m = re.search(pattern, html, re.IGNORECASE | re.DOTALL)
        if m:
            snippet = m.group(0)[:120]
            return label, snippet

    # Marker reflected but not in a dangerous context (e.g., HTML-encoded)
    idx = html.index(marker)
    snippet = html[max(0, idx - 40): idx + len(marker) + 40].replace("\n", " ")
    return "plain-reflection", snippet


def _is_html_encoded(html: str, marker: str) -> bool:
    """True if marker only appears in HTML-entity-encoded form (not exploitable)."""
    encoded_lt = html.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
    return marker in encoded_lt and marker not in html


def detect_xss(
    base_url: str,
    params: dict[str, str],
    cookies: dict[str, str],
    test_params: list[str] | None = None,
    timeout: int = 10,
) -> list[XssResult]:
    targets = test_params if test_params else list(params.keys())
    results: list[XssResult] = []

    for param in targets:
        print(c_info(f"\n[*] XSS testing parameter: {param!r}"))

        # Baseline: check if the param value is reflected at all
        baseline_resp = _inject(base_url, params, param, payloads.XSS_MARKER, cookies, timeout)
        if baseline_resp is None:
            print(c_warn(f"  [!] No response for baseline probe on '{param}', skipping."))
            continue

        if payloads.XSS_MARKER not in baseline_resp.text:
            print(c_warn(f"  [-] Parameter '{param}' is not reflected in the response. Likely not injectable."))
            continue

        print(c_ok(f"  [+] Marker reflected in baseline — parameter '{param}' is reflected. Testing payloads..."))

        found_for_param = False
        for label, template in payloads.XSS_PAYLOADS:
            payload = template.replace("{marker}", payloads.XSS_MARKER)
            resp = _inject(base_url, params, param, payload, cookies, timeout)
            if resp is None:
                continue

            detection = _check_reflection(resp.text, payloads.XSS_MARKER)
            if detection is None:
                continue

            context, evidence = detection

            if context == "plain-reflection":
                # Check if it's just HTML-encoded (safe) or truly reflected
                # Look for raw < or event handler alongside the marker
                has_raw_tag = bool(re.search(
                    r'<[^>]*' + re.escape(payloads.XSS_MARKER) + r'|'
                    + re.escape(payloads.XSS_MARKER) + r'[^<]*>',
                    resp.text
                ))
                if not has_raw_tag:
                    # Only encoded reflection — record but mark lower severity
                    print(c_warn(f"    [~] {label}: reflected but HTML-encoded (low risk) — snippet: {evidence[:80]!r}"))
                    continue

            severity = {
                "script-block":  "CRITICAL",
                "event-handler": "HIGH",
                "js-uri":        "HIGH",
                "tag-attribute": "MEDIUM",
                "plain-reflection": "LOW",
            }.get(context, "INFO")

            color_fn = c_ok if severity in ("CRITICAL", "HIGH") else c_warn
            print(color_fn(f"    [!] {severity} — {label} [{context}]"))
            print(color_fn(f"        Payload : {payload[:100]!r}"))
            print(color_fn(f"        Evidence: {evidence!r}"))

            results.append(XssResult(
                param=param,
                payload_label=label,
                payload=payload,
                context=context,
                evidence=evidence,
            ))
            found_for_param = True
            # Continue testing all payloads to find the most dangerous vector

        if not found_for_param:
            print(c_warn(f"  [!] No exploitable XSS found on '{param}' (parameter is reflected but payloads were sanitized)."))

    if results:
        severity_map = {
            "script-block":     "CRITICAL",
            "event-handler":    "HIGH",
            "js-uri":           "HIGH",
            "tag-attribute":    "MEDIUM",
            "plain-reflection": "LOW",
        }
        lines = []
        for r in results:
            sev = severity_map.get(r.context, "INFO")
            lines.append(f"[{sev}] param={r.param!r}  vector={r.payload_label}  ctx={r.context}")
        print_success_banner("REFLECTED XSS VULNERABILITY CONFIRMED", lines)

    return results


def print_xss_summary(results: list[XssResult]) -> None:
    from core.utils import print_table
    if not results:
        return
    rows = []
    severity_order = {"script-block": 0, "event-handler": 1, "js-uri": 1, "tag-attribute": 2, "plain-reflection": 3}
    sorted_results = sorted(results, key=lambda r: severity_order.get(r.context, 9))
    for r in sorted_results:
        severity = {
            "script-block":   "CRITICAL",
            "event-handler":  "HIGH",
            "js-uri":         "HIGH",
            "tag-attribute":  "MEDIUM",
            "plain-reflection": "LOW",
        }.get(r.context, "INFO")
        rows.append([r.param, severity, r.payload_label, r.context, r.evidence[:60]])
    print_table(["Param", "Severity", "Payload", "Context", "Evidence"], rows)
