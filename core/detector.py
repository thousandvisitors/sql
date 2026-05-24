from dataclasses import dataclass

import payloads
from core.utils import (
    c_info, c_ok, c_err, c_warn,
    make_request, response_similarity, print_success_banner,
)


@dataclass
class DetectionResult:
    param: str
    method: str           # "error" | "boolean" | "time"
    baseline_response: str
    payload_used: str


def _inject(base_url, params, param, value, cookies, timeout):
    injected = dict(params)
    injected[param] = value
    return make_request(base_url, injected, cookies, timeout)


def detect_error_based(base_url, params, param, cookies, timeout) -> DetectionResult | None:
    for payload in payloads.ERROR_PAYLOADS:
        resp, _ = _inject(base_url, params, param, payload, cookies, timeout)
        if resp is None:
            continue
        body_lower = resp.text.lower()
        for pattern in payloads.SQL_ERROR_PATTERNS:
            if pattern in body_lower:
                print(c_ok(f"  [+] Error-based SQLi detected on param '{param}' with payload: {payload!r}"))
                print(c_ok(f"      Matched error pattern: {pattern!r}"))
                return DetectionResult(param, "error", resp.text, payload)
    return None


def detect_boolean_based(base_url, params, param, cookies, timeout) -> DetectionResult | None:
    baseline_resp, _ = make_request(base_url, params, cookies, timeout)
    if baseline_resp is None:
        return None
    baseline = baseline_resp.text

    for true_payload, false_payload in zip(payloads.BOOL_TRUE_PAYLOADS, payloads.BOOL_FALSE_PAYLOADS):
        true_resp, _ = _inject(base_url, params, param, true_payload, cookies, timeout)
        false_resp, _ = _inject(base_url, params, param, false_payload, cookies, timeout)
        if true_resp is None or false_resp is None:
            continue

        sim_true_base = response_similarity(baseline, true_resp.text)
        sim_false_base = response_similarity(baseline, false_resp.text)
        sim_true_false = response_similarity(true_resp.text, false_resp.text)

        # true-payload should resemble baseline; false-payload should differ
        if sim_true_base > 0.7 and sim_true_false < 0.85 and sim_false_base < 0.85:
            print(c_ok(f"  [+] Boolean-based SQLi detected on param '{param}'"))
            print(c_ok(f"      True payload: {true_payload!r}  sim_to_base={sim_true_base:.2f}"))
            print(c_ok(f"      False payload: {false_payload!r}  sim_to_base={sim_false_base:.2f}"))
            return DetectionResult(param, "boolean", baseline, true_payload)
    return None


def detect_time_based(base_url, params, param, cookies, timeout) -> DetectionResult | None:
    for payload in payloads.TIME_PAYLOADS:
        effective_timeout = max(timeout, payloads.SLEEP_SECONDS + 3)
        resp, elapsed = _inject(base_url, params, param, payload, cookies, effective_timeout)
        if elapsed >= payloads.TIME_THRESHOLD:
            print(c_ok(f"  [+] Time-based SQLi detected on param '{param}' (elapsed {elapsed:.1f}s)"))
            print(c_ok(f"      Payload: {payload!r}"))
            baseline = resp.text if resp else ""
            return DetectionResult(param, "time", baseline, payload)
    return None


def run_detection(
    base_url: str,
    params: dict[str, str],
    cookies: dict[str, str],
    test_params: list[str] | None = None,
    timeout: int = 10,
) -> list[DetectionResult]:
    targets = test_params if test_params else list(params.keys())
    results: list[DetectionResult] = []

    for param in targets:
        print(c_info(f"\n[*] Testing parameter: {param!r}"))

        result = detect_error_based(base_url, params, param, cookies, timeout)
        if result:
            results.append(result)
            continue

        print(c_info(f"  [-] No error-based SQLi on '{param}', trying boolean-based..."))
        result = detect_boolean_based(base_url, params, param, cookies, timeout)
        if result:
            results.append(result)
            continue

        print(c_info(f"  [-] No boolean-based SQLi on '{param}', trying time-based..."))
        result = detect_time_based(base_url, params, param, cookies, timeout)
        if result:
            results.append(result)
            continue

        print(c_warn(f"  [!] No SQLi detected on parameter '{param}'"))

    if results:
        print_success_banner(
            "SQL INJECTION VULNERABILITY CONFIRMED",
            [f"Parameter : {r.param!r}  Method: {r.method}-based" for r in results]
            + [f"Payload   : {r.payload_used!r}" for r in results],
        )

    return results
