#!/usr/bin/env python3
"""Web vulnerability testing tool — SQLi + XSS interactive mode (authorized use / DVWA)."""

import sys
from urllib.parse import urlparse

from colorama import init

from core.utils import (
    c_bold, c_info, c_ok, c_err, c_warn,
    parse_cookie_string, extract_url_params,
)
from core.detector import run_detection, DetectionResult
from core.exploiter import run_exploitation
from core.xss_detector import detect_xss, print_xss_summary

init(autoreset=True)

DEFAULT_COOKIE = "PHPSESSID=fu2ui12uo6cn256vet33enoag5; security=low"

BANNER = r"""
 ___  ___  _      ___  _  _     _  _______  ___  ___  ___  ___  ___
/ __>/ _ \| |    |_ _|| \| |   | ||  ___  ||_ _||  _>/ __>|_ _|/ _ \
\__ \| | || |__   | | |    |   | || |   | | | | | <_>\__ \ | || | | |
<___/\__\_|_____|___| |_|\_|  _/ ||_|   |_| |_| |___><___/ |_| \___/
                              |__/
      Web Vuln Testing Tool  |  SQLi + XSS  |  Authorized Use Only
"""


# ---------------------------------------------------------------------------
# Input helpers
# ---------------------------------------------------------------------------

def _ask(prompt: str) -> str:
    try:
        return input(prompt).strip()
    except (KeyboardInterrupt, EOFError):
        print()
        print(c_warn("\n[!] Interrupted. Exiting."))
        sys.exit(0)


def _choose(prompt: str, options: list[str]) -> str:
    """Show a numbered menu and return the chosen option string."""
    for i, opt in enumerate(options, 1):
        print(c_info(f"  [{i}] {opt}"))
    while True:
        raw = _ask(prompt)
        if raw.isdigit() and 1 <= int(raw) <= len(options):
            return options[int(raw) - 1]
        # Also allow typing the option directly
        if raw.lower() in [o.lower() for o in options]:
            return next(o for o in options if o.lower() == raw.lower())
        print(c_warn(f"  [!] Invalid choice. Enter a number 1-{len(options)}."))


def _validate_url(url: str) -> bool:
    try:
        p = urlparse(url)
        return p.scheme in ("http", "https") and bool(p.netloc)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# SQLi interactive flow
# ---------------------------------------------------------------------------

def _sqli_menu(
    detection_results: list[DetectionResult],
    base_url: str,
    params: dict[str, str],
    cookies: dict[str, str],
    timeout: int,
) -> None:
    """Interactive SQLi sub-menu after detection."""
    while True:
        print()
        print(c_bold("  SQLi 功能选择:"))
        options = [
            "数据库信息 & Schema 枚举 (自动)",
            "选择指定参数进行利用",
            "返回主菜单",
        ]
        choice = _choose(c_info("  请选择 > "), options)

        if choice == options[2]:
            break

        elif choice == options[0]:
            # Auto-exploit first detected result
            target = detection_results[0]
            run_exploitation(
                result=target,
                base_url=base_url,
                params=params,
                cookies=cookies,
                timeout=timeout,
            )

        elif choice == options[1]:
            if len(detection_results) == 1:
                target = detection_results[0]
                print(c_info(f"  [*] 使用参数: {target.param!r} (唯一可注入参数)"))
            else:
                print(c_bold("\n  可注入参数:"))
                param_options = [r.param for r in detection_results]
                chosen_param = _choose(c_info("  选择参数 > "), param_options)
                target = next(r for r in detection_results if r.param == chosen_param)

            print()
            print(c_bold("  注入操作:"))
            action_options = [
                "完整利用 (DB信息 + Schema + 数据 Dump)",
                "仅获取数据库信息",
                "返回",
            ]
            action = _choose(c_info("  请选择 > "), action_options)

            if action == action_options[2]:
                continue
            elif action == action_options[0]:
                run_exploitation(
                    result=target,
                    base_url=base_url,
                    params=params,
                    cookies=cookies,
                    timeout=timeout,
                )
            elif action == action_options[1]:
                # Only DB info — import helper directly
                from core.exploiter import (
                    _find_column_count, _find_string_column,
                    _get_db_info,
                )
                from core.utils import print_table as pt
                n_cols = _find_column_count(base_url, params, target.param, cookies, timeout) or 2
                str_col = _find_string_column(base_url, params, target.param, n_cols, cookies, timeout)
                if str_col is None:
                    print(c_err("  [-] 无法找到可用字符串列。"))
                    continue
                db_info = _get_db_info(base_url, params, target.param, n_cols, str_col, cookies, timeout)
                pt(["属性", "值"], [[k, v] for k, v in db_info.items()])


def run_sqli_flow(url: str, cookies: dict, timeout: int) -> None:
    base_url, params = extract_url_params(url)
    if not params:
        print(c_err("[!] 目标 URL 中未找到 GET 参数。"))
        return

    print()
    print(c_info(f"[*] 目标 URL   : {url}"))
    print(c_info(f"[*] 发现参数   : {list(params.keys())}"))

    # --- 扫描所有参数 ---
    print()
    print(c_bold("─" * 55))
    print(c_bold("  [PHASE 1] SQL 注入参数扫描"))
    print(c_bold("─" * 55))

    detection_results = run_detection(
        base_url=base_url,
        params=params,
        cookies=cookies,
        timeout=timeout,
    )

    if not detection_results:
        print(c_warn("\n[!] 未检测到 SQL 注入漏洞。"))
        return

    # 成功横幅已在 run_detection 内部打印，这里进入功能菜单
    _sqli_menu(detection_results, base_url, params, cookies, timeout)


# ---------------------------------------------------------------------------
# XSS interactive flow
# ---------------------------------------------------------------------------

def run_xss_flow(url: str, cookies: dict, timeout: int) -> None:
    base_url, params = extract_url_params(url)
    if not params:
        print(c_err("[!] 目标 URL 中未找到 GET 参数。"))
        return

    print()
    print(c_info(f"[*] 目标 URL   : {url}"))
    print(c_info(f"[*] 发现参数   : {list(params.keys())}"))

    print()
    print(c_bold("─" * 55))
    print(c_bold("  [PHASE] 反射型 XSS 检测"))
    print(c_bold("─" * 55))

    xss_results = detect_xss(
        base_url=base_url,
        params=params,
        cookies=cookies,
        timeout=timeout,
    )

    print()
    if not xss_results:
        print(c_warn("[!] 未检测到可利用的反射型 XSS 漏洞。"))
        return

    # 成功横幅已在 detect_xss 内部打印
    print(c_ok(f"[+] 共发现 {len(xss_results)} 个 XSS 向量，详情如下:"))
    print()
    print_xss_summary(xss_results)


# ---------------------------------------------------------------------------
# Main interactive loop
# ---------------------------------------------------------------------------

def main() -> int:
    print(c_bold(BANNER))

    # Step 1: 输入 Cookie
    print(c_info(f"[*] 默认 Cookie: {DEFAULT_COOKIE}"))
    raw_cookie = _ask(c_info("[?] 输入 Cookie (直接回车使用默认值): "))
    cookie_str = raw_cookie if raw_cookie else DEFAULT_COOKIE
    cookies = parse_cookie_string(cookie_str)
    print(c_ok(f"  [+] 使用 Cookie: {cookie_str}"))

    while True:
        print()
        print(c_bold("═" * 55))

        # Step 2: 输入目标 URL
        raw_url = _ask(c_info("[?] 输入目标 URL (输入 q 退出): "))
        if raw_url.lower() in ("q", "quit", "exit"):
            break
        if not raw_url:
            print(c_warn("  [!] URL 不能为空。"))
            continue
        if not _validate_url(raw_url):
            print(c_warn("  [!] URL 格式不合法，请输入完整的 http/https 地址。"))
            continue

        # Step 3: 选择测试类型
        print()
        print(c_bold("  选择测试类型:"))
        test_type = _choose(c_info("  请选择 > "), ["SQL 注入 (SQLi)", "跨站脚本 (XSS)"])

        timeout = 10

        if "SQL" in test_type:
            run_sqli_flow(raw_url, cookies, timeout)
        else:
            run_xss_flow(raw_url, cookies, timeout)

        # Step 4: 继续或退出
        print()
        again = _ask(c_info("[?] 继续测试其他目标? [Y/n]: "))
        if again.lower() in ("n", "no"):
            break

    print()
    print(c_bold("[*] 已退出。"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
