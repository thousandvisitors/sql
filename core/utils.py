import difflib
import re
import time
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

import requests
from colorama import Fore, Style, init

init(autoreset=True)


def c_ok(msg: str) -> str:
    return f"{Fore.GREEN}{msg}{Style.RESET_ALL}"


def c_err(msg: str) -> str:
    return f"{Fore.RED}{msg}{Style.RESET_ALL}"


def c_info(msg: str) -> str:
    return f"{Fore.CYAN}{msg}{Style.RESET_ALL}"


def c_warn(msg: str) -> str:
    return f"{Fore.YELLOW}{msg}{Style.RESET_ALL}"


def c_bold(msg: str) -> str:
    return f"{Style.BRIGHT}{msg}{Style.RESET_ALL}"


def print_success_banner(title: str, lines: list[str]) -> None:
    """Print a prominent green success banner."""
    width = max(len(title), max((len(l) for l in lines), default=0)) + 6
    border = "█" * width
    pad = lambda s: f"  {s:<{width - 4}}  "
    print()
    print(f"{Fore.GREEN}{Style.BRIGHT}{border}{Style.RESET_ALL}")
    print(f"{Fore.GREEN}{Style.BRIGHT}{pad('')}{Style.RESET_ALL}")
    print(f"{Fore.GREEN}{Style.BRIGHT}{pad('  ' + title)}{Style.RESET_ALL}")
    print(f"{Fore.GREEN}{Style.BRIGHT}{pad('')}{Style.RESET_ALL}")
    for line in lines:
        print(f"{Fore.GREEN}{pad('  ' + line)}{Style.RESET_ALL}")
    print(f"{Fore.GREEN}{Style.BRIGHT}{pad('')}{Style.RESET_ALL}")
    print(f"{Fore.GREEN}{Style.BRIGHT}{border}{Style.RESET_ALL}")
    print()


def parse_cookie_string(cookie_str: str) -> dict:
    cookies = {}
    for part in cookie_str.split(";"):
        part = part.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            cookies[k.strip()] = v.strip()
    return cookies


def extract_url_params(url: str) -> tuple[str, dict[str, str]]:
    """Return (base_url_without_params, {param: first_value}) ignoring fragment."""
    parsed = urlparse(url)
    # rebuild without query/fragment
    base = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, "", ""))
    params = {k: v[0] for k, v in parse_qs(parsed.query, keep_blank_values=True).items()}
    return base, params


def make_request(
    base_url: str,
    params: dict[str, str],
    cookies: dict[str, str],
    timeout: int = 10,
) -> tuple[requests.Response | None, float]:
    """Send GET request; return (response, elapsed_seconds)."""
    start = time.monotonic()
    try:
        resp = requests.get(
            base_url,
            params=params,
            cookies=cookies,
            timeout=timeout,
            allow_redirects=True,
        )
        elapsed = time.monotonic() - start
        return resp, elapsed
    except requests.RequestException as exc:
        elapsed = time.monotonic() - start
        return None, elapsed


def response_similarity(text_a: str, text_b: str) -> float:
    return difflib.SequenceMatcher(None, text_a, text_b).ratio()


def extract_results_from_html(html: str) -> list[str]:
    """Pull text content from common result containers (td, li, p)."""
    results = re.findall(r"<(?:td|li|p)[^>]*>\s*(.*?)\s*</(?:td|li|p)>", html, re.DOTALL)
    cleaned = []
    for r in results:
        text = re.sub(r"<[^>]+>", "", r).strip()
        if text:
            cleaned.append(text)
    return cleaned


def print_table(headers: list[str], rows: list[list[str]]) -> None:
    col_widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            if i < len(col_widths):
                col_widths[i] = max(col_widths[i], len(str(cell)))

    sep = "+" + "+".join("-" * (w + 2) for w in col_widths) + "+"
    header_row = "|" + "|".join(f" {h:<{col_widths[i]}} " for i, h in enumerate(headers)) + "|"

    print(c_info(sep))
    print(c_info(header_row))
    print(c_info(sep))
    for row in rows:
        cells = [str(row[i]) if i < len(row) else "" for i in range(len(headers))]
        line = "|" + "|".join(f" {c:<{col_widths[i]}} " for i, c in enumerate(cells)) + "|"
        print(line)
    print(c_info(sep))
