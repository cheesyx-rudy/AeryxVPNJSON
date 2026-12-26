from __future__ import annotations

import argparse
import os
import re
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if SRC.is_dir():
    sys.path.insert(0, str(SRC))

from aeryx_json_parser.adapters import extract_structured_nodes  # noqa: E402
from aeryx_json_parser.extract import decode_layers  # noqa: E402
from aeryx_json_parser.fetch import Fetcher  # noqa: E402

URI_RE = re.compile(
    r"(?i)(?:vless|vmess|trojan|ss|ssr|hysteria2?|hy2|tuic|anytls|socks5?|https?)://[^\s<>\"'\x60]+"
)
TRAILING = ".,;:!?)]}>\"'"+chr(96)
DEFAULT_SOURCES = ROOT / "raw_parser" / "sources.txt"
DEFAULT_OUTPUT = ROOT / "raw_parser" / "subscription.txt"

FETCH_SETTINGS = {
    "connect_timeout_seconds": 5,
    "read_timeout_seconds": 12,
    "retries": 1,
    "max_source_bytes": 20 * 1024 * 1024,
    "follow_web_pages": True,
    "client_compatibility_fallback": True,
    "moshub_compatibility_fallback": True,
    "happ_profile": {
        "user_agent": "Happ/4.14.0/",
        "device_os": "Android",
        "device_model": "24117RN76O",
        "os_version": "17",
        "locale": "ru_RU",
        "xray_core_version": "",
    },
}


def clean_token(value: str) -> str:
    value = value.strip()
    value = value.replace("\\u0026", "&").replace("\\/", "/").replace("\\u003d", "=")
    value = value.replace("\\x3A", ":").replace("\\x2F", "/")
    return value.rstrip(TRAILING)


def extract_without_deduplication(content: str) -> tuple[list[str], list[dict]]:
    """Extract every occurrence from the first useful decoding layer; never unique() links."""
    for layer in decode_layers(content):
        links: list[str] = []
        for match in URI_RE.finditer(layer):
            candidate = clean_token(match.group(0))
            try:
                parsed = urlsplit(candidate)
                if parsed.scheme.lower() in {"http", "https"}:
                    # Keep only ordinary HTTP(S) proxy endpoints, not subscription/web URLs.
                    if not parsed.port or parsed.path not in {"", "/"} or parsed.query:
                        continue
            except ValueError:
                continue
            if candidate:
                links.append(candidate)

        structured_links, discovered = extract_structured_nodes(layer)
        links.extend(structured_links)
        if links or discovered:
            return links, discovered
    return [], []


def parse_source_line(line: str, line_number: int) -> dict:
    """Format: URL | Header-Name: value | Another-Header: value"""
    parts = [part.strip() for part in line.split("|")]
    url = parts[0]
    if not url:
        raise ValueError(f"sources.txt:{line_number}: empty URL")

    env_reference = bool(re.fullmatch(r"\x24\{[A-Za-z_][A-Za-z0-9_]*\}", url))
    if not env_reference:
        parsed = urlsplit(url)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise ValueError(f"sources.txt:{line_number}: expected an absolute HTTP(S) URL")

    headers: dict[str, str] = {}
    for header in parts[1:]:
        if not header:
            continue
        if ":" not in header:
            raise ValueError(
                f"sources.txt:{line_number}: request header must look like 'Name: value'"
            )
        name, value = header.split(":", 1)
        name, value = name.strip(), value.strip()
        if not name or not value:
            raise ValueError(f"sources.txt:{line_number}: header name/value cannot be empty")
        if any(ord(char) < 32 or ord(char) == 127 for char in name + value):
            raise ValueError(f"sources.txt:{line_number}: control characters in header")
        headers[name] = value

    source = {"url": url, "name": f"source-line-{line_number}", "enabled": True}
    if headers:
        source["headers"] = headers
    return source


def load_sources(path: Path) -> list[dict]:
    if not path.is_file():
        raise FileNotFoundError(f"Source list not found: {path}")
    sources: list[dict] = []
    for line_number, raw in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        sources.append(parse_source_line(line, line_number))
    return sources


def safe_source_label(source: dict, index: int) -> str:
    raw_url = str(source.get("url") or "")
    if raw_url.startswith("\x24{"):
        return f"secret-source-{index}"
    try:
        return urlsplit(raw_url).hostname or f"source-{index}"
    except ValueError:
        return f"source-{index}"


def collect_source(
    fetcher: Fetcher,
    root_source: dict,
    source_index: int,
    max_sources: int,
    follow_depth: int,
) -> tuple[list[str], int, int]:
    """Fetch a source and its discovered pages/providers, retaining repeated nodes."""
    queue: list[tuple[dict, int]] = [(root_source, 0)]
    visited: set[tuple[str, str]] = set()
    collected: list[str] = []
    fetched = 0
    failed = 0

    while queue and fetched < max_sources:
        current, depth = queue.pop(0)
        current_url = str(current.get("url") or "")
        headers_key = repr(sorted((current.get("headers") or {}).items()))
        visit_key = (current_url, headers_key)
        if visit_key in visited:
            continue
        visited.add(visit_key)

        result = fetcher.fetch(current)
        fetched += 1
        label = safe_source_label(current, source_index)
        if result.status != "ok":
            failed += 1
            status = f"HTTP {result.status_code}" if result.status_code else (result.error or "fetch error")
            print(f"[RAW] {label}: {status}")
            continue

        links, providers = extract_without_deduplication(result.content)
        collected.extend(links)
        print(
            f"[RAW] {label}: downloaded={result.bytes_downloaded} bytes, "
            f"found={len(links)} links"
        )

        if depth >= follow_depth:
            continue
        discovered = list(result.discovered_urls or []) + list(providers or [])
        for item in discovered:
            if len(visited) + len(queue) >= max_sources:
                break
            if not isinstance(item, dict) or not item.get("url"):
                continue
            child = {
                "url": str(item["url"]),
                "name": str(item.get("name") or f"discovered-from-{label}"),
                "headers": item.get("headers") or current.get("headers") or {},
            }
            queue.append((child, depth + 1))

    return collected, fetched, failed


def write_subscription(path: Path, links: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text("\n".join(links) + "\n", encoding="utf-8")
    temporary.replace(path)


def run(sources_path: Path, output_path: Path, max_sources: int, follow_depth: int) -> int:
    sources = load_sources(sources_path)
    if not sources:
        print(f"[RAW] No active sources in {sources_path}; existing output was not changed.")
        return 0

    # Operator-provided Happ device profile for this standalone parser.
    if not os.environ.get("HAPP_HWID", "").strip():
        os.environ["HAPP_HWID"] = "cd27e64f0d3a0e8f"
    fetcher = Fetcher(FETCH_SETTINGS)
    all_links: list[str] = []
    fetched_total = 0
    failed_total = 0
    started = time.monotonic()

    for index, source in enumerate(sources, 1):
        label = safe_source_label(source, index)
        print(f"[RAW] Source {index}/{len(sources)}: {label}")
        links, fetched, failed = collect_source(
            fetcher, source, index, max_sources=max_sources, follow_depth=follow_depth
        )
        all_links.extend(links)
        fetched_total += fetched
        failed_total += failed

    if not all_links:
        print(
            f"[RAW] No supported proxy links found across {fetched_total} fetches; "
            "existing output was not changed."
        )
        return 2

    write_subscription(output_path, all_links)
    elapsed = time.monotonic() - started
    print(
        f"[RAW] Done: {len(all_links)} lines (duplicates preserved), "
        f"{fetched_total} fetches, {failed_total} fetch errors, {elapsed:.1f}s."
    )
    print(f"[RAW] Output: {output_path}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="AeryxVPN raw text parser: keep every proxy URI occurrence, with no JSON or deduplication."
    )
    parser.add_argument("--sources", type=Path, default=DEFAULT_SOURCES)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--max-discovered", type=int, default=100)
    parser.add_argument("--follow-depth", type=int, default=2)
    args = parser.parse_args()
    if args.max_discovered < 1 or args.follow_depth < 0:
        parser.error("--max-discovered must be >= 1 and --follow-depth must be >= 0")
    try:
        return run(args.sources, args.output, args.max_discovered, args.follow_depth)
    except KeyboardInterrupt:
        print("[RAW] Interrupted; previous output was preserved.", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"[RAW] ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
