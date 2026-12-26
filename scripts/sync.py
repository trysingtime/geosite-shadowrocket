#!/usr/bin/env python3
"""Convert selected MetaCubeX/meta-rules-dat sing-box JSON rulesets to Shadowrocket .list files."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import json
from pathlib import Path
import sys
from typing import Any
import urllib.request

UPSTREAM_BASE = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/"
ROOT_DIR = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT_DIR / "rules"

TYPE_ORDER = {
    "DOMAIN": 0,
    "DOMAIN-SUFFIX": 1,
    "DOMAIN-KEYWORD": 2,
    "IP-CIDR": 3,
    "IP-CIDR6": 4,
}

STANDARD_PRIVATE_CIDRS = (
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
)


@dataclass(frozen=True)
class TargetSpec:
    name: str
    sources: tuple[str, ...]
    min_rules: int
    extra_cidrs: tuple[str, ...] = ()


TARGETS: tuple[TargetSpec, ...] = (
    TargetSpec("apple", ("geosite/apple.json",), 500),
    TargetSpec("amazon", ("geosite/amazon.json",), 100),
    TargetSpec("bilibili", ("geosite/bilibili.json",), 30),
    TargetSpec("category-games", ("geosite/category-games.json",), 500),
    TargetSpec("disney", ("geosite/disney.json",), 100),
    TargetSpec("github", ("geosite/github.json",), 30),
    TargetSpec("google", ("geosite/google.json",), 500),
    TargetSpec("hbo", ("geosite/hbo.json",), 30),
    TargetSpec("meta", ("geosite/meta.json",), 400),
    TargetSpec("microsoft", ("geosite/microsoft.json",), 300),
    TargetSpec("netflix", ("geosite/netflix.json", "geoip/netflix.json"), 20),
    TargetSpec("paypal", ("geosite/paypal.json",), 100),
    TargetSpec("private", ("geosite/private.json",), 100, extra_cidrs=STANDARD_PRIVATE_CIDRS),
    TargetSpec("spotify", ("geosite/spotify.json",), 20),
    TargetSpec("steam-cn", ("geosite/steam@cn.json",), 10),
    TargetSpec("telegram", ("geosite/telegram.json", "geoip/telegram.json"), 20),
    TargetSpec("tiktok", ("geosite/tiktok.json",), 20),
    TargetSpec("twitter", ("geosite/twitter.json",), 20),
    TargetSpec("youtube", ("geosite/youtube.json",), 100),
)

GOLDEN_CHECKS: dict[str, tuple[str, ...]] = {
    "google": (
        "DOMAIN-SUFFIX,google.com",
        "DOMAIN-SUFFIX,idx.dev",
        "DOMAIN-SUFFIX,ai.dev",
    ),
    "telegram": (
        "DOMAIN-SUFFIX,telegram.org",
        "IP-CIDR,91.108.4.0/22,no-resolve",
    ),
    "private": (
        "IP-CIDR,192.168.0.0/16,no-resolve",
    ),
    "meta": (
        "DOMAIN-SUFFIX,facebook.com",
        "DOMAIN-SUFFIX,meta.com",
        "DOMAIN-SUFFIX,oculus.com",
    ),
}


def as_list(val: Any) -> list[str]:
    if isinstance(val, str):
        return [val]
    if isinstance(val, list):
        return [str(x) for x in val if x is not None]
    return []


def fetch_json(rel_path: str) -> tuple[str, dict[str, Any]]:
    url = UPSTREAM_BASE + rel_path
    req = urllib.request.Request(url, headers={"User-Agent": "geosite-shadowrocket/1.0"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        if resp.status != 200:
            raise RuntimeError(f"HTTP {resp.status} fetching {url}")
        data = json.loads(resp.read().decode("utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("rules"), list):
        raise ValueError(f"unexpected JSON structure in {url}")
    return rel_path, data


def format_ip_rule(cidr: str) -> tuple[str, str]:
    c = cidr.strip()
    rtype = "IP-CIDR6" if ":" in c else "IP-CIDR"
    return rtype, f"{rtype},{c},no-resolve"


def convert_target(spec: TargetSpec, fetched: dict[str, dict[str, Any]]) -> tuple[list[str], int]:
    entries: dict[tuple[int, str, str], str] = {}
    skipped_regex = 0

    for rel in spec.sources:
        doc = fetched[rel]
        for rule in doc.get("rules", []):
            if not isinstance(rule, dict):
                continue
            for v in as_list(rule.get("domain")):
                val = v.strip().lower()
                if val:
                    line = f"DOMAIN,{val}"
                    entries[(TYPE_ORDER["DOMAIN"], val, line)] = line
            for v in as_list(rule.get("domain_suffix")):
                val = v.strip().lstrip(".").lower()
                if val:
                    line = f"DOMAIN-SUFFIX,{val}"
                    entries[(TYPE_ORDER["DOMAIN-SUFFIX"], val, line)] = line
            for v in as_list(rule.get("domain_keyword")):
                val = v.strip().lower()
                if val:
                    line = f"DOMAIN-KEYWORD,{val}"
                    entries[(TYPE_ORDER["DOMAIN-KEYWORD"], val, line)] = line
            for v in as_list(rule.get("ip_cidr")):
                val = v.strip()
                if val:
                    rtype, line = format_ip_rule(val)
                    entries[(TYPE_ORDER[rtype], val, line)] = line
            skipped_regex += len(as_list(rule.get("domain_regex")))

    for cidr in spec.extra_cidrs:
        rtype, line = format_ip_rule(cidr)
        entries[(TYPE_ORDER[rtype], cidr, line)] = line

    sorted_lines = [entries[k] for k in sorted(entries.keys())]
    return sorted_lines, skipped_regex


def validate_rules(name: str, lines: list[str], min_rules: int) -> None:
    if len(lines) < min_rules:
        raise ValueError(f"{name}.list has only {len(lines)} rules (min required: {min_rules})")

    line_set = set(lines)
    for line in lines:
        upper = line.upper()
        if upper.startswith(("HOST,", "HOST-SUFFIX,", "HOST-KEYWORD,", "HOST-WILDCARD,")):
            raise ValueError(f"{name}.list contains disallowed QuantumultX HOST* rule: {line}")
        if upper.startswith(("IP-CIDR,", "IP-CIDR6,", "IP-ASN,")) and not upper.endswith(",NO-RESOLVE"):
            raise ValueError(f"{name}.list IP rule missing ',no-resolve': {line}")

    for required in GOLDEN_CHECKS.get(name, ()):
        if required not in line_set:
            raise ValueError(f"{name}.list missing golden entry: {required}")


def render_file(spec: TargetSpec, lines: list[str], skipped_regex: int) -> str:
    sources_str = ", ".join(spec.sources)
    header = [
        f"# Name: {spec.name}",
        f"# Source: MetaCubeX/meta-rules-dat@sing ({sources_str})",
        f"# Rules: {len(lines)}",
        f"# Skipped domain_regex: {skipped_regex}",
        "",
    ]
    return "\n".join(header + lines) + "\n"


def main() -> int:
    all_sources = sorted({src for spec in TARGETS for src in spec.sources})
    fetched: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        for rel, data in pool.map(fetch_json, all_sources):
            fetched[rel] = data

    rendered: dict[str, str] = {}
    for spec in TARGETS:
        lines, skipped = convert_target(spec, fetched)
        validate_rules(spec.name, lines, spec.min_rules)
        rendered[spec.name] = render_file(spec, lines, skipped)
        print(f"OK {spec.name:15s} rules={len(lines):5d} skipped_regex={skipped}")

    RULES_DIR.mkdir(parents=True, exist_ok=True)
    expected_files = {f"{spec.name}.list" for spec in TARGETS}
    for existing in RULES_DIR.glob("*.list"):
        if existing.name not in expected_files:
            existing.unlink()

    for name, content in rendered.items():
        target_path = RULES_DIR / f"{name}.list"
        tmp_path = RULES_DIR / f".{name}.list.tmp"
        tmp_path.write_text(content, encoding="utf-8")
        tmp_path.replace(target_path)

    return 0


if __name__ == "__main__":
    sys.exit(main())
