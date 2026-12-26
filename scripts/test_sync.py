#!/usr/bin/env python3
"""Offline unit and rules-hygiene tests for scripts/sync.py."""

from __future__ import annotations

from pathlib import Path
import re
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sync  # noqa: E402

FORBIDDEN_PRIVATE_RE = re.compile(r"(yui\.internal|yuifly\.top)", re.I)


class SyncTests(unittest.TestCase):
    def test_convert_target_deterministic_and_no_resolve(self) -> None:
        spec = sync.TargetSpec("demo", ("geosite/demo.json",), 1, extra_cidrs=("192.168.0.0/16",))
        fetched = {
            "geosite/demo.json": {
                "version": 2,
                "rules": [
                    {
                        "domain": ["Z.example.com", "a.example.com"],
                        "domain_suffix": [".sub.example.org", "example.org"],
                        "domain_keyword": ["kw1"],
                        "ip_cidr": ["1.1.1.0/24", "2001:db8::/32"],
                        "domain_regex": ["^foo.*$", "^bar.*$"],
                    }
                ],
            }
        }
        lines, skipped = sync.convert_target(spec, fetched)
        self.assertEqual(skipped, 2)
        self.assertEqual(
            lines,
            [
                "DOMAIN,a.example.com",
                "DOMAIN,z.example.com",
                "DOMAIN-SUFFIX,example.org",
                "DOMAIN-SUFFIX,sub.example.org",
                "DOMAIN-KEYWORD,kw1",
                "IP-CIDR,1.1.1.0/24,no-resolve",
                "IP-CIDR,192.168.0.0/16,no-resolve",
                "IP-CIDR6,2001:db8::/32,no-resolve",
            ],
        )

    def test_validate_rules_rejections(self) -> None:
        with self.assertRaisesRegex(ValueError, "min required"):
            sync.validate_rules("demo", ["DOMAIN,a.com"], 2)
        with self.assertRaisesRegex(ValueError, "HOST\\*"):
            sync.validate_rules("demo", ["HOST-SUFFIX,a.com"], 1)
        with self.assertRaisesRegex(ValueError, "no-resolve"):
            sync.validate_rules("demo", ["IP-CIDR,1.1.1.0/24"], 1)
        with self.assertRaisesRegex(ValueError, "missing golden entry"):
            sync.validate_rules("google", ["DOMAIN-SUFFIX,google.com"], 1)

    def test_generated_rules_on_disk_clean(self) -> None:
        rules_files = sorted(sync.RULES_DIR.glob("*.list"))
        self.assertGreaterEqual(len(rules_files), len(sync.TARGETS))
        for path in rules_files:
            content = path.read_text(encoding="utf-8")
            self.assertIsNone(
                FORBIDDEN_PRIVATE_RE.search(content),
                f"{path.name} contains forbidden personal domain",
            )
            rule_lines = [
                ln.strip()
                for ln in content.splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            ]
            name = path.stem
            min_r = next((t.min_rules for t in sync.TARGETS if t.name == name), 1)
            sync.validate_rules(name, rule_lines, min_r)


if __name__ == "__main__":
    unittest.main()
