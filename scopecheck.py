"""Check a proposed IP address list against a declared engagement scope."""

import argparse
import ipaddress
import sys
from pathlib import Path

import yaml


class ScopeLoader(yaml.SafeLoader):
    """Reject repeated keys so one list cannot silently replace another."""

    def construct_mapping(self, node, deep=False):
        mapping = super().construct_mapping(node, deep=deep)
        if len(mapping) != len(node.value):
            raise ValueError("duplicate key in scope file")
        return mapping


def network(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError(f"expected a plain IP address or CIDR, got {value!r}")
    return ipaddress.ip_network(value, strict=True)


def read_scope(path):
    data = yaml.load(path.read_text(encoding="utf-8-sig"), Loader=ScopeLoader)
    if not isinstance(data, dict) or set(data) != {"approved", "excluded"}:
        raise ValueError("scope must contain exactly the keys approved and excluded")
    rules = {}
    for key, entries in data.items():
        if not isinstance(entries, list):
            raise ValueError(f"{key} must be a list")
        rules[key] = [network(entry) for entry in entries]
    return rules


def classify(target, rules):
    for item in rules["excluded"]:
        if target.version == item.version and target.overlaps(item):
            return "EXCLUDED", f"Overlaps exclusion {item}"
    approved = [n for n in rules["approved"] if n.version == target.version]
    for block in ipaddress.collapse_addresses(approved):
        if target.subnet_of(block):
            return "IN SCOPE", f"Fully covered by approved range {block}"
    if any(target.overlaps(n) for n in approved):
        return "NEEDS REVIEW", "Only part of the requested range is approved"
    return "NEEDS REVIEW", "No matching approval"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scope", type=Path, required=True)
    parser.add_argument("--targets", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        rules = read_scope(args.scope)
        rows = []
        for number, line in enumerate(args.targets.read_text(encoding="utf-8-sig").splitlines(), 1):
            value = line.partition("#")[0].strip()
            if value:
                try:
                    target = network(value)
                except ValueError as error:
                    raise ValueError(f"target line {number}: {error}") from error
                rows.append((value, *classify(target, rules)))
        if not rows:
            raise ValueError("target list is empty")
    except (ValueError, OSError, yaml.YAMLError) as error:
        print(f"scopecheck: {error}", file=sys.stderr)
        return 2
    for value, status, reason in rows:
        print(f"{value:<20}  {status:<12}  {reason}")
    return int(any(status != "IN SCOPE" for _, status, _ in rows))


if __name__ == "__main__":
    sys.exit(main())
