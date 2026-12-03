"""Prints a Markdown table of third-party crates linked into each binary.

Usage: cargo metadata --format-version 1 --filter-platform x86_64-pc-windows-msvc \
         | python scripts/third_party.py

Reads only `cargo metadata` output (no network). Normal (non-build, non-dev)
dependencies reachable from each workspace binary package.
"""

import json
import sys

meta = json.load(sys.stdin)
pkgs = {p["id"]: p for p in meta["packages"]}
nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
workspace = set(meta["workspace_members"])


def normal_deps(node_id):
    for d in nodes[node_id]["deps"]:
        if any(k["kind"] is None for k in d["dep_kinds"]):
            yield d["pkg"]


def closure(root):
    seen, stack = set(), [root]
    while stack:
        cur = stack.pop()
        for dep in normal_deps(cur):
            if dep not in seen:
                seen.add(dep)
                stack.append(dep)
    return {p for p in seen if p not in workspace}


for member in sorted(workspace, key=lambda i: pkgs[i]["name"]):
    name = pkgs[member]["name"]
    if name == "vibebooster-core":
        continue
    deps = sorted(closure(member), key=lambda i: (pkgs[i]["name"], pkgs[i]["version"]))
    print(f"\n### `{name}` ({len(deps)} crates)\n")
    print("| Crate | Version | License (SPDX) | Source |")
    print("|---|---|---|---|")
    for i in deps:
        p = pkgs[i]
        print(f"| {p['name']} | {p['version']} | {p['license'] or '?'} | {p.get('repository') or ''} |")
