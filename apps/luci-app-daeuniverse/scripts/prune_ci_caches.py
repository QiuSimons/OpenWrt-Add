#!/usr/bin/env python3
"""Keep one newest generation per known cache family/target/ref; preview by default."""
import argparse
import collections
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

ARCH = r"(?:aarch64_generic|x86_64)"
ZIG = re.compile(rf"setup-zig-cache-v2-prebuild_honk-zig-(.+)-linux-([^-]+)-({ARCH})-\d+-\d+$")
LEGACY_ZIG = re.compile(r"setup-zig-cache-v2-prebuild_honk-zig-(.+)-linux-([^-]+)--\d+-\d+$")
ZIG_TOOL = re.compile(r"setup-zig-tarball-zig-(.+)-linux-[^-]+$")
SDK = re.compile(rf"index-docker\.io/openwrt/sdk-({ARCH})-(\d+)\.[^-]+-\d+-[0-9a-f]+#\d+$")


def family(key):
    if m := ZIG.fullmatch(key):
        return ("zig", m[1], m[3])
    if m := LEGACY_ZIG.fullmatch(key):
        return ("zig-legacy", m[1], m[2])
    if m := ZIG_TOOL.fullmatch(key):
        return ("zig-tool", m[1])
    if m := SDK.fullmatch(key):
        # Retain one SDK per target and OpenWrt major (24 and 25 are incompatible).
        return ("sdk", m[1], m[2])
    # BuildKit blobs are shared parts of a cache, not independent generations.
    # Unknown keys, including caches produced by other workflows, are untouched.
    return None


def obsolete(caches, ref):
    groups = collections.defaultdict(list)
    current = [c for c in caches if c["ref"] == ref]
    for c in current:
        if group := family(c["key"]):
            groups[group].append(c)
    retired = []
    for group, entries in groups.items():
        entries.sort(key=lambda c: (c["created_at"], c["id"]), reverse=True)
        keep = 1
        if group[0] == "zig-legacy":
            # Migrate the shared cache only after both target-specific replacements
            # exist for its compiler version. A failed new upload preserves fallback.
            version = group[2]
            covered = {m[3] for c in current if (m := ZIG.fullmatch(c["key"])) and m[1] == group[1] and m[2] == version}
            if covered == {"aarch64_generic", "x86_64"}:
                keep = 0
        retired.extend(entries[keep:])
    return retired


class GitHub:
    def __init__(self, repo, token):
        self.base = f"https://api.github.com/repos/{repo}/actions/caches"
        self.token = token

    def request(self, suffix, method="GET"):
        req = urllib.request.Request(self.base + suffix, method=method, headers={
            "Authorization": "Bearer " + self.token,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "luci-app-daeuniverse-cache-prune",
        })
        try:
            with urllib.request.urlopen(req, timeout=30) as response:
                body = response.read()
                return json.loads(body) if body else None
        except urllib.error.HTTPError as error:
            if method == "DELETE" and error.code == 404:
                return None  # Already evicted by GitHub or another cleanup.
            raise

    def list(self, ref):
        caches = {}
        page = 1
        while True:
            query = urllib.parse.urlencode({"ref": ref, "per_page": 100, "page": page})
            batch = self.request("?" + query)["actions_caches"]
            for cache in batch:
                caches[cache["id"]] = cache
            if len(batch) < 100:
                return list(caches.values())
            page += 1


def prune(api, ref, apply=False):
    # Complete all reads before starting any deletion: failed pagination is safe.
    caches = api.list(ref)
    old = obsolete(caches, ref)
    size = sum(c["size_in_bytes"] for c in old)
    print(f"{len(caches)} caches; {len(old)} obsolete generations; {size} bytes reclaimable")
    for cache in old:
        print(f'{"Delete" if apply else "Would delete"} {cache["id"]}: {cache["key"]}')
        if apply:
            api.request("/" + str(cache["id"]), "DELETE")
    return old


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY"))
    parser.add_argument("--ref", default=os.environ.get("GITHUB_REF"))
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    if not args.repo or not args.ref or not os.environ.get("GH_TOKEN"):
        parser.error("--repo, --ref and GH_TOKEN are required")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", args.repo):
        parser.error("invalid repository")
    prune(GitHub(args.repo, os.environ["GH_TOKEN"]), args.ref, args.apply)


if __name__ == "__main__":
    main()
