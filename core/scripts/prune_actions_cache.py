#!/usr/bin/env python3
"""Keep recent generations of known CI caches on one ref; dry-run by default."""

import argparse
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict

# Only keys owned by build-feed.yml / setup-zig are eligible. Unknown caches
# and other refs are deliberately untouched. Group by SDK/toolchain version,
# not just architecture, so building multiple releases remains supported.
KEY_PATTERNS = [
    re.compile(r"(?P<family>(?:aarch64_generic|x86_64)-[0-9][0-9A-Za-z._-]*-(?:dl|apks|ccache))-[0-9a-f]{40,64}(?:-[0-9]+){0,2}"),
    re.compile(r"(?P<family>prebuilt-bin-(?:aarch64_generic|x86_64))-[0-9a-f]{64}"),
    re.compile(r"(?P<family>prebuild-(?:gomod|cargo)-(?:shared|aarch64_generic|x86_64))-[0-9a-f]{64}"),
    re.compile(r"(?P<family>prebuild-zig-(?:aarch64_generic|x86_64)-[0-9][0-9A-Za-z.+-]*)-[0-9a-f]{64}"),
    re.compile(r"(?P<family>sdk-image-v1-Linux-X64-(?:aarch64_generic|x86_64)-[0-9][0-9A-Za-z._-]*)-[0-9a-f]{64}"),
    re.compile(r"(?P<family>sdk-ready-v2-Linux-X64-(?:aarch64_generic|x86_64)-[0-9][0-9A-Za-z._-]*)-[0-9a-f]{64}-[0-9a-f]{64}"),
    re.compile(r"(?P<family>setup-zig-cache-v2-prebuild-zig-x86_64-linux-[0-9][0-9A-Za-z.+-]*)--[0-9]+-[0-9]+"),
]


def cache_family(key):
    for pattern in KEY_PATTERNS:
        match = pattern.fullmatch(key)
        if match:
            # Raw and initialized images are generations of the same SDK cache.
            return match['family'].replace('sdk-ready-v2-', 'sdk-image-v1-', 1)
    return None


def superseded(family, groups):
    """Retire legacy keys only after their replacements actually exist on this ref."""
    legacy = re.fullmatch(r"prebuild-(gomod|cargo)-(?:aarch64_generic|x86_64)", family)
    if legacy:
        return f"prebuild-{legacy[1]}-shared" in groups
    zig = "setup-zig-cache-v2-prebuild-zig-x86_64-linux-"
    if family.startswith(zig):
        version = family[len(zig):]
        return all(f"prebuild-zig-{arch}-{version}" in groups
                   for arch in ("x86_64", "aarch64_generic"))
    return False


def select_obsolete(caches, ref, keep=1):
    if keep < 1:
        raise ValueError('keep must be at least 1')
    groups = defaultdict(list)
    for cache in caches:
        family = cache_family(cache['key'])
        if cache['ref'] == ref and family and cache.get('size_in_bytes', 0) > 0:
            groups[family].append(cache)
    obsolete = []
    for family, entries in sorted(groups.items()):
        # Access time would keep obsolete snapshots alive merely because an old
        # run restored them; generation is determined by creation time instead.
        entries.sort(key=lambda entry: (entry['created_at'], entry['id']), reverse=True)
        obsolete.extend(entries if superseded(family, groups) else entries[keep:])
    return obsolete


class GitHubCacheAPI:
    def __init__(self, repository, token):
        if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', repository):
            raise ValueError('repository must be owner/name')
        self.base = f'https://api.github.com/repos/{repository}/actions/caches'
        self.headers = {
            'Accept': 'application/vnd.github+json',
            'Authorization': f'Bearer {token}',
            'X-GitHub-Api-Version': '2022-11-28',
            'User-Agent': 'OpenWrt-Add-cache-cleanup',
        }

    def request(self, suffix, method='GET'):
        request = urllib.request.Request(self.base + suffix, headers=self.headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                body = response.read()
                return json.loads(body) if body else None
        except urllib.error.HTTPError as error:
            # Concurrent eviction is harmless. Other failures must remain visible.
            if method == 'DELETE' and error.code == 404:
                return None
            raise

    def list_caches(self, ref):
        caches = {}
        page, total = 1, None
        while True:
            query = urllib.parse.urlencode({"ref": ref, "per_page": 100, "page": page,
                                            "sort": "created_at", "direction": "desc"})
            payload = self.request("?" + query)
            count = payload.get("total_count")
            if total is not None and total != count:
                raise RuntimeError("cache list changed during pagination; refusing to delete")
            total = count
            entries = payload["actions_caches"]
            for entry in entries:
                caches[entry["id"]] = entry
            if len(entries) < 100:
                if total is not None and len(caches) != total:
                    raise RuntimeError("incomplete cache listing; refusing to delete")
                return list(caches.values())
            page += 1

    def delete(self, cache_id):
        self.request('/' + str(int(cache_id)), method='DELETE')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', default=os.environ.get('GITHUB_REPOSITORY'))
    parser.add_argument('--ref', default=os.environ.get('GITHUB_REF'))
    parser.add_argument('--keep', type=int, default=1)
    parser.add_argument('--apply', action='store_true', help='delete selected caches (default: preview only)')
    args = parser.parse_args()
    token = os.environ.get('GH_TOKEN')
    if not args.repo or not args.ref or not token or args.keep < 1:
        parser.error('--repo, --ref, GH_TOKEN and --keep >= 1 are required')
    api = GitHubCacheAPI(args.repo, token)
    # Finish pagination and selection before issuing any DELETE requests.
    obsolete = select_obsolete(api.list_caches(args.ref), args.ref, args.keep)
    total = sum(entry['size_in_bytes'] for entry in obsolete)
    print(f"{'Deleting' if args.apply else 'Would delete'} {len(obsolete)} old caches, {total / 2**30:.2f} GiB; keeping {args.keep} per family on {args.ref}")
    for entry in obsolete:
        print(f"{entry['id']} {entry['key']} ({entry['size_in_bytes'] / 2**20:.1f} MiB)", flush=True)
        if args.apply:
            api.delete(entry['id'])


if __name__ == '__main__':
    main()
