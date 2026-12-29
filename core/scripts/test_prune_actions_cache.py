#!/usr/bin/env python3
"""Deletion boundary and API pagination tests for cache maintenance."""
import contextlib
import io
import os
import unittest
from unittest.mock import patch

from prune_actions_cache import GitHubCacheAPI, cache_family, main, select_obsolete

REF = 'refs/heads/master'


def entry(number, family='x86_64-25.12.6-dl', ref=REF):
    return dict(id=number, key=f'{family}-{number:064x}', ref=ref,
                created_at=f'2026-12-08T00:00:{number:02d}Z', size_in_bytes=1024)


class CacheCleanupTests(unittest.TestCase):
    def test_keep_newest_by_creation_not_access(self):
        entries = [entry(n) for n in [2, 1, 3, 4]]
        entries[1]['last_accessed_at'] = '2099-01-01T00:00:00Z'
        self.assertEqual([c['id'] for c in select_obsolete(entries, REF)], [3, 2, 1])
        self.assertEqual([c['id'] for c in select_obsolete(entries, REF, keep=2)], [2, 1])

    def test_ref_unknown_keys_and_small_families_are_preserved(self):
        entries = [entry(n) for n in range(1, 5)]
        entries += [entry(5, ref='refs/heads/other'), entry(6, family='unrelated')]
        entries += [entry(7, family='aarch64_generic-25.12.6-dl')]
        self.assertEqual({c['id'] for c in select_obsolete(entries, REF)}, {1, 2, 3})

    def test_separate_architectures_and_sdk_versions(self):
        families = ['x86_64-25.12.6-dl', 'aarch64_generic-25.12.6-dl', 'x86_64-26.12.0-dl']
        entries = [entry(n, family=f) for f in families for n in range(1, 4)]
        old = select_obsolete(entries, REF)
        self.assertEqual(len(old), 6)
        self.assertTrue(all(c['id'] in {1, 2} for c in old))

    def test_recognizes_only_owned_key_shapes(self):
        examples = {
            'x86_64-25.12.6-apks-' + 'a'*40 + '-123-2': 'x86_64-25.12.6-apks',
            'x86_64-25.12.6-ccache-' + 'b'*40 + '-456-1': 'x86_64-25.12.6-ccache',
            'prebuilt-bin-aarch64_generic-' + 'b'*64: 'prebuilt-bin-aarch64_generic',
            'prebuild-cargo-x86_64-' + 'c'*64: 'prebuild-cargo-x86_64',
            'prebuild-gomod-x86_64-' + 'd'*64: 'prebuild-gomod-x86_64',
            'sdk-image-v1-Linux-X64-x86_64-25.12.6-' + 'e'*64: 'sdk-image-v1-Linux-X64-x86_64-25.12.6',
            'setup-zig-cache-v2-prebuild-zig-x86_64-linux-0.17.1--123-1': 'setup-zig-cache-v2-prebuild-zig-x86_64-linux-0.17.1',
        }
        for key, family in examples.items():
            with self.subTest(key=key):
                self.assertEqual(cache_family(key), family)
        for key in ['setup-zig-tarball-zig-x86_64-linux-0.17.1', 'other-cache', 'x86_64-25.12.6-dl-bad']:
            self.assertIsNone(cache_family(key))

    def test_initialized_sdk_replaces_raw_image_generation(self):
        raw = entry(1, family='sdk-image-v1-Linux-X64-x86_64-25.12.6')
        ready = entry(2, family='sdk-ready-v2-Linux-X64-x86_64-25.12.6')
        ready['key'] += '-' + 'a'*64
        self.assertEqual(cache_family(ready['key']), cache_family(raw['key']))
        self.assertEqual(select_obsolete([raw, ready], REF), [raw])
        self.assertEqual(select_obsolete([raw], REF), [])

    def test_migrate_downloads_only_when_shared_is_nonempty(self):
        for kind in ("gomod", "cargo"):
            old = [entry(1, f"prebuild-{kind}-x86_64"), entry(2, f"prebuild-{kind}-aarch64_generic")]
            new = entry(3, f"prebuild-{kind}-shared")
            self.assertEqual(select_obsolete(old, REF), [])
            self.assertEqual(select_obsolete(old + [dict(new, size_in_bytes=0)], REF), [])
            self.assertEqual(select_obsolete(old + [dict(new, ref="refs/heads/other")], REF), [])
            self.assertCountEqual(select_obsolete(old + [new], REF), old)

    def test_legacy_zig_waits_for_both_replacements(self):
        old = entry(1)
        old["key"] = "setup-zig-cache-v2-prebuild-zig-x86_64-linux-0.17.1--123-1"
        x = entry(2, "prebuild-zig-x86_64-0.17.1")
        arm = entry(3, "prebuild-zig-aarch64_generic-0.17.1")
        self.assertEqual(select_obsolete([old, x], REF), [])
        self.assertEqual(select_obsolete([old, x, arm], REF), [old])
        self.assertEqual(select_obsolete([arm, x, entry(4, "prebuild-zig-x86_64-0.17.1")], REF), [x])

    def test_partial_generation_or_api_result_does_not_replace_good_cache(self):
        self.assertEqual(select_obsolete([entry(1), dict(entry(2), size_in_bytes=0)], REF), [])
        api = GitHubCacheAPI("owner/repo", "test-token")
        with patch.object(api, "request", return_value={"total_count": 3, "actions_caches": [entry(1)]}):
            with self.assertRaisesRegex(RuntimeError, "incomplete"):
                api.list_caches(REF)

    def test_refuses_zero_retention(self):
        with self.assertRaises(ValueError):
            select_obsolete([], REF, keep=0)

    def test_pagination_scopes_ref_and_deduplicates_ids(self):
        api = GitHubCacheAPI('owner/repo', 'test-token')
        first = [entry(n) for n in range(100)]
        with patch.object(api, 'request', side_effect=[{'actions_caches': first}, {'actions_caches': [entry(99), entry(100)]}]) as request:
            self.assertEqual(len(api.list_caches(REF)), 101)
            self.assertIn('ref=refs%2Fheads%2Fmaster', request.call_args_list[0].args[0])
            self.assertIn('page=2', request.call_args_list[1].args[0])

    def run_main(self, apply=False, failure=False):
        with patch.dict(os.environ, {'GH_TOKEN': 'test-token'}), \
             patch('sys.argv', ['prune', '--repo', 'owner/repo', '--ref', REF] + (['--apply'] if apply else [])), \
             patch('prune_actions_cache.GitHubCacheAPI') as factory, \
             contextlib.redirect_stdout(io.StringIO()):
            api = factory.return_value
            if failure:
                api.list_caches.side_effect = RuntimeError('listing failed')
                with self.assertRaises(RuntimeError):
                    main()
            else:
                api.list_caches.return_value = [entry(n) for n in range(1, 5)]
                main()
            return api.delete.call_args_list

    def test_default_is_dry_run(self):
        self.assertEqual(self.run_main(), [])

    def test_apply_deletes_only_selected_ids(self):
        self.assertEqual([c.args[0] for c in self.run_main(apply=True)], [3, 2, 1])

    def test_incomplete_listing_never_deletes(self):
        self.assertEqual(self.run_main(apply=True, failure=True), [])


if __name__ == '__main__':
    unittest.main()
