import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import build_all as all_lists
from scripts import build_apnic as apnic
from scripts.build_triple import digest


class CombinedTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_allocation_counts_regions_and_split_prefixes(self):
        path = self.root / 'allocations'
        data = ('2|apnic|20261215|4|a|b|c\napnic|*|asn|*|1|summary\n'
                'apnic|*|ipv4|*|2|summary\napnic|*|ipv6|*|1|summary\n'
                'apnic|CN|asn|1|1|20261215|assigned\n'
                'apnic|CN|ipv4|1.2.0.0|6|20261215|allocated\n'
                'apnic|HK|ipv4|1.3.0.0|256|20261215|assigned\n'
                'apnic|CN|ipv6|2400:3200::|32|20261215|assigned\n')
        path.write_text(data)
        self.assertEqual(apnic.build(self.root, path), '20261215')
        cn = (self.root / 'apnic/CN/ipv4.txt').read_text()
        self.assertEqual(cn, '1.2.0.0/30\n1.2.0.4/31\n')
        self.assertEqual((self.root / 'apnic/ALL/ipv4.txt').read_text(), cn + '1.3.0.0/24\n')
        self.assertEqual((self.root / 'apnic/CN/ipv6.txt').read_text(), '2400:3200::/32\n')
        path.write_text(data.replace('2|summary', '3|summary'))
        with self.assertRaises(ValueError):
            apnic.build(self.root, path)

    def test_data_downloaded_once_and_snapshot_has_no_stage(self):
        def download(url, dst):
            dst.write_text(url)
        def fetch(tmp, **kwargs):
            (tmp / 'dbip.csv.gz').write_bytes(b'zip')
            return '2026-12'
        def build(stage, tmp):
            self.assertFalse(stage.is_relative_to(tmp))
            self.assertEqual(all_lists.snapshot(tmp), ('2026-12', '2026-12-07'))
            self.assertFalse((tmp / 'domains.conf').exists())
            for a, b in [('geo.csv.gz', 'dbip.csv.gz'), ('bgp.txt', 'china46.txt')]:
                self.assertTrue((tmp / a).samefile(tmp / b))
            raise RuntimeError('stop before release')
        with patch.object(all_lists.reviewed, 'fetch', side_effect=fetch) as get, \
                patch.object(all_lists, 'download', side_effect=download), \
                patch.object(all_lists.cloud, 'extra', return_value='2026-12-07'), \
                patch.object(all_lists, 'generate', side_effect=build):
            with self.assertRaisesRegex(RuntimeError, 'stop before release'):
                all_lists.release(self.root)
            get.assert_called_once()

    def fill(self, stage, tmp):
        for path in all_lists.files():
            p = stage / path
            p.parent.mkdir(parents=True, exist_ok=True)
            if p.name in ('added.txt', 'removed.txt'):
                p.write_bytes(b'')
            elif p.name == 'audit.tsv':
                p.write_bytes(b'cidr\taddresses\tdecision\treason\n')
            else:
                p.write_bytes(b'1.2.0.0/16\n' if p.name == 'ipv4.txt' else b'2400:3200::/32\n')
        for name in all_lists.EDITIONS:
            folder = stage / name
            lines = ['IP-CIDR,1.2.0.0/16', 'IP-CIDR6,2400:3200::/32']
            (folder / 'CN.list').write_bytes(('\n'.join(lines) + '\n').encode('ascii'))
            hashes = {n: digest(folder / n) for n in all_lists.contents(name)}
            stats = {'total_rules': len(lines), 'sha256': hashes,
                     'ipv4': dict(cidrs=1, addresses=65536, excluded_addresses=0,
                                  added=0, removed=0, kept=0, deferred=0, candidates=0, reasons={}),
                     'ipv6': dict(cidrs=1, addresses=str(2**96), excluded_addresses='0')}
            parent = {'verified':'precise','triple':'verified',
                      'reviewed':'triple','measured':'reviewed'}.get(name)
            if parent:
                stats[parent+'_sha256'] = {f: digest(stage / parent / f) for f in ('ipv4.txt','ipv6.txt')}
            (folder / 'stats.json').write_text(json.dumps(stats))

    def test_atomic_rollback_and_exact_allowlist(self):
        self.assertEqual(len(set(all_lists.files())), 40)
        self.assertNotIn(Path('rules/domains.txt'), set(all_lists.files()))
        self.assertIn(Path('measured/recheck.tsv'), set(all_lists.files()))
        self.assertNotIn(Path('measured/priority.tsv'), set(all_lists.files()))
        self.assertEqual(len(all_lists.EDITIONS), 7)
        for path in all_lists.files():
            out = self.root / path
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text('previous')
        def broken(stage, tmp):
            self.fill(stage, tmp)
            (stage / 'measured/ipv6.txt').write_text('2400:4000::/32\n')
        with patch.object(all_lists, 'generate', side_effect=broken):
            with self.assertRaisesRegex(ValueError, 'SHA-256'):
                all_lists.release(self.root)
        self.assertTrue(all((self.root / p).read_text() == 'previous' for p in all_lists.files()))
        self.fill(self.root, None)
        with patch.object(all_lists, 'generate', side_effect=self.fill):
            all_lists.release(self.root)
        self.assertEqual((self.root / 'measured/CN.list').read_text(),
                         'IP-CIDR,1.2.0.0/16\nIP-CIDR6,2400:3200::/32\n')

    def test_no_domains_even_with_matching_hashes(self):
        for name in all_lists.EDITIONS:
            with self.subTest(edition=name):
                self.fill(self.root, None)
                folder = self.root / name
                (folder / 'CN.list').write_text('DOMAIN-SUFFIX,example.com\nIP-CIDR6,2400:3200::/32\n')
                stats = json.loads((folder / 'stats.json').read_text())
                stats['sha256']['CN.list'] = digest(folder / 'CN.list')
                (folder / 'stats.json').write_text(json.dumps(stats))
                with self.assertRaisesRegex(ValueError, '订阅'):
                    all_lists.check(self.root)

    def test_roll_back_mid_install_and_final_check(self):
        stage = self.root / 'stage'
        for failure in ('replace', 'check'):
            with self.subTest(failure=failure):
                self.fill(stage, None)
                for path in all_lists.files():
                    target = self.root / path
                    target.parent.mkdir(exist_ok=True, parents=True)
                    target.write_bytes(b'old')
                (self.root / 'apnic/ALL/ipv4.txt').unlink()
                replace = os.replace
                def injected(src, dst):
                    if failure == 'replace' and src == stage / 'apnic/CN/ipv4.txt':
                        raise OSError('injected write failure')
                    return replace(src, dst)
                with patch.object(os, 'replace', side_effect=injected), \
                        patch.object(all_lists, 'check', side_effect=ValueError('injected final check failure')):
                    with self.assertRaises(OSError if failure == 'replace' else ValueError):
                        all_lists.install(stage, self.root)
                self.assertFalse((self.root / 'apnic/ALL/ipv4.txt').exists())
                for path in list(all_lists.files())[1:]:
                    self.assertEqual((self.root / path).read_bytes(), b'old')
                self.assertFalse(list(self.root.glob('.previous-*')))

    def test_semantic_errors_even_when_file_hashes_match(self):
        folder = self.root / 'measured'
        for case in ('CIDR', 'removed', 'apnic', 'count', 'upstream', 'overlap'):
            with self.subTest(case=case):
                self.fill(self.root, None)
                meta = folder / 'stats.json'
                data = json.loads(meta.read_bytes())
                if case == 'CIDR':
                    for file in ('CN.list', 'ipv4.txt'):
                        path = folder / file
                        path.write_bytes(path.read_bytes().replace(b'1.2.0.0/16', b'999.1.1.1/50'))
                if case == 'removed':
                    (folder / 'removed.txt').write_bytes(b'1.2.0.1/32\n')
                if case == 'apnic':
                    (self.root / 'apnic/ALL/ipv4.txt').write_bytes(b'1.2.0.0/17\n')
                if case == 'count':
                    data['ipv4']['addresses'] -= 1
                if case == 'upstream':
                    data['reviewed_sha256']['ipv4.txt'] = '0'*64
                if case == 'overlap':
                    (self.root / 'apnic/CN/ipv4.txt').write_bytes(b'1.2.0.0/16\n1.2.0.0/17\n')
                data['sha256'] = {k: digest(folder/k) for k in data['sha256']}
                meta.write_text(json.dumps(data))
                with self.assertRaises(ValueError):
                    all_lists.check(self.root)

    def test_same_number_of_cidrs_does_not_mask_loss_since_previous_release(self):
        self.fill(self.root, None)
        stage = self.root / 'stage'
        self.fill(stage, None)
        (self.root / 'verified/ipv6.txt').write_bytes(b'2400:3200::/31\n')
        with self.assertRaisesRegex(ValueError, '覆盖地址数'):
            all_lists.check(stage, previous=self.root)
