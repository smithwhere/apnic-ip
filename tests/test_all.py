import json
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
            p.write_text('1.2.0.0/16\n' if p.name == 'ipv4.txt' else '2400:3200::/32\n')
        for name in all_lists.EDITIONS:
            folder = stage / name
            lines = ['IP-CIDR,1.2.0.0/16', 'IP-CIDR6,2400:3200::/32']
            if name == 'rules':
                (folder / 'domains.txt').write_text('foo.cn\n')
                lines.insert(0, 'DOMAIN-SUFFIX,foo.cn')
            (folder / 'CN.list').write_text('\n'.join(lines) + '\n')
            hashes = {n: digest(folder / n) for n in all_lists.contents(name)}
            (folder / 'stats.json').write_text(json.dumps({'total_rules': len(lines), 'sha256': hashes}))

    def test_atomic_rollback_and_exact_allowlist(self):
        self.assertEqual(len(set(all_lists.files())), 41)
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
        with patch.object(all_lists, 'generate', side_effect=self.fill):
            all_lists.release(self.root)
        self.assertEqual((self.root / 'measured/CN.list').read_text(),
                         'IP-CIDR,1.2.0.0/16\nIP-CIDR6,2400:3200::/32\n')

    def test_no_domains_even_with_matching_hashes(self):
        self.fill(self.root, None)
        folder = self.root / 'measured'
        (folder / 'CN.list').write_text('DOMAIN-SUFFIX,example.com\nIP-CIDR6,2400:3200::/32\n')
        stats = json.loads((folder / 'stats.json').read_text())
        stats['sha256']['CN.list'] = digest(folder / 'CN.list')
        (folder / 'stats.json').write_text(json.dumps(stats))
        with self.assertRaisesRegex(ValueError, '订阅'):
            all_lists.check(self.root)
