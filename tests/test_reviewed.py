import gzip
import ipaddress as ip
import json
import tempfile
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from scripts import build_precise as precise
from scripts import build_reviewed as review


class ReviewPolicyTests(unittest.TestCase):
    def test_same_country_and_provider_veto(self):
        votes = ('HK', 'HK', 'HK', 'CN', 'CN')
        self.assertEqual(review.decision(votes, False), ('remove', 'same_non_cn_region', 2, 3))
        self.assertEqual(review.decision(votes, False, True)[0], 'keep')
        for other in [('US', 'HK', 'US', 'CN', 'CN'), ('HK', 'HK', 'JP', 'CN', 'CN'),
                      ('TW', 'TW', '?', 'CN', 'CN'), ('?', '?', '?', 'CN', 'CN')]:
            self.assertEqual(review.decision(other, False)[0], 'keep')

    def test_add_requires_external_support_and_three_cn(self):
        self.assertEqual(review.decision(('CN', 'US', 'SG', 'CN', 'CN'), True)[0], 'add')
        for votes in [('CN', '?', 'CN', '?', '?'), ('US', 'US', 'CN', 'CN', 'CN'),
                      ('US', 'US', 'US', 'US', 'US')]:
            self.assertEqual(review.decision(votes, True)[0], 'defer')

    def test_subdivisions_and_unknowns(self):
        for province, code in [('香港特别行政区', 'HK'), ('澳门特别行政区', 'MO'), ('台湾省', 'TW'),
                               ('0', '?'), ('', '?'), ('未定位', '?'), ('上海市', 'CN')]:
            self.assertEqual(review.region_code('CN', province), code)
        self.assertTrue(review.feed_mainland('CN', 'CN-NX'))
        for region in ['CN-HK', 'CN-MO', 'CN-TW', '', 'CN-XX']:
            self.assertFalse(review.feed_mainland('CN', region))
        self.assertFalse(review.feed_mainland('US', 'CN-BJ'))

    def test_lookup_gaps_unknown_and_overlaps(self):
        rows = [(4, 11, 12, 'GB'), (4, 14, 16, 'ZZ')]
        index = review.Locations(rows, [(10, 20)])
        self.assertEqual([index.lookup(n, 19) for n in (10, 11, 13, 14, 18)],
                         [('?', 10), ('GB', 12), ('?', 13), ('?', 16), ('?', 19)])
        with self.assertRaises(ValueError):
            review.Locations(rows + [(4, 12, 13, 'CN')], [(10, 20)])

    def test_no_registered_country_fallback(self):
        reader = SimpleNamespace(get_with_prefix_len=lambda a: ({'registered_country': {'iso_code': 'US'}}, 28))
        self.assertEqual(list(review.mmdb_rows(reader, [(14, 17)])),
                         [(4, 14, 15, None), (4, 16, 17, None)])

    def test_cannot_modify_outside_actual_difference(self):
        base = [(int(ip.IPv4Address('1.2.3.0')), int(ip.IPv4Address('1.2.3.255')))]
        with self.assertRaises(ValueError):
            review.correct(base, [(1, 2)], [])
        with self.assertRaises(ValueError):
            review.correct(base, [], base)
        self.assertEqual(review.assess([], [], [], [None] * 5)[:3], ([], [], {}))


class ReviewBuildTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = root = Path(temp.name)
        self.src = src = root / 'triple'
        self.dst = root / 'reviewed'
        src.mkdir()
        (src / 'ipv4.txt').write_text('1.2.0.0/16\n')
        (src / 'ipv6.txt').write_text('2400:3200::/32\n')
        stats = {'sha256': {p.name: review.digest(p) for p in src.glob('*.txt')},
                 'ipv4': {'addresses': 65536}, 'dbip_month': '2026-12'}
        (root / 'aws.csv').write_text('1.2.0.0/27,CN,CN-BJ,,\n1.3.0.0/24,CN,CN-NX,,\n')
        (root / 'hw.csv').write_text('1.3.0.32/27,CN,CN-HK,,\n')
        (root / 'zen.csv').write_text('1.5.0.0/24,US,US-CA,,\n')
        (root / 'cf.json').write_text(json.dumps({
            'success': True, 'result': {'ipv4_cidrs': ['1.6.0.0/24'],
                                       'jdcloud_cidrs': ['1.4.0.0/24', '2401::/48']}}))
        with gzip.open(root / 'ris4.gz', 'wt') as f:
            f.write('% RIS\n1\t0.0.0.0/0\t300\n2\t1.3.0.0/25\t2\n3\t1.3.0.128/25\t0\n'
                    '4\t1.6.0.0/24\t10\n% End of dump\n')
        (root / 'r2.txt').write_text(
            '0.0.0.0|1.1.255.255|0|0|0|0|0\n1.2.0.0|1.2.0.127|中国|香港特别行政区|0|0|CN\n'
            '1.2.0.128|1.2.255.255|中国|广东省|0|0|CN\n1.3.0.0|255.255.255.255|US|0|0|0|US\n',
            encoding='utf-8')
        with gzip.open(root / 'dbip.csv.gz', 'wt') as f:
            f.write('1.2.0.0,1.2.0.63,HK\n1.2.0.64,1.2.0.127,CN\n1.3.0.0,1.3.0.127,US\n')
        with zipfile.ZipFile(root / 'iplocate.zip', 'w') as z:
            z.writestr('data.csv', 'network,country_code\n1.2.0.0/24,CN\n1.3.0.0/26,CN\n1.3.0.64/26,US\n')
        self.changed = False
        self.now = int(datetime.now(timezone.utc).timestamp())
        (root / 'country.mmdb').write_bytes(b'geo database')
        stats.update(database_sha256=review.database_sha256(root),
                     geolite2_sha256=review.digest(root / 'country.mmdb'),
                     geolite2_date=datetime.fromtimestamp(self.now, timezone.utc).date().isoformat())
        (src / 'stats.json').write_text(json.dumps(stats))
        self.info = SimpleNamespace(
            metadata=lambda: SimpleNamespace(database_type='ipinfo bundle_location_lite.mmdb',
                                             ip_version=6, build_epoch=self.now),
            get_with_prefix_len=lambda a: ({'country_code': 'HK' if str(a).startswith('1.2.')
                                            and not self.changed else 'CN'}, 24))
        self.country = SimpleNamespace(
            metadata=lambda: SimpleNamespace(database_type='GeoLite2-Country', ip_version=6,
                                             build_epoch=self.now),
            get_with_prefix_len=lambda a: ({'country': {'iso_code': 'CN'}}, 24))

    def build(self):
        with patch.object(review, 'guard_counts'), patch.object(precise, 'guard_counts'):
            return review.build(self.root, self.root, self.info, self.country)

    @staticmethod
    def snapshot(folder):
        return {p.name: p.read_bytes() for p in folder.iterdir()}

    def test_partial_prefixes_provider_conflicts_nondefault_routes_and_hashes(self):
        before = self.snapshot(self.src)
        stats = self.build()
        data = self.snapshot(self.dst)
        self.assertEqual(self.snapshot(self.src), before)
        self.assertEqual(data['removed.txt'], b'1.2.0.32/27\n')
        self.assertEqual(data['added.txt'], b'1.3.0.0/27\n')
        self.assertEqual(data['ipv6.txt'], before['ipv6.txt'])
        self.assertEqual(stats['ipv4']['suspected_outside'], 128)
        self.assertEqual(stats['ipv4']['missing'], 96)
        self.assertEqual(stats['ipv4']['addresses'], 65536)
        self.assertEqual(data['CN.list'].splitlines(),
                         [b'IP-CIDR,' + x for x in data['ipv4.txt'].splitlines()] +
                         [b'IP-CIDR6,' + x for x in before['ipv6.txt'].splitlines()])
        for name, expected in stats['sha256'].items():
            self.assertEqual(review.digest(self.dst / name), expected)

    def test_changes_reapply_to_original_not_previous_output(self):
        self.assertEqual(self.build(), self.build())
        self.changed = True
        self.assertEqual(self.build()['ipv4']['removed'], 0)
        self.assertEqual((self.dst / 'removed.txt').read_bytes(), b'')
        (self.root / 'aws.csv').write_text('1.3.0.0/24,CN,CN-HK,,\n')
        self.assertEqual(self.build()['ipv4']['added'], 0)
        self.assertEqual((self.dst / 'ipv4.txt').read_bytes(), (self.src / 'ipv4.txt').read_bytes())

    def test_changed_or_missing_database_hash_aborts_review(self):
        self.build()
        before = self.snapshot(self.dst)
        for name in ('country.mmdb', 'dbip.csv.gz', 'iplocate.zip'):
            path = self.root / name
            data = path.read_bytes()
            with self.subTest(name=name):
                path.write_bytes(data + b'x')
                with self.assertRaisesRegex(ValueError, 'SHA-256'):
                    self.build()
                self.assertEqual(before, self.snapshot(self.dst))
                path.write_bytes(data)
        path = self.src / 'stats.json'
        stats = json.loads(path.read_bytes())
        del stats['geolite2_sha256']
        path.write_text(json.dumps(stats))
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            self.build()

    def test_shared_vendor_parser_accepts_short_rows_and_rejects_conflicts(self):
        path = self.root / 'aws.csv'
        path.write_text('prefix,country,region\n1.3.0.0/24, cn , cn-nx \n'
                        '1.3.0.0/27,US\n1.3.0.64/27,US,JP-13\n1.3.0.96/27,CN\n')
        self.assertEqual([cc for _, cc in review.geofeed(path, 2)], ['CN','US','?','?'])
        with patch.object(review, 'guard_counts'):
            protected, clean = review.operators(self.root)
        self.assertIn((int(ip.IPv4Address('1.3.0.0')),int(ip.IPv4Address('1.3.0.255'))),protected)
        self.assertIn((int(ip.IPv4Address('1.3.0.128')),int(ip.IPv4Address('1.3.0.255'))),clean)

    def test_invalid_sources_preserve_last_release(self):
        self.build()
        previous = self.snapshot(self.dst)
        self.now -= 31 * 86400
        with self.assertRaises(ValueError):
            self.build()
        self.now += 31 * 86400
        with gzip.open(self.root / 'ris4.gz', 'wt') as f:
            f.write('1\t1.3.0.0/24\t1\n')
        with self.assertRaisesRegex(ValueError, 'RIS'):
            self.build()
        (self.src / 'ipv4.txt').write_text('1.2.0.0/17\n')
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            self.build()
        self.assertEqual(self.snapshot(self.dst), previous)


if __name__ == '__main__':
    unittest.main()
