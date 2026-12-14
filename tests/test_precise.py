import gzip
import hashlib
import ipaddress as ip
import json
import random
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from scripts import build_precise as rules


class PreciseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_difference_exact_on_both_families(self):
        rng = random.Random(42)
        for offset in (0, 2**128 - 128):
            for _ in range(150):
                def ranges():
                    return rules.merge([tuple(sorted(offset + rng.randrange(128) for _ in range(2)))
                                        for _ in range(rng.randrange(7))])

                def addresses(spans):
                    return {x for lo, hi in spans for x in range(lo, hi + 1)}

                left, right = ranges(), ranges()
                observed = rules.subtract(left, right)
                self.assertEqual(observed, rules.merge(observed))
                self.assertEqual(addresses(observed), addresses(left) - addresses(right))

    def test_only_two_positive_outside_votes_can_remove(self):
        # Includes a record spanning the baseline and holes in the additional space.
        extra = {4: [(10, 29), (40, 50)], 6: []}
        first = [(4, 0, 50, 'DE'), (4, 12, 13, 'CN'), (4, 15, 15, 'ZZ')]
        second = [(4, 0, 16, 'US'), (4, 17, 19, 'CN'), (4, 20, 25, 'AP'),
                  (4, 26, 30, ''), (4, 40, 40, 'HK'), (4, 41, 41, 'TW'), (4, 42, 42, 'MO')]
        with patch.object(rules, 'guard_counts'):
            a = rules.classify(first, extra, 'a')[4]
            b = rules.classify(second, extra, 'b')[4]
        self.assertEqual(rules.intersect(a.outside, b.outside),
                         [(10, 11), (14, 14), (16, 16), (40, 42)])
        self.assertEqual(rules.merge(a.cn + b.cn), [(12, 13), (17, 19)])

    def prepare(self):
        for folder, length in [('rules', 26), ('enhanced', 24)]:
            parent = self.root / folder
            parent.mkdir()
            stats = {'sha256': {}}
            for v, net in [(4, f'1.2.3.0/{length}'), (6, f'2400:3200::/{length + 96}')]:
                name = f'ipv{v}.txt'
                data = (net + '\n').encode()
                (parent / name).write_bytes(data)
                stats['sha256'][name] = hashlib.sha256(data).hexdigest()
            (parent / 'stats.json').write_text(json.dumps(stats))
        with gzip.open(self.root / 'dbip.csv.gz', 'wt') as out:
            out.write('1.2.3.0,1.2.3.100,DE\n1.2.3.101,1.2.3.255,CN\n'
                      '2400:3200::,2400:3200::ff,JP\n')
        with zipfile.ZipFile(self.root / 'iplocate.zip', 'w') as archive:
            archive.writestr('ip-to-country.csv',
                              'network,continent_code,country_code,country_name\n'
                              '1.2.3.0/25,EU,DE,Germany\n1.2.3.128/25,AS,SG,Singapore\n'
                              '2400:3200::/122,AS,JP,Japan\n'
                              '2400:3200::40/123,AS,CN,China\n'
                              '2400:3200::60/124,AS,JP,Japan\n')

    def test_exact_outputs_and_unchanged_inputs(self):
        self.prepare()
        before = {p: p.read_bytes() for p in self.root.glob('*/*')}
        with patch.object(rules, 'guard_counts'):
            result = rules.build(self.root, self.root, '2026-12')
            self.assertEqual(result, rules.build(self.root, self.root, '2026-12'))
        for p, data in before.items():
            self.assertEqual(p.read_bytes(), data)
        out = self.root / 'precise'
        lines = []
        for v, expected in [(4, set(range(64, 101))), (6, set(range(96, 112)))]:
            cidrs = (out / f'ipv{v}.txt').read_text().splitlines()
            addresses = {int(a) % 256 for n in cidrs for a in ip.ip_network(n)}
            self.assertEqual(set(range(256)) - addresses, expected)
            prefix = 'IP-CIDR' if v == 4 else 'IP-CIDR6'
            lines.extend(f'{prefix},{net}' for net in cidrs)
            info = result[f'ipv{v}']
            self.assertEqual(int(info['excluded_addresses']), len(expected))
            self.assertEqual(int(info['candidate_addresses']), 192)
            self.assertEqual(int(info['retained_extra_addresses']), 192 - len(expected))
        self.assertEqual((out / 'CN.list').read_text().splitlines(), lines)
        self.assertEqual(json.loads((out / 'stats.json').read_text()), result)
        for name, value in result['sha256'].items():
            self.assertEqual(hashlib.sha256((out / name).read_bytes()).hexdigest(), value)

    def test_stale_enhanced_or_corrupt_input_stops_publication(self):
        self.prepare()
        folder = self.root / 'enhanced'
        (folder / 'ipv4.txt').write_text('1.2.4.0/24\n')
        with patch.object(rules, 'guard_counts'):
            with self.assertRaisesRegex(ValueError, 'SHA-256'):
                rules.build(self.root, self.root, '2026-12')
            stats = json.loads((folder / 'stats.json').read_text())
            stats['sha256']['ipv4.txt'] = hashlib.sha256((folder / 'ipv4.txt').read_bytes()).hexdigest()
            (folder / 'stats.json').write_text(json.dumps(stats))
            with self.assertRaisesRegex(ValueError, '覆盖'):
                rules.build(self.root, self.root, '2026-12')
        self.assertFalse((self.root / 'precise').exists())

    def test_reject_missing_family_or_broken_downloads(self):
        with self.assertRaises(ValueError):
            rules.classify([(4, 0, 1, 'DE')], {4: [], 6: []}, 'incomplete')
        path = self.root / 'data'
        with gzip.open(path, 'wt') as f:
            f.write('1.2.3.10,1.2.3.1,CN\n')
        with self.assertRaises(ValueError):
            list(rules.dbip_rows(path))
        with zipfile.ZipFile(path, 'w') as archive:
            archive.writestr('file.csv', 'network,continent_code,country_name\n')
        with self.assertRaises(ValueError):
            list(rules.iplocate_rows(path))
        path.write_text('download failed')
        with self.assertRaises(zipfile.BadZipFile):
            list(rules.iplocate_rows(path))


if __name__ == '__main__':
    unittest.main()
