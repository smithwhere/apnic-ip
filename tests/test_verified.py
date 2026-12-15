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

from scripts import build_precise as precise
from scripts import build_verified as verified


class VerifiedTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / 'precise'
        self.source.mkdir()
        self.output = self.root / 'verified'
        stats = {'sha256': {}}
        for name, net in [('ipv4.txt', '1.2.3.0/24'), ('ipv6.txt', '2400:3200::/120')]:
            data = (net + '\n').encode('ascii')
            (self.source / name).write_bytes(data)
            stats['sha256'][name] = hashlib.sha256(data).hexdigest()
        (self.source / 'stats.json').write_text(json.dumps(stats))
        with gzip.open(self.root / 'dbip.csv.gz', 'wt') as f:
            f.write('1.2.3.0,1.2.3.79,US\n1.2.3.80,1.2.3.127,CN\n'
                    '1.2.3.128,1.2.3.191,ZZ\n1.2.3.192,1.2.3.255,HK\n'
                    '2400:3200::,2400:3200::ff,JP\n')
        self.write_locate('HK')

    def write_locate(self, first):
        with zipfile.ZipFile(self.root / 'iplocate.zip', 'w') as archive:
            archive.writestr('ip-to-country.csv',
                              'network,continent_code,country_code,country_name\n'
                              f'1.2.3.0/26,AS,{first},\n'
                              '1.2.3.64/27,AS,CN,China\n'
                              '1.2.3.96/27,AS,SG,Singapore\n'
                              '1.2.3.128/26,AS,JP,Japan\n'
                              '2400:3200::40/122,AS,JP,Japan\n'
                              '2400:3200::80/121,AS,CN,China\n')

    def run_build(self):
        # Use small databases without bypassing checksum or address-range validation.
        with patch.object(precise, 'guard_counts'):
            return verified.build(self.root, self.root, '2026-12')

    def test_full_scan_keeps_disagreements_unknown_and_missing(self):
        # No baseline, domain file or enhanced list is present in this fixture.
        before = {p: p.read_bytes() for p in self.source.iterdir()}
        stats = self.run_build()
        self.assertEqual(self.run_build(), stats)
        self.assertEqual(stats['ipv4']['excluded_addresses'], 64)  # US and HK
        self.assertEqual(stats['ipv4']['retained_disputed'], 48)  # both directions
        self.assertEqual(stats['ipv4']['retained_both_cn'], 16)
        self.assertEqual(stats['ipv4']['retained_uncertain'], 128)
        self.assertEqual(stats['ipv6']['excluded_addresses'], '64')
        self.assertEqual(stats['ipv6']['retained_disputed'], '128')
        self.assertEqual(stats['ipv6']['retained_uncertain'], '64')
        self.assertEqual((self.output / 'CN.list').read_text().splitlines(), [
            'IP-CIDR,1.2.3.64/26', 'IP-CIDR,1.2.3.128/25',
            'IP-CIDR6,2400:3200::/122', 'IP-CIDR6,2400:3200::80/121'])
        self.assertEqual(stats['total_rules'], 4)
        self.assertEqual(json.loads((self.output / 'stats.json').read_text()), stats)
        self.assertEqual({p.name for p in self.output.iterdir()},
                         {'CN.list', 'ipv4.txt', 'ipv6.txt', 'stats.json'})
        for folder, key in [(self.source, 'precise_sha256'), (self.output, 'sha256')]:
            for name, digest in stats[key].items():
                self.assertEqual(hashlib.sha256((folder / name).read_bytes()).hexdigest(), digest)
        self.assertEqual(before, {p: p.read_bytes() for p in self.source.iterdir()})

    def test_updated_vote_restores_previously_excluded_address(self):
        self.run_build()
        self.write_locate('CN')
        stats = self.run_build()
        self.assertEqual((self.output / 'ipv4.txt').read_text(), '1.2.3.0/24\n')
        self.assertEqual(stats['ipv4']['excluded_addresses'], 0)

    def test_invalid_inputs_leave_previous_files_untouched(self):
        self.run_build()
        before = {p: p.read_bytes() for p in self.output.iterdir()}
        (self.root / 'iplocate.zip').write_text('bad archive')
        with self.assertRaises(zipfile.BadZipFile):
            self.run_build()
        (self.source / 'ipv6.txt').write_text('2400:3200::/32\n')
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            self.run_build()
        self.assertEqual(before, {p: p.read_bytes() for p in self.output.iterdir()})

    def test_many_tiny_residual_prefixes_cannot_mask_address_loss(self):
        for v, base in [(4, '1.2.0.0'), (6, '2400:3200::')]:
            start = int(ip.ip_address(base))
            source = [(start, start + 65535)]
            kept = [(start+i, start+i) for i in range(0, 3200, 2)]
            votes = precise.Votes(kept, precise.subtract(source, kept))
            with self.assertRaisesRegex(ValueError, '覆盖地址数'):
                verified.screen(v, source, votes, votes)
            precise.guard_coverage(v, 9000, 10000, 'threshold')
            with self.assertRaises(ValueError):
                precise.guard_coverage(v, 8999, 10000, 'threshold')

    def test_reject_entire_family_loss(self):
        outside = precise.Votes([], [(1, 10)])
        with self.assertRaises(ValueError):
            verified.screen(4, [(1, 10)], outside, outside)

    def test_exact_filter_matches_individual_addresses_in_fragmented_inputs(self):
        rng = random.Random(21)
        for start in ('1.2.3.0', '2400:3200::'):
            addr = ip.ip_address(start)
            for _ in range(30):
                def spans(points):
                    return precise.merge([(i, i) for i in points])
                points = {int(addr) + n for n in range(64) if rng.randrange(4)}
                votes = [{i: rng.choice(['cn', 'outside', 'unknown']) for i in points}
                         for _ in range(2)]
                pairs = [precise.Votes(spans(k for k, val in table.items() if val == 'cn'),
                                       spans(k for k, val in table.items() if val == 'outside'))
                         for table in votes]
                nets, stats = verified.screen(addr.version, spans(points), *pairs)
                expected = {i for i in points if not all(table[i] == 'outside' for table in votes)}
                self.assertEqual({int(a) for net in nets for a in ip.ip_network(net)}, expected)
                self.assertEqual(int(stats['addresses']), len(expected))
                self.assertEqual(int(stats['excluded_addresses']), len(points - expected))


if __name__ == '__main__':
    unittest.main()
