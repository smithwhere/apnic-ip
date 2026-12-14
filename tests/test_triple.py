import gzip
import hashlib
import io
import ipaddress as ip
import json
import tarfile
import tempfile
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from scripts import build_precise as precise
from scripts import build_triple as triple


class Database:
    """A small prefix tree with an empty leaf and a registered-only record."""
    def __init__(self):
        self.calls = []
        self.changed = False

    def metadata(self):
        return SimpleNamespace(database_type='GeoLite2-Country', ip_version=6,
                               build_epoch=int(datetime.now(timezone.utc).timestamp()))

    def get_with_prefix_len(self, address):
        addr = ip.ip_address(address)
        self.calls.append(str(addr))
        leaf = int(addr) % 256 // 32
        records = {
            2: {'country': {'iso_code': 'CN' if self.changed else 'SG'}},
            3: {'country': {'iso_code': 'CN'}, 'registered_country': {'iso_code': 'US'}},
            4: {'registered_country': {'iso_code': 'HK'}},
            5: None,
        }
        # An unexpected lookup on a consensus or an upstream-unknown IP fails the test.
        return records[leaf], 27 if addr.version == 4 else 123


class TripleTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.src = self.root / 'verified'
        self.src.mkdir()
        self.out = self.root / 'triple'
        self.db = Database()
        stats = {'sha256': {}, 'dbip_month': '2026-12'}
        rows = []
        locations = []
        for v, base in [(4, '1.2.3.0'), (6, '2400:3200::')]:
            addr = ip.ip_address(base)
            bits = 32 if v == 4 else 128
            path = self.src / f'ipv{v}.txt'
            path.write_text(f'{addr}/{bits-8}\n')
            stats['sha256'][path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
            stats[f'ipv{v}'] = dict(cidrs=1, addresses=256, retained_both_cn=64,
                                   retained_disputed=128, retained_uncertain=64)
            for i, (a, b) in enumerate([('CN', 'CN'), ('CN', 'JP'), ('MO', 'CN'), ('ZZ', 'TW')]):
                start = addr + 64*i
                rows.append(f'{start},{start+63},{a}\n')
                locations.append(f'{start}/{bits-6},{b}\n')
        (self.src / 'stats.json').write_text(json.dumps(stats))
        with gzip.open(self.root / 'dbip.csv.gz', 'wt') as stream:
            stream.writelines(rows)
        with zipfile.ZipFile(self.root / 'iplocate.zip', 'w') as archive:
            archive.writestr('ip-to-country.csv', 'network,country_code\n' + ''.join(locations))

    def build(self):
        with patch.object(precise, 'guard_counts'):
            return triple.build(self.root, self.root, self.db)

    @staticmethod
    def snapshot(folder):
        return {p.name: p.read_bytes() for p in folder.iterdir()}

    def test_only_disputed_addresses_split_by_actual_country(self):
        original = self.snapshot(self.src)
        stats = self.build()
        self.assertEqual(self.db.calls, [
            '1.2.3.64', '1.2.3.96', '1.2.3.128', '1.2.3.160',
            '2400:3200::40', '2400:3200::60', '2400:3200::80', '2400:3200::a0'])
        self.assertEqual((self.out / 'CN.list').read_text().splitlines(), [
            'IP-CIDR,1.2.3.0/26', 'IP-CIDR,1.2.3.96/27', 'IP-CIDR,1.2.3.128/25',
            'IP-CIDR6,2400:3200::/122', 'IP-CIDR6,2400:3200::60/123',
            'IP-CIDR6,2400:3200::80/121'])
        for v, number in [(4, int), (6, str)]:
            family = stats[f'ipv{v}']
            for name, n in [('input_addresses', 256), ('disputed_addresses', 128),
                            ('excluded_addresses', 32), ('retained_cn', 32),
                            ('retained_unknown', 64), ('addresses', 224)]:
                self.assertEqual(family[name], number(n))
        self.assertEqual(stats['total_rules'], 6)
        self.assertEqual(json.loads((self.out / 'stats.json').read_text()), stats)
        self.assertEqual(self.snapshot(self.src), original)
        for name, digest in stats['sha256'].items():
            self.assertEqual(hashlib.sha256((self.out / name).read_bytes()).hexdigest(), digest)

    def test_rebuild_is_idempotent_and_reinstates_changed_votes(self):
        self.assertEqual(self.build(), self.build())
        self.db.changed = True
        self.assertEqual(self.build()['ipv4']['excluded_addresses'], 0)
        for v in (4, 6):
            name = f'ipv{v}.txt'
            self.assertEqual((self.out / name).read_bytes(), (self.src / name).read_bytes())

    def test_unaligned_dispute_and_unknown_country_code(self):
        base = int(ip.ip_address('1.2.3.0'))
        records = iter([({'country': {'iso_code': code}}, 27) for code in ('TW', 'ZZ', 'HK')])
        db = SimpleNamespace(get_with_prefix_len=lambda _: next(records))
        source = [(base, base + 255)]
        nets, stats = triple.screen(4, source, [(base + 17, base + 71)], db)
        expected = set(range(256)) - set(range(17, 32)) - set(range(64, 72))
        self.assertEqual({int(a) - base for net in nets for a in ip.ip_network(net)}, expected)
        self.assertEqual(stats['retained_unknown'], 32)
        self.assertEqual(stats['excluded_addresses'], 23)

    def test_no_disputes_makes_no_queries(self):
        base = int(ip.ip_address('2400:3200::'))
        nets, stats = triple.screen(6, [(base, base + 2**96 - 1)], [], self.db)
        self.assertEqual(nets, ['2400:3200::/32'])
        self.assertEqual(stats['addresses'], str(2**96))
        self.assertEqual(self.db.calls, [])

    def test_drift_and_bad_checksums_preserve_previous_output(self):
        self.build()
        old = self.snapshot(self.out)
        metadata = self.src / 'stats.json'
        stats = json.loads(metadata.read_text())
        stats['ipv6']['retained_disputed'] = '127'
        metadata.write_text(json.dumps(stats))
        with self.assertRaises(ValueError):
            self.build()
        (self.src / 'ipv4.txt').write_text('1.2.3.0/25\n')
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            self.build()
        self.assertEqual(self.snapshot(self.out), old)

    def test_stale_or_incorrect_mmdb(self):
        meta = self.db.metadata()
        with patch.object(self.db, 'metadata', return_value=meta):
            meta.database_type = 'GeoLite2-ASN'
            with self.assertRaises(ValueError):
                self.build()
            meta.database_type = 'GeoLite2-Country'
            meta.build_epoch -= int(timedelta(days=31).total_seconds())
            with self.assertRaises(ValueError):
                self.build()
        self.assertFalse(self.out.exists())

    def test_archive_integrity_before_use(self):
        path = self.root / 'country.tar.gz'
        with tarfile.open(path, 'w:gz') as archive:
            info = tarfile.TarInfo('GeoLite2-Country_20261211/GeoLite2-Country.mmdb')
            info.size = 4
            archive.addfile(info, io.BytesIO(b'test'))
        out = self.root / 'country.mmdb'
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            triple.unpack(path, '0'*64, out)
        self.assertFalse(out.exists())
        triple.unpack(path, hashlib.sha256(path.read_bytes()).hexdigest(), out)
        self.assertEqual(out.read_bytes(), b'test')


if __name__ == '__main__':
    unittest.main()
