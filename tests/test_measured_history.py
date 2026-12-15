"""Exercise persisted observations across complete collection/build rounds."""
import csv
import gzip
import ipaddress as ip
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import atlas, build_measured as m, build_precise as precise, build_reviewed, cloud
from scripts.build_reviewed import Locations, digest


TARGET = '118.85.205.81'
START = 1797310000


def traces(probes, timestamp=START, ms=2, address=TARGET):
    return [dict(prb_id=p, timestamp=timestamp, af=4, msm_id=5051, type='traceroute',
                 result=[dict(result=[{'from': address, 'rtt': ms}] * 2)])
            for p in probes]


class MeasuredHistoryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.inputs = self.root / 'inputs'
        self.inputs.mkdir()
        self.previous = self.root / 'measured'
        self.sites = {p: atlas.Site(64500 + p, 50, 10 + p % 3, 'DE')
                      for p in range(1, 201)}
        self.set_baseline('118.85.0.0/16')
        registered = self.root / 'apnic/CN'
        registered.mkdir(parents=True)
        (registered / 'ipv4.txt').write_text('118.85.0.0/16\n')
        for name in ('ipinfo.mmdb', 'r2.txt', 'country.mmdb', 'dbip.csv.gz', 'iplocate.zip',
                     'aws.csv', 'hw.csv', 'zen.csv', 'cf.json', *cloud.FEEDS, 'azure.json',
                     'probes.bz2'):
            (self.inputs / name).write_bytes(b'fixture')
        with gzip.open(self.inputs / 'ris4.gz', 'wt') as out:
            out.write('4134 118.85.0.0/16 10\n% End of dump\n')

    def set_baseline(self, network):
        folder = self.root / 'reviewed'
        folder.mkdir(exist_ok=True)
        (folder / 'ipv4.txt').write_text(network + '\n')
        (folder / 'ipv6.txt').write_text('2400:3200::/32\n')
        # This address is not a five-database dispute: observations alone select it.
        (folder / 'audit.tsv').write_text('cidr\taddresses\tdecision\n')
        stats = {'sha256': {name: digest(folder / name)
                            for name in ('ipv4.txt', 'ipv6.txt', 'audit.tsv')},
                 'ipv4': {'addresses': ip.IPv4Network(network).num_addresses,
                          'kept': 0, 'removed': 0, 'added': 0, 'deferred': 0},
                 'ipv6': {'addresses': str(1 << 96), 'cidrs': 1}}
        (folder / 'stats.json').write_text(json.dumps(stats))

    def collect(self, now, rows=()):
        def records(folder, measurement, end):
            data = list(rows) if measurement == 5051 else []
            (folder / f'atlas-{measurement}.json').write_text(json.dumps(data))
            return data
        with patch.object(atlas, 'probes', return_value=('2026-12-14', self.sites)), \
                patch.object(atlas, 'records', side_effect=records), \
                patch.object(atlas, 'guard_counts'):
            return atlas.collect(self.inputs, now, previous=self.previous)

    def build(self, samples, meta):
        def locations(tmp, info, geo, scope):
            return [Locations([(4, 0, 2**32 - 1, cc)], scope)
                    for cc in ('CN', 'CN', 'CN', 'CN', 'US')]
        # Tiny source fixtures retain real route parsing, history validation,
        # candidate selection, assessment, publication and file hashes.
        with patch.object(precise, 'guard_counts'), \
                patch.object(build_reviewed, 'guard_counts'), \
                patch.object(m, 'locations', side_effect=locations):
            return m.build(self.root, self.inputs, None, None, samples, meta,
                           '2026-12-07', claims={})

    def round(self, now, rows=()):
        samples, meta = self.collect(now, rows)
        self.build(samples, meta)
        with (self.previous / 'observations.tsv').open() as data:
            observed = list(csv.DictReader(data, delimiter='\t'))
        for row in observed:
            row['rtt_ms'] = float(row['rtt_ms'])
        with (self.previous / 'audit.tsv').open() as data:
            audit = {row['cidr']: row for row in csv.DictReader(data, delimiter='\t')}
        self.assertEqual((self.previous / 'ipv6.txt').read_bytes(), b'2400:3200::/32\n')
        return observed, audit, meta

    def listed(self, address=TARGET):
        return any(ip.IPv4Address(address) in ip.IPv4Network(line)
                   for line in (self.previous / 'ipv4.txt').read_text().splitlines())

    def test_103_then_52_with_three_overlapping_probes_keeps_152_across_rounds(self):
        later = [1, 2, 3, *range(104, 153)]
        observations, decisions, membership = [], [], []
        for now, rows in ((START + 1900, traces(range(1, 104))),
                          (START + 7200, traces(later, START + 6000)),
                          (START + 7800, traces(later, START + 6000))):
            observed, audit, _ = self.round(now, rows)
            observations.append(len(observed))
            decisions.append(audit.get(TARGET + '/32', {}).get('decision'))
            membership.append(self.listed())
            self.assertTrue(self.listed('118.85.205.80'))
            self.assertTrue(self.listed('118.85.205.82'))
        self.assertEqual(observations, [103, 152, 152])
        self.assertEqual(decisions, ['remove', 'keep', 'keep'])
        self.assertEqual(membership, [False, True, True])
        self.assertEqual(audit[TARGET + '/32']['atlas'], 'crowded')
        self.assertEqual(audit[TARGET + '/32']['reason'], 'incompatible_measurements')
        self.assertEqual({int(row['probe']) for row in observed}, set(range(1, 153)))
        self.assertEqual(sum(int(row['unix_time']) == START for row in observed), 100)

    def test_128_probes_can_remove_but_129_abstain_without_erasing_evidence(self):
        observed, audit, _ = self.round(START + 1900, traces(range(1, 129)))
        self.assertEqual(len(observed), 128)
        self.assertEqual(audit[TARGET + '/32']['decision'], 'remove')
        observed, audit, _ = self.round(START + 7200, traces([129], START + 6000))
        self.assertEqual(len(observed), 129)
        self.assertEqual(audit[TARGET + '/32']['atlas'], 'crowded')
        self.assertEqual(audit[TARGET + '/32']['decision'], 'keep')
        self.assertTrue(self.listed())

    def test_72_hour_boundary_keeps_original_timestamp_then_expires_to_baseline(self):
        self.round(START + 1900, traces([1, 2, 3]))
        observed, audit, _ = self.round(START + 72 * 3600)
        self.assertEqual(len(observed), 3)
        self.assertEqual({int(row['unix_time']) for row in observed}, {START})
        self.assertEqual(audit[TARGET + '/32']['decision'], 'remove')
        observed, audit, _ = self.round(START + 72 * 3600 + 1)
        self.assertEqual(observed, [])
        self.assertEqual(audit, {})
        self.assertEqual((self.previous / 'removed.txt').read_bytes(), b'')
        self.assertEqual((self.previous / 'ipv4.txt').read_bytes(), b'118.85.0.0/16\n')

    def test_fresh_uncertain_samples_replace_outside_samples_and_remain_auditable(self):
        self.round(START + 1900, traces([1, 2, 3]))
        self.assertFalse(self.listed())
        observed, audit, meta = self.round(START + 7200, traces([1, 2, 3], START + 6000, 200))
        self.assertEqual(meta['reused_samples'], 0)
        self.assertEqual(len(observed), 3)
        self.assertEqual({row['constraint'] for row in observed}, {'uncertain'})
        self.assertEqual({int(row['unix_time']) for row in observed}, {START + 6000})
        self.assertEqual(audit[TARGET + '/32']['atlas'], 'uncertain')
        self.assertEqual(audit[TARGET + '/32']['decision'], 'keep')
        self.assertTrue(self.listed())
        again, audit, meta = self.round(START + 8000)
        self.assertEqual(again, observed)
        self.assertEqual(meta['reused_samples'], 3)

    def test_one_remaining_valid_probe_is_retained_without_reusing_old_removal(self):
        self.round(START + 1900, traces([1, 2, 3]))
        self.sites = {1: self.sites[1]}
        observed, audit, _ = self.round(START + 7200)
        self.assertEqual([int(row['probe']) for row in observed], [1])
        self.assertEqual(audit[TARGET + '/32']['atlas'], 'near_outside')
        self.assertEqual(audit[TARGET + '/32']['decision'], 'keep')
        self.assertTrue(self.listed())

    def test_changed_reviewed_membership_reassesses_retained_address(self):
        self.round(START + 1900, traces([1, 2, 3]))
        self.set_baseline('118.86.0.0/16')
        observed, audit, _ = self.round(START + 7200)
        self.assertEqual(len(observed), 3)
        self.assertEqual(audit[TARGET + '/32']['decision'], 'defer')
        self.assertEqual(audit[TARGET + '/32']['reason'], 'outside_evidence')
        self.assertEqual((self.previous / 'removed.txt').read_bytes(), b'')
        self.assertEqual((self.previous / 'ipv4.txt').read_bytes(), b'118.86.0.0/16\n')

    def test_retained_addresses_obey_one_percent_scope_guard(self):
        addresses = [f'118.85.205.{n}' for n in range(81, 87)]
        rows = [row for address in addresses for row in traces([1, 2, 3], address=address)]
        self.round(START + 1900, rows)
        self.set_baseline('118.85.205.0/24')
        before = {p.name: p.read_bytes() for p in self.previous.iterdir()}
        rows = [row for address in addresses
                for row in traces([1, 2, 3], START + 6000, 200, address)]
        with self.assertRaisesRegex(ValueError, '1%'):
            self.round(START + 7200, rows)
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.previous.iterdir()})

    def test_corrupt_ledger_is_rejected_before_any_published_output_changes(self):
        self.round(START + 1900, traces([1, 2, 3]))
        samples, meta = self.collect(START + 7200)
        ledger = self.previous / 'observations.tsv'
        ledger.write_bytes(ledger.read_bytes().replace(b'118.85.205.81', b'118.85.205.82'))
        before = {p.name: p.read_bytes() for p in self.previous.iterdir()}
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            self.build(samples, meta)
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.previous.iterdir()})

    def test_first_crowded_window_then_three_repeated_sites(self):
        first, audit, _ = self.round(START + 1900, traces(range(1, 130)))
        self.assertEqual(len(first), 129)
        self.assertEqual(audit[TARGET+'/32']['atlas'], 'crowded')
        obs, audit, _ = self.round(START + 7200, traces([1, 2, 3], START + 6000))
        self.assertEqual(len(obs), 129)
        self.assertEqual(audit[TARGET+'/32']['decision'], 'keep')
        self.assertTrue(self.listed())
        obs, audit, _ = self.round(START + atlas.MAX_AGE + 1)
        self.assertEqual(len(obs), 3)
        self.assertEqual(audit[TARGET+'/32']['decision'], 'remove')

    def test_first_incompatible_samples_are_auditable(self):
        self.sites[4] = atlas.Site(65004, 33, 111, 'CN')
        obs, audit, _ = self.round(START + 1900, traces([1, 2, 3, 4]))
        self.assertEqual(audit[TARGET+'/32']['atlas'], 'conflict')
        obs, audit, _ = self.round(START + 7200, traces([1, 2, 3], START + 6000))
        self.assertEqual(len(obs), 4)
        self.assertTrue(self.listed())

    def test_missing_country_cannot_silently_drop_the_129th_probe(self):
        self.sites[129] = atlas.Site(64629, 50, 10, None)
        self.round(START + 1900, traces(range(1, 129)))
        first, _, _ = self.round(START + 7200, traces([129], START + 6000))
        after, audit, _ = self.round(START + 14400)
        self.assertEqual(len(after), 129)
        self.assertEqual(after, first)
        self.assertEqual(after[-1]['constraint'], 'uncertain')
        self.assertEqual(audit[TARGET+'/32']['decision'], 'keep')

    def test_only_half_open_main_window_counts(self):
        now = START + 7200
        end = (now // 900 - 1) * 900
        rows = [traces([p], ts)[0] for p, ts in enumerate(
            [end-1801, end-1800, end-1, end, end+1, now-43200, None], 1)]
        samples, meta = self.collect(now, rows)
        self.assertEqual(meta['repeated_hops_by_measurement']['5051'], 2)
        self.assertEqual({s.probe for s in samples[int(ip.IPv4Address(TARGET))]}, {2,3})

    def test_recovery_revalidates_and_never_replaces_fresh_evidence(self):
        import shutil
        self.round(START + 1900, traces([1, 2, 3, 4]))
        backup = self.root / 'backup'
        shutil.copytree(self.previous, backup)
        self.round(START + atlas.MAX_AGE + 1)
        backup.rename(self.previous / 'backfill')
        self.sites.pop(4)
        obs, audit, _ = self.round(START + 7200, traces([1], START + 6000, 200))
        self.assertEqual([(x['probe'], x['rtt_ms']) for x in obs],
                         [('1', 200), ('2', 2), ('3', 2)])
        self.assertEqual(audit[TARGET+'/32']['decision'], 'keep')
        (self.previous/'backfill'/'observations.tsv').write_bytes(b'broken')
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            self.collect(START + 8000)
