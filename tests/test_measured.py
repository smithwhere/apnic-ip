import gzip
import ipaddress as ip
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from scripts import atlas, cloud, build_measured as m, build_precise as precise
from scripts.build_reviewed import Locations, digest


def sample(lat=50, lon=10, cc='DE', asn=42, probe=1, ms=2):
    return atlas.Sample(atlas.Site(asn, lat, lon, cc), probe, 5051, 10000, ms)


FAR = [sample(), sample(lon=11, asn=44, probe=2)]
INLAND = [sample(33, 111, 'CN', 1, 12, 1), sample(33, 112, 'CN', 2, 13, 1)]


class ObservationTests(unittest.TestCase):
    def test_truncated_window_is_replaced_in_full_without_duplicate_boundaries(self):
        for mode in ('curl18', 'truncated_json'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as folder:
                tmp = Path(folder)
                requests = []
                def get(cmd, check):
                    params = parse_qs(urlsplit(cmd[-1]).query)
                    lo, hi = [int(params[k][0]) for k in ('start', 'stop')]
                    requests.append((lo, hi))
                    path = Path(cmd[cmd.index('--output') + 1])
                    if len(requests) == 1:
                        path.write_bytes(b'[{"timestamp":')
                        if mode == 'curl18':
                            raise subprocess.CalledProcessError(18, cmd)
                        return
                    rows = [dict(timestamp=t, msm_id=5051, af=4, type='traceroute')
                            for t in (lo-1, lo, hi-1, hi)]
                    path.write_text(json.dumps(rows))
                with patch.object(atlas.subprocess, 'run', side_effect=get):
                    rows = atlas.records(tmp, 5051, 4800)
                self.assertEqual(requests, [(3000, 4800), (3000, 3600), (3600, 4200), (4200, 4800)])
                self.assertEqual([r['timestamp'] for r in rows], [3000, 3599, 3600, 4199, 4200, 4799])
                self.assertEqual(json.loads((tmp / 'atlas-5051.json').read_bytes()), rows)
                self.assertEqual(len(list(tmp.glob('*-part*.json'))), 3)

    def test_failed_or_empty_chunks_and_permanent_errors_abort(self):
        with tempfile.TemporaryDirectory() as folder:
            tmp = Path(folder)
            fail = subprocess.CalledProcessError(18, 'curl')
            good = [dict(timestamp=3000, msm_id=5151, af=4, type='traceroute')]
            (tmp / 'atlas-5151-part0.json').write_bytes(b'[{}]')
            (tmp / 'atlas-5151-part1.json').write_bytes(b'[]')
            for error in (fail, [], good):
                with patch.object(atlas, 'fetch_window', side_effect=[fail, good, error]):
                    with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                        atlas.records(tmp, 5151, 4800)
                self.assertFalse((tmp / 'atlas-5151.json').exists())
            with patch.object(atlas, 'fetch_window', side_effect=subprocess.CalledProcessError(22, 'curl')) as get:
                with self.assertRaises(subprocess.CalledProcessError):
                    atlas.records(tmp, 5151, 4800)
                get.assert_called_once()

    def test_hop_requires_repeated_fresh_exact_replies(self):
        replies = [{'from': '1.2.3.4', 'rtt': n} for n in [1, 3, 2, -1, float('nan')]]
        replies.extend([{'from': '1.2.3.5', 'rtt': 3}, {'from': '1.2.3.5', 'rtt': 1, 'late': 1}])
        row = {'prb_id': 1, 'af': 4, 'msm_id': 5051, 'type': 'traceroute', 'timestamp': 10000,
               'result': [{'result': replies}]}
        def parse(**kw):
            return list(atlas.replies({**row, **kw}, {1: sample().site}, 10100, 5051))
        self.assertEqual(parse(), [('1.2.3.4', sample())])
        for kw in ({'prb_id': 2}, {'af': 6}, {'msm_id': 1}, {'timestamp': 10200},
                   {'timestamp': -90000}, {'result': [{'result': [{'x': '*'}]}]}):
            self.assertEqual(parse(**kw), [])

    def test_independent_sites_required_and_anycast_veto(self):
        self.assertEqual(m.constraints(FAR), 'outside')
        self.assertEqual(m.constraints(INLAND), 'mainland')
        self.assertEqual(m.constraints([]), 'unseen')
        for xs in ([sample()], [sample(), sample(probe=2, lon=11)],
                   [sample(), sample(asn=55, lon=11)], [sample(), sample(asn=55, probe=2)]):
            self.assertFalse(atlas.independent(xs))
            self.assertNotEqual(m.constraints(xs), 'outside')
        self.assertEqual(m.constraints(FAR + INLAND), 'conflict')
        self.assertEqual(m.constraints([sample()]*129), 'crowded')

    def test_strong_evidence_needs_three_networks_and_locations(self):
        self.assertEqual(m.constraints(FAR + [sample(asn=16, probe=8, lon=12)]), 'outside_3')
        self.assertEqual(m.constraints(FAR + [sample(asn=44, probe=8, lon=12)]), 'outside')
        self.assertEqual(m.constraints(FAR + [sample(asn=16, probe=8, lon=11)]), 'outside')
        self.assertEqual(m.constraints(FAR + [sample(asn=16, probe=8, lon=12, ms=25)]), 'outside')
        self.assertEqual(m.constraints(FAR + [sample(asn=16, probe=8, lon=-100)]), 'conflict')

    def test_guard_band_and_slow_replies(self):
        self.assertEqual(atlas.side(sample(22.3, 114.1, 'HK', ms=0.3)), 'uncertain')
        self.assertEqual(atlas.side(sample(22.5, 114.1, 'CN', ms=0.5)), 'uncertain')
        self.assertEqual(atlas.side(sample(35.6, 139.6, 'JP', ms=1)), 'outside')
        self.assertEqual(atlas.side(sample(50, 10, 'DE', ms=180)), 'uncertain')
        self.assertEqual(atlas.side(sample(35, 105, 'JP', ms=1)), 'uncertain')

    def test_short_rows_unknowns_special_regions_and_ipv6(self):
        with tempfile.TemporaryDirectory() as t:
            path = Path(t) / 'feed'
            path.write_text('# note\n1.1.1.0/24,US\n1.1.2.0/24,CN\n1.1.3.0/24,CN,CN-HK,,\n'
                            '1.1.4.0/24,CN,CN-TW,,\n1.1.5.0/24,CN,CN-MO,,\n'
                            '1.1.6.0/24,CN,CN-HB,,\n2400:3200::/32,CN,CN-HB,,\n')
            self.assertEqual([cc for _, cc in cloud.geofeed(path, 5)], ['US','?','HK','TW','MO','CN'])
            with self.assertRaises(ValueError):
                list(cloud.geofeed(path, 6))
            path.write_text('0.0.0.0/0,CN,CN-HB\n')
            with self.assertRaises(ValueError):
                list(cloud.geofeed(path, 1))

    def test_history_expires_and_checks_identity_hash_and_fresh_results(self):
        from collections import defaultdict
        with tempfile.TemporaryDirectory() as t:
            path = Path(t)
            data = path / 'observations.tsv'
            data.write_text(m.EVIDENCE + '\n1.2.3.4\t5051\t1\t42\tDE\t10000\t2\toutside\n')
            (path / 'stats.json').write_text(json.dumps({'sha256': {data.name: digest(data)}}))
            seen = defaultdict(dict)
            places = {1: sample().site}
            self.assertEqual(atlas.history(path, places, 11000, seen), 1)
            self.assertEqual(seen['1.2.3.4'][1], sample())
            seen['1.2.3.4'][1] = sample(ms=200)
            self.assertEqual(atlas.history(path, places, 12000, seen), 0)
            self.assertEqual(seen['1.2.3.4'][1].ms, 200)
            seen.clear()
            self.assertEqual(atlas.history(path, places, 10001 + atlas.MAX_AGE, seen), 0)
            self.assertEqual(atlas.history(path, {1: sample(asn=50).site}, 11000, seen), 0)
            data.write_text(data.read_text().replace('1.2.3.4', '1.2.3.5'))
            with self.assertRaisesRegex(ValueError, 'SHA-256'):
                atlas.history(path, places, 12000, seen)

    def test_ris_density_is_independent_of_geolocation(self):
        with tempfile.TemporaryDirectory() as t, patch('scripts.build_reviewed.guard_counts'):
            path = Path(t) / 'table.gz'
            with gzip.open(path, 'wt') as f:
                f.write('1 0.0.0.0/0 600\n2 1.2.0.0/24 99\n3 1.2.0.64/26 100\n% End of dump\n')
            lo = int(ip.IPv4Address('1.2.0.0'))
            scope = [(lo, lo+511)]
            self.assertEqual(m.visible(path, scope), [(lo, lo+255)])
            self.assertEqual(m.visible(path, scope, min_peers=100), [(lo+64, lo+127)])

    def test_azure_region_only(self):
        with tempfile.TemporaryDirectory() as t:
            path = Path(t) / 'azure.json'
            groups = [{'name': 'AzureCloud.' + r, 'properties': {'region': r,
                       'addressPrefixes': ['1.2.%s.0/24' % i]}}
                      for i, r in enumerate(['chinaeast', 'chinanorth', 'eastasia', ''])]
            path.write_text(json.dumps({'cloud': 'China', 'values': groups}))
            self.assertEqual([str(n) for n, _ in cloud.azure(path)], ['1.2.0.0/24', '1.2.1.0/24'])


class DecisionTests(unittest.TestCase):
    def test_cloud_votes_and_vetoes(self):
        cn = ('CN', 'US', 'CN', 'CN', '?')
        hk = ('HK', 'US', 'HK', 'CN', 'CN')
        cloud_cn, cloud_hk = [('a', 'CN')], [('b', 'HK')]
        self.assertEqual(m.choose(True, cloud_hk, hk, 'unseen', True)[0], 'remove')
        self.assertEqual(m.choose(False, cloud_cn, cn, 'unseen', True)[0], 'add')
        for signal in ('conflict', 'crowded', 'near_cn', 'mainland'):
            self.assertEqual(m.choose(True, cloud_hk, hk, signal, True)[0], 'keep')
        for providers in (cloud_cn + cloud_hk, [('a', '?')], cloud_cn):
            self.assertEqual(m.choose(True, providers, hk, 'outside', True)[0], 'keep')
        self.assertEqual(m.choose(False, [], cn, 'unseen', True)[0], 'defer')
        for signal in ('outside', 'near_outside', 'conflict'):
            self.assertEqual(m.choose(False, cloud_cn, cn, signal, True)[0], 'defer')
        self.assertEqual(m.choose(False, cloud_cn, cn, 'mainland', False)[0], 'defer')
        self.assertEqual(m.choose(True, [], hk, 'unseen', True)[0], 'keep')
        self.assertEqual(m.choose(True, [], ('?',)*5, 'outside', True)[0], 'keep')
        self.assertEqual(m.choose(False, [], ('CN',)*5, 'compatible', True, True)[0], 'add')
        self.assertEqual(m.choose(False, [], ('CN',)*5, 'compatible', True, False)[0], 'defer')

    def test_unanimity_and_three_site_checks(self):
        cn = ('CN',)*5
        mixed = ('CN',)*4 + ('JP',)
        for reg, broad, signal, vendors, votes in (
            (False, True, 'unseen', [], cn), (True, False, 'unseen', [], cn),
            (True, True, 'outside_3', [], cn), (True, True, 'near_outside', [], cn),
            (True, True, 'unseen', [('a','HK')], cn), (True, True, 'unseen', [], mixed)):
            self.assertEqual(m.choose(False, vendors, votes, signal, True, reg, broad)[0], 'defer')
        self.assertEqual(m.choose(False, [], cn, 'unseen', True, True, True)[0], 'add')
        self.assertEqual(m.choose(True, [], mixed, 'outside_3', True)[0], 'remove')
        self.assertEqual(m.choose(True, [], cn, 'outside_3', True)[0], 'keep')
        self.assertEqual(m.choose(True, [], mixed, 'outside', True)[0], 'keep')
        self.assertEqual(m.choose(True, [('hw','CN')], mixed, 'outside_3', True)[0], 'keep')

    def test_split_registration_route_boundaries(self):
        scope = [(20, 25)]
        sources = [Locations([(4, 20, 25, 'CN')], scope)]*5
        _, adds, *_ = m.assess(scope, [], scope, scope, {}, {}, sources, [(21, 23)])
        self.assertEqual(adds, [(21, 23)])

    def test_measurements_and_partial_provider_overlap(self):
        base, scope = [(10, 19)], [(10, 29)]
        providers = {('aws', 'HK'): [(10, 14)], ('hw', 'CN'): [(13, 15), (23, 29)]}
        samples = {17: FAR, 21: INLAND, 24: FAR, 26: FAR + INLAND}
        dbs = [Locations([(4, 10, 19, a), (4, 20, 29, b)], scope)
               for a, b in zip(('HK', 'JP', 'HK', 'CN', 'CN'), ('CN', 'HK', 'CN', 'CN', 'HK'))]
        removed, added, counts, audit, evidence = m.assess(
            scope, base, [], [(10, 27)], providers, samples, dbs)
        self.assertEqual(removed, [(10, 12), (17, 17)])
        self.assertEqual(added, [(21, 21), (23, 23), (25, 25), (27, 27)])
        self.assertEqual(counts['multisite'], 4)
        self.assertEqual(counts['observed'], 4)
        self.assertEqual(len(evidence), 11)
        self.assertEqual(sum(int(x.split('\t')[1]) for x in audit[1:]), 20)

    def test_candidate_ranges_exact(self):
        base = [(100, 5099)]
        claims = {('us', 'US'): [(90, 103)], ('cn', 'CN'): [(5099, 5102)]}
        self.assertEqual(m.candidates(base, [(107, 108)], [], claims, {200: FAR, 5200: INLAND}),
                         [(100, 103), (107, 108), (200, 200), (5100, 5102), (5200, 5200)])
        with self.assertRaises(ValueError):
            m.candidates(base, [(101, 200)], [], claims, {})


class PublicationTests(unittest.TestCase):
    def test_reapply_revert_and_validate_inputs(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            src, dst = root / 'reviewed', root / 'measured'
            src.mkdir()
            (src / 'ipv4.txt').write_text('1.2.0.0/16\n')
            (src / 'ipv6.txt').write_text('2400:3200::/32\n')
            (src / 'audit.tsv').write_text('cidr\taddresses\tdecision\n1.2.3.0/30\t4\tkeep\n1.3.3.0/30\t4\tdefer\n')
            stats = {'sha256': {p.name: digest(p) for p in src.iterdir()},
                     'ipv4': {'addresses': 65536, 'kept': 4, 'removed': 0, 'added': 0, 'deferred': 4},
                     'ipv6': {'addresses': str(1 << 96), 'cidrs': 1}}
            (src / 'stats.json').write_text(json.dumps(stats))
            (root / 'apnic/CN').mkdir(parents=True)
            (root / 'apnic/CN/ipv4.txt').write_text('1.3.3.0/24\n')
            for key in ['ipinfo.mmdb','r2.txt','country.mmdb','dbip.csv.gz','iplocate.zip',
                        'ris4.gz','aws.csv','hw.csv','zen.csv','cf.json',*cloud.FEEDS,
                        'azure.json','probes.bz2','atlas-5051.json','atlas-5151.json']:
                (root / key).write_bytes(b'x')
            lo, new = [int(ip.IPv4Address(x)) for x in ('1.2.3.0', '1.3.3.0')]
            spans = [(lo, lo+3), (new, new+3)]
            dbs = [Locations([(4, lo, lo+3, 'US'), (4, new, new+3, 'CN')], spans)]*5
            samples = {lo+1: FAR, new+1: INLAND}
            def build():
                with patch.object(precise, 'guard_counts'), patch.object(cloud, 'claims', return_value={}), \
                        patch.object(m, 'visible', side_effect=[[], spans]), patch.object(m, 'locations', return_value=dbs):
                    return m.build(root, root, None, None, samples, {}, '2026-12-07')
            s = build()
            self.assertEqual((dst / 'removed.txt').read_text(), '1.2.3.1/32\n')
            self.assertEqual((dst / 'added.txt').read_text(), '1.3.3.1/32\n')
            self.assertEqual((dst / 'ipv6.txt').read_bytes(), (src / 'ipv6.txt').read_bytes())
            self.assertEqual(s, build())
            samples.clear()
            self.assertEqual(build()['ipv4']['addresses'], 65536)
            self.assertEqual((dst / 'ipv4.txt').read_bytes(), (src / 'ipv4.txt').read_bytes())
            before = {p.name: digest(p) for p in dst.iterdir()}
            path = src / 'audit.tsv'
            path.write_text(path.read_text().replace('1.2.3.0', '1.2.3.4'))
            with self.assertRaisesRegex(ValueError, 'SHA-256'):
                build()
            self.assertEqual(before, {p.name: digest(p) for p in dst.iterdir()})
