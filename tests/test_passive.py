import csv
import gzip
import ipaddress as ip
import tempfile
import unittest
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from experiment import passive as p
from scripts import atlas, build_measured as m, recheck

NOW = 1797498000
SITE = atlas.Site(100, 34, 110, 'CN')
KEY = "81.173.23.21"
ADDRESS = int(ip.IPv4Address(KEY))


def sample(probe, ago, ms=50.0, site=SITE):
    return atlas.Sample(site, probe, 5051, NOW-ago, ms)


class PassiveTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.tmp = Path(d.name)

    def test_once_per_beijing_day_bounded(self):
        for day in p.DAYS:
            p.pending(day, [], day)
            with self.assertRaises(ValueError):
                p.pending(day, [day], day)
        for day in ('2026-12-16', '2026-12-24', 'main', '../'):
            with self.assertRaises(ValueError):
                p.pending(day, [], day)
        with self.assertRaises(ValueError):
            p.pending(p.DAYS[0], [], p.DAYS[-1])
        self.assertEqual(len(p.DAYS), 7)

    def test_window_selection_and_isolation(self):
        meta = {'window_utc': [NOW-1800, NOW], 'priority_window_utc': [NOW-23400, NOW-21600]}
        baseline = {ADDRESS: [sample(1, 250), sample(2, 21900), sample(9, 90000)],
                    ADDRESS+1: [sample(4, 50000)]}
        def history(previous, places, now, seen):
            seen[KEY].update({1: sample(1, 86000), 5: sample(5, 90000)})
        def extra(folder, now, end, places, focus):
            hours = (now-end)//3600
            return {KEY: {q: sample(q, hours*3600+1, 1.) for q in (1, 2, 3)}}, {}
        with patch.object(atlas, 'history', side_effect=history), \
                patch.object(p, 'extra_window', side_effect=extra) as get:
            result, extra_stats = p.extend(self.tmp, None, NOW, {}, {KEY}, baseline, meta)
        self.assertEqual([c.args[2] for c in get.call_args_list], [NOW-43200, NOW-64800])
        self.assertEqual({s.probe: NOW-s.ts for s in result[ADDRESS]},
                         {1: 250, 2: 21900, 3: 43201, 5: 90000})
        self.assertEqual(result[ADDRESS+1], baseline[ADDRESS+1])
        self.assertEqual(len(baseline[ADDRESS]), 3)
        self.assertFalse(atlas.independent(result[ADDRESS]))
        self.assertEqual(extra_stats['18']['newly_seen'], 0)

    def test_same_hop_second_rtt_and_bounds(self):
        def row(msm, ts):
            return dict(prb_id=1, msm_id=msm, timestamp=ts, af=4, type='traceroute',
                        result=[{'result': [{'from': KEY, 'rtt': t} for t in (6, 2, 3)]},
                                {'result': [{'from': '81.173.23.22', 'rtt': 1}]}])
        def fetch(folder, msm, end):
            return [row(msm, t) for t in [end-1801, end-1800, end]]
        with patch.object(atlas, 'records', side_effect=fetch), patch.object(p, 'guard_counts'):
            found, stats = p.extra_window(self.tmp/'new', NOW, NOW-43200, {1:SITE},
                                         {KEY, '81.173.23.22'})
        self.assertEqual(stats['valid_hops'], {5051: 1, 5151: 1})
        self.assertEqual(set(found), {KEY})
        self.assertEqual(found[KEY][1].ms, 3)
        self.assertEqual(found[KEY][1].ts, NOW-45000)
        with patch.object(atlas, 'records', return_value=[]), self.assertRaises(ValueError):
            p.extra_window(self.tmp/'empty', NOW, NOW-43200, {1:SITE}, {KEY})

    def test_revalidate_expired_and_wrong_network(self):
        s = sample(5, atlas.MAX_AGE + 1)
        row = dict(ip=KEY, probe=5, unix_time=s.ts, asn=SITE.asn, probe_cc=SITE.cc,
                   measurement=5051, rtt_ms=50.0, constraint=atlas.side(s))
        for change, expected in (({}, 0), ({'unix_time': NOW-100, 'asn':101}, 0),
                                 ({'unix_time': NOW-atlas.MAX_AGE}, 1)):
            with patch.object(atlas, 'history_rows', return_value=[{**row, **change}]):
                self.assertEqual(atlas.history(self.tmp, {5:SITE}, NOW, defaultdict(dict)), expected)

    def test_feed_status_is_diagnostic_only(self):
        now = datetime.fromtimestamp(NOW, timezone.utc)
        row = dict(prefix=KEY+'/32', country='CN', region='CN-SH', rir='APNIC',
                   url='https://example.org/feed', inetnum='81.173.23.0/24', flags='',
                   fetched_at=now.isoformat(), signed='false', signature_valid='', bgp_valid='true')
        for change, expected in [({'fetched_at':'2026-01-01T00:00:00Z'}, 'stale'),
                                 ({'flags':'overlap_conflict'}, 'rejected'), ({'region':''}, 'unknown')]:
            with gzip.open(self.tmp/'geofeed.csv.gz','wt') as stream:
                w = csv.DictWriter(stream, fieldnames=list(row))
                w.writeheader()
                w.writerow({**row, **change})
            flags = p.feed_diagnostics(self.tmp, [(ADDRESS, ADDRESS+1)], now)
            self.assertEqual(set(flags), {ADDRESS})
            self.assertEqual(p.provider_status('rir=?', flags[ADDRESS]), expected)
        self.assertEqual(p.provider_status('-', ()), 'missing')
        self.assertEqual(p.provider_status('rir=CN,aws=HK', ()), 'provider_conflict')
        self.assertEqual(p.provider_status('rir=CN', ()), 'valid_provider')
        votes = ['CN']*4 + ['HK']
        self.assertEqual(m.choose(False, [], votes, 'unseen', True, True, True)[0], 'defer')
        self.assertEqual(m.choose(False, [('rir','CN')], votes, 'unseen', True, True, False)[0], 'defer')
        self.assertEqual(m.choose(False, [('rir','CN')], votes, 'near_outside', True, True, True)[0], 'defer')

    def replay(self, folder):
        samples = defaultdict(list)
        for row in atlas.ledger(folder):
            a = int(ip.IPv4Address(row['ip']))
            if a in p.ORIGINAL:
                samples[a].append(sample(int(row['probe']), 5000))
        asns, nets, sites = defaultdict(Counter), defaultdict(Counter), []
        counts = p.describe(folder, folder, samples, {}, NOW, 'base', asns, nets, sites)
        self.assertEqual(len(nets), 122)
        self.assertEqual(sum(x['addresses'] for x in asns.values()), 47232)
        expected = p.read_json(folder / 'stats.json')['priority']['cohorts']
        self.assertEqual(len(sites), sum(v['observed'] for v in expected.values()))
        for g in p.GROUPS:
            self.assertEqual(counts[g]['observed'], expected[g]['observed'])
            self.assertEqual(counts[g]['pairs'], sum(v['pairs'] for (_, k, *_), v in asns.items() if k == g))
        return counts

    def test_first_day_snapshot(self):
        # Historical counts are fixed only for this archived baseline.
        source = p.OUT / p.DAYS[0]
        for name in (*p.LEDGER, 'recheck.tsv'):
            (self.tmp / name).write_bytes((source / ('base-' + name)).read_bytes())
        counts = self.replay(self.tmp)
        self.assertEqual([counts[g]['observed'] for g in p.GROUPS], [7, 7, 7])
        self.assertEqual(counts['gap']['cn100'], 35808)
        self.assertEqual(counts['suspect']['missing'], 4249)
        self.assertEqual(counts['hop']['changes'], 5)

    def test_replay_published_priority_and_totals(self):
        counts = self.replay(p.ROOT / 'measured')
        trials = [dict(day=day, base=counts, trial=counts) for day in p.DAYS]
        self.assertIn('未收齐', p.summary(trials[:2], p.DAYS[2]))
        self.assertIn('未达到', p.summary(trials, p.DAYS[-1]))
