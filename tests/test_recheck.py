import csv
import gzip
import ipaddress as ip
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from scripts import recheck as r, atlas, build_measured as m
from scripts.build_enhanced import size

BASE = int(ip.IPv4Address('1.2.3.0'))
RANGES = [(BASE+2, BASE+3), (BASE+12, BASE+15)]
NOW = datetime(2026, 12, 15, 3, tzinfo=timezone.utc)


class Followup(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_exact_cohort_and_equal_size_substitution(self):
        self.assertEqual(size(r.scope(r.targets())), 47232)
        t = self.root / 'bad.tsv'
        t.write_bytes(r.TARGETS.read_bytes().replace(b'5.10.140.', b'5.10.141.'))
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            r.targets(t)
        self.assertEqual(m.candidates([(0, 4999)], [], [], {}, {}, priority=[(100, 101)]),
                         [(100, 101)])
        with self.assertRaises(ValueError):
            m.candidates([(0, 4999)], [], [], {}, {}, priority=[(100, 150)])

    def feed(self):
        p = self.root / 'geofeed.csv.gz'
        fields = ['prefix','country','region','url','rir','inetnum','flags','fetched_at',
                  'bgp_valid','signed','signature_valid']
        row = dict(prefix='1.2.3.0/24', country='CN', region='CN-HA', rir='APNIC',
                   inetnum='1.2.0.0/16', url='https://example.com/location',
                   fetched_at=NOW.isoformat(), signed='false')
        with gzip.open(p, 'wt') as f:
            w = csv.DictWriter(f, fields)
            w.writeheader()
            for changes in ({}, {'prefix':'1.2.3.2/32', 'country':'HK', 'region':''},
                            {'prefix':'1.2.3.12/32','flags':'overlap_conflict'},
                            {'prefix':'2.3.4.0/24'}, {'prefix':'2001:db8::/32'}):
                w.writerow({**row, **changes})
        meta = dict(generated_at=NOW.isoformat(),schema_version=1, stats={'valid_rows':5},
                    files={p.name:{'bytes':p.stat().st_size, 'sha256':r.digest(p)}})
        (self.root/'manifest.json').write_text(json.dumps(meta))
        return p, row

    @patch.object(r, 'download')
    @patch.object(r, 'guard_counts')
    def test_clipping_flags_staleness_hash(self, guard, fetch):
        p, row = self.feed()
        claims, _ = r.feeds(self.root, RANGES, NOW)
        self.assertEqual(claims, {('rir','CN'):RANGES, ('rir','HK'):[(BASE+2, BASE+2)],
                                 ('rir','?'):[(BASE+12,BASE+12)]})
        for change in ({'url':'http://example.com'}, {'region':''},
                       {'signed':'true','signature_valid':'false'},
                       {'inetnum':'1.2.4.0/24'}, {'fetched_at':'2026-01-01T00:00:00Z'},
                       {'country':'HK','region':'CN-HA'}):
            self.assertEqual(r.claim({**row, 'flags':'', 'signature_valid':'', 'bgp_valid':'', **change},
                                     ip.IPv4Network(row['prefix']), NOW), '?')
        with self.assertRaises(ValueError):
            r.feeds(self.root, RANGES, NOW.replace(day=20))
        p.write_bytes(b'x'*p.stat().st_size)
        with self.assertRaisesRegex(ValueError,'SHA-256'):
            r.feeds(self.root, RANGES, NOW)

    def test_no_change_on_uncertain_or_insufficient_evidence(self):
        cn=[('rir','CN')]
        hk=[('rir','HK')]
        four=('CN','CN','CN','CN','US')
        three=('CN','CN','CN','HK','HK')
        overseas=('HK','US','HK','CN','CN')
        self.assertEqual(m.choose(False,cn,four,'unseen',True,True,True)[0],'add')
        self.assertEqual(m.choose(True,hk,overseas,'unseen',True)[0],'remove')
        for votes, reg, wide, providers, signal in (
                (four,True,False,cn,'unseen'), (four,False,True,cn,'unseen'),
                (three,True,True,cn,'unseen'), (four,True,True,cn+hk,'unseen'),
                (four,True,True,cn,'outside'), (four,True,True,[],'unseen')):
            self.assertEqual(m.choose(False,providers,votes,signal,True,reg,wide)[0],'defer')
        for providers in (hk+cn, hk+[('old','?')], [], [('rir','DE')]):
            self.assertEqual(m.choose(True,providers,overseas,'unseen',True)[0],'keep')

    def test_two_windows_cannot_duplicate_a_site_or_spill_to_neighbors(self):
        now=100000
        sites={1:atlas.Site(11,50,10,'DE'),2:atlas.Site(12,50,11,'DE')}
        def records(tmp, msm, end):
            earlier=tmp.name=='earlier'
            return [dict(prb_id=i,msm_id=msm,af=4,type='traceroute',timestamp=end-20,
                         result=[dict(result=[{'from':addr,'rtt':2 if earlier else 6}]*2)])
                    for i in ([1,2] if earlier else [1])
                    for addr in (['1.2.3.2','1.2.3.4'] if earlier else ['1.2.3.2'])]
        with patch.object(atlas,'records',side_effect=records), patch.object(atlas,'guard_counts'), \
                patch.object(atlas,'probes',return_value=('2026-12-14',sites)):
            got,meta=atlas.collect(self.root,now,priority=RANGES)
        self.assertEqual(list(got),[BASE+2])
        self.assertEqual({s.probe:s.ms for s in got[BASE+2]}, {1:6,2:2})
        self.assertEqual(meta['priority_supplemental_samples'],1)
        self.assertEqual(meta['window_utc'][0]-meta['priority_window_utc'][0],21600)

    def test_ledger_cannot_hide_gaps_duplicates_or_wrong_membership(self):
        groups={'gap':RANGES}
        asn=self.root/'asn.tsv.gz'
        with gzip.open(asn,'wt') as f:
            f.write('1.2.3.0\t1.2.3.13\t5000\tHK\ttext\n1.2.3.14\t1.2.3.20\t9000\tJP\torg\n')
        origins=r.asn_index(asn,RANGES)
        self.assertEqual(len(origins),6)
        self.assertEqual(origins[BASE+14],('9000','JP'))
        (self.root / 'ipv4.txt').write_text('1.2.3.0/29\n')
        a='1.2.3.0/29\t8\tadd\tprovider_mainland\t4\t1\trir=CN\tunseen\t0\t1\t1\n'
        b='1.2.3.8/29\t8\tdefer\tno_route\t4\t1\t-\tunseen\t0\t0\t0\n'
        for data in (a,a+b+a,a+b.replace('defer','add')):
            (self.root/'audit.tsv').write_text(m.AUDIT+'\n'+data)
            with self.assertRaises(ValueError):
                r.report(self.root,groups,origins)
        (self.root/'audit.tsv').write_text(m.AUDIT+'\n'+a+b)
        result=r.report(self.root,groups,origins)
        self.assertEqual(result['gap'],dict(total=6,included=2,excluded=4,geofeed=2,observed=0))
        lines=(self.root/'recheck.tsv').read_text().splitlines()
        self.assertEqual([line.split('\t')[0] for line in lines[1:]],
                         ['1.2.3.2/31','1.2.3.12/31','1.2.3.14/31'])
        self.assertTrue(all(len(row.split('\t'))==len(r.HEADER) for row in lines))
