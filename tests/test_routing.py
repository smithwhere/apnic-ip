import gzip
import ipaddress as ip
import random
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import subprocess

from scripts import build_routing as rules


class RoutingTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.file = Path(directory.name) / "sample"

    def test_bgp_required_registration_or_geolocation_sufficient(self):
        bgp = [(10, 29), (32, 45)]
        registry = [(7, 17), (40, 52), (60, 62)]
        geo = [(15, 20), (28, 37), (60, 62)]
        self.assertEqual(rules.select(bgp, registry, geo),
                         [(10, 20), (28, 29), (32, 37), (40, 45)])

    def test_partial_overlaps_and_roundtrip(self):
        rng = random.Random(42)
        def sample():
            return [tuple(sorted(rng.sample(range(256), 2))) for _ in range(3)]
        def values(spans):
            return {x for low, high in spans for x in range(low, high + 1)}
        for _ in range(80):
            bgp, apnic, geo = sample(), sample(), sample()
            result = rules.select(bgp, apnic, geo)
            expected = values(bgp) & (values(apnic) | values(geo))
            self.assertEqual(values(result), expected)
            for version in (4, 6):
                networks = list(map(ip.ip_network, rules.cidrs(result, version)))
                self.assertTrue(all(n.version == version for n in networks))
                self.assertEqual(sum(n.num_addresses for n in networks), len(expected))
                self.assertEqual({int(i) for n in networks for i in n}, expected)

    def test_geo_separates_families_and_ignores_other_regions(self):
        with gzip.open(self.file, "wt") as f:
            f.write("1.0.0.0,1.0.0.255,AU\n1.0.1.0,1.0.1.255,CN\n"
                    "2400:3200::,2400:3200::ffff,CN\n2.0.0.0,2.0.0.255,HK\n")
        geo = rules.read_geo(self.file)
        self.assertEqual(rules.cidrs(geo[4], 4), ["1.0.1.0/24"])
        self.assertEqual(rules.cidrs(geo[6], 6), ["2400:3200::/112"])

    def test_no_default_route_wrong_family_or_private_network(self):
        for value in ["0.0.0.0/0", "::/0", "10.0.0.0/8", "2400:3200::/32", "1.2.3.4/15"]:
            self.file.write_text(value)
            with self.assertRaises(ValueError):
                rules.read_networks(self.file, 4)

    def test_ip_only_build_needs_no_domain_source(self):
        root = self.file.parent
        cn = root / 'apnic/CN'
        cn.mkdir(parents=True)
        v4, v6 = '1.0.1.0/24', '2400:3200::/32'
        (cn / 'ipv4.txt').write_text(v4 + '\n')
        (cn / 'ipv6.txt').write_text(v6 + '\n')
        (root / 'bgp.txt').write_text(v4 + '\n' + v6 + '\n')
        with gzip.open(root / 'geo.csv.gz', 'wt') as f:
            f.write('1.0.1.0,1.0.1.255,CN\n2400:3200::,2400:3200::ffff,CN\n')
        with patch.object(rules, 'guard_counts'):
            stats = rules.build(root, root, '2026-12')
        self.assertEqual((root / 'rules/CN.list').read_bytes(),
                         b'IP-CIDR,1.0.1.0/24\nIP-CIDR6,2400:3200::/32\n')
        self.assertEqual(stats['total_rules'], 2)
        self.assertEqual(set(stats['sha256']), {'ipv4.txt', 'ipv6.txt', 'CN.list'})
        self.assertNotIn('domain_suffixes', stats)
        self.assertFalse((root / 'rules/domains.txt').exists())

    def test_corruption_or_sharp_drop_stops_build(self):
        self.file.write_bytes(b"not a gzip file")
        with self.assertRaises(gzip.BadGzipFile):
            rules.read_geo(self.file)
        with self.assertRaises(ValueError):
            rules.guard_counts("test", 100, 101)
        with self.assertRaises(ValueError):
            rules.guard_counts("test", 699, 500, 1000)
        rules.guard_counts("test", 700, 500, 1000)

    def test_geo_month_rollover(self):
        from datetime import datetime as instant
        with (patch.object(rules, "datetime") as clock,
              patch.object(rules, "download") as fetch,
              patch("builtins.print")):
            clock.now.return_value = instant(2027, 1, 1)
            fetch.side_effect = [subprocess.CalledProcessError(22, "curl"), None]
            self.assertEqual(rules.get_geo(self.file), "2026-12")
            self.assertIn("2027-01.csv.gz", fetch.call_args_list[0].args[0])
            self.assertIn("2026-12.csv.gz", fetch.call_args_list[1].args[0])


if __name__ == "__main__":
    unittest.main()
