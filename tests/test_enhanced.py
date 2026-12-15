import gzip
import hashlib
import ipaddress as ip
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import build_enhanced as rules


def spans(*networks):
    ns = [ip.ip_network(n) for n in networks]
    return [(int(n.network_address), int(n.broadcast_address)) for n in ns]


class EnhancedTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)

    def test_join_adjacent_and_preserve_holes(self):
        base = spans("1.2.3.0/26", "1.2.3.192/26")
        sources = {"a": spans("1.2.3.0/25"), "b": spans("1.2.3.64/26", "1.2.3.128/28")}
        result, stats = rules.combine(4, base, sources)
        self.assertEqual(result, ["1.2.3.0/25", "1.2.3.128/28", "1.2.3.192/26"])
        self.assertEqual(stats["added_addresses"], 80)
        self.assertEqual(stats["sources"]["a"]["added_addresses"], 64)
        self.assertEqual(stats["sources"]["b"]["added_addresses"], 16)

    def test_ipv6_is_lossless(self):
        result, _ = rules.combine(6, spans("2400:3200::/33"), {
            "v6": spans("2400:3200:8000::/33", "2400:3200::/64", "2400:3202::2/128")})
        self.assertEqual(result, ["2400:3200::/32", "2400:3202::2/128"])

    def test_unconfirmed_asn_is_not_enough(self):
        self.assertEqual(rules.corroborate([(100, 300)], [(70, 130)], [(210, 315)]),
                         [(100, 130), (210, 300)])
        self.assertEqual(rules.corroborate([], [(1, 100)], [(1, 100)]), [])

    def test_asn_zero_and_foreign_country_removed(self):
        f = self.folder / "asn.gz"
        with gzip.open(f, "wt") as w:
            w.write("1.2.3.0\t1.2.3.255\t0\tCN\tUnrouted\n"
                    "1.2.4.0\t1.2.4.255\t1234\tHK\tOther\n"
                    "1.2.5.0\t1.2.5.255\t1235\tCN\tNetwork\n"
                    "2400:3200::\t2400:3200::ffff\t1235\tCN\tNetwork\n")
        self.assertEqual(rules.read_asn(f), {4: spans("1.2.5.0/24"), 6: spans("2400:3200::/112")})

    def test_misaka_header_and_truncation(self):
        f = self.folder / "routes"
        f.write_text("# Found 10 routes matching, aggregated to 1.\n1.2.3.0/24\n")
        self.assertEqual(rules.read_misaka(f), spans("1.2.3.0/24"))
        f.write_text("# Found 10 routes matching, aggregated to 2.\n1.2.3.0/24\n")
        with self.assertRaises(ValueError):
            rules.read_misaka(f)

    def test_ipv6_checksum(self):
        f = self.folder / "cn6.txt"
        checksum = self.folder / "hash"
        f.write_text("2400:3200::/32\n")
        checksum.write_text(hashlib.sha256(f.read_bytes()).hexdigest() + "  cn6.txt")
        self.assertEqual(rules.read_cn6(f, checksum), spans("2400:3200::/32"))
        f.write_text("2400:3201::/32\n")
        with self.assertRaises(ValueError):
            rules.read_cn6(f, checksum)

    def test_prohibited_range_between_public_endpoints(self):
        from scripts.build_routing import read_networks, public_network
        for prefix in ('100.0.0.0/8', '2000::/12', '198.16.0.0/13', '3ffe::/15'):
            with self.subTest(prefix=prefix):
                p = self.folder / 'networks'
                p.write_text(prefix + '\n')
                with self.assertRaises(ValueError):
                    read_networks(p)
                with self.assertRaises(ValueError):
                    rules.combine(ip.ip_network(prefix).version, spans(prefix), {})
        for prefix in ('100.63.255.255/32', '100.128.0.0/31', '192.0.0.9/32', '2001:3::/32'):
            self.assertTrue(public_network(ip.ip_network(prefix)))
        self.assertFalse(public_network(ip.ip_network('192.0.0.8/30')))

    def test_reject_private_default_and_anomalous_expansion(self):
        for prefix in ("0.0.0.0/0", "10.0.0.0/8", "224.0.0.0/4"):
            with self.assertRaises(ValueError):
                rules.combine(4, spans("1.2.3.0/24"), {"bad": spans(prefix)})
        with self.assertRaises(ValueError):
            rules.combine(6, spans("2400:3200::/32"), {"bad": spans("::/0")})
        old = self.folder / "old"
        with self.assertRaises(ValueError):
            rules.check_scale(4, ["1.2.0.0/16"], spans("1.2.3.0/24"), old)
        old.write_text("1.2.0.0/16\n")
        with self.assertRaises(ValueError):
            rules.check_scale(4, ["1.2.3.0/24"], spans("1.2.3.0/24"), old)

    def test_only_ip_outputs_preserve_both_original_lists(self):
        root = self.folder
        for folder in (root / "rules", root / "apnic" / "CN"):
            folder.mkdir(parents=True)
            (folder / "ipv4.txt").write_text("1.1.8.0/24\n")
            (folder / "ipv6.txt").write_text("2400:3200::/32\n")
        (root / "china46.txt").write_text("1.1.8.0/24\n2400:3200::/32\n")
        (root / "chnroutes.txt").write_text("# aggregated to 1.\n1.1.9.0/28\n")
        (root / "cn6.txt").write_text("2400:3201::/36\n")
        (root / "cn6.txt.sha256sum").write_text(hashlib.sha256((root / "cn6.txt").read_bytes()).hexdigest())
        original = {f: f.read_bytes() for f in root.rglob("*.txt")}
        with (patch.object(rules, "guard_counts"), patch.object(rules, "read_asn", return_value={4: [], 6: []}),
              patch.object(rules, "read_geo", return_value={4: [], 6: []})):
            info = rules.build(root, root, "2026-12")
            self.assertEqual(info, rules.build(root, root, "2026-12"))
        out = root / "enhanced"
        self.assertEqual({p.name for p in out.iterdir()}, {"ipv4.txt", "ipv6.txt", "CN.list", "stats.json"})
        self.assertEqual((out / "CN.list").read_text().splitlines(),
                         ["IP-CIDR,1.1.8.0/24", "IP-CIDR,1.1.9.0/28",
                          "IP-CIDR6,2400:3200::/32", "IP-CIDR6,2400:3201::/36"])
        for f, data in original.items():
            self.assertEqual(f.read_bytes(), data)
        for name, digest in info["sha256"].items():
            self.assertEqual(hashlib.sha256((out / name).read_bytes()).hexdigest(), digest)


if __name__ == "__main__":
    unittest.main()
