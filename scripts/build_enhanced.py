"""Build an IP-only superset of the current domestic routing lists."""
from __future__ import annotations

import gzip
import hashlib
import ipaddress as ip
import json
import os
import re
import tempfile
from pathlib import Path

from .build_routing import (
    BGP, FAMILIES, ROOT, Span, cidrs, download, get_geo, guard_counts, intersect,
    merge, read_geo, read_networks,
)

MISAKA = "https://raw.githubusercontent.com/misakaio/chnroutes2/master/chnroutes.txt"
ROUTEVIEWS6 = "https://raw.githubusercontent.com/ChanthMiao/China-IPv6-List/release/cn6.txt"
IPTOASN = "https://iptoasn.com/data/ip2asn-combined.tsv.gz"


def read_misaka(path: Path) -> list[Span]:
    ranges = read_networks(path, 4)[4]
    declared = re.search(r"aggregated to ([0-9]+)", path.read_text(encoding="utf-8"))
    if not declared or int(declared[1]) != len(ranges):
        raise ValueError("Misaka 文件不完整或统计头格式变动")
    return ranges


def read_cn6(path: Path, checksum: Path) -> list[Span]:
    sha = hashlib.sha256(path.read_bytes()).hexdigest()
    if sha != checksum.read_text(encoding="ascii").split()[0]:
        raise ValueError("China-IPv6-List 的 SHA-256 校验失败")
    return read_networks(path, 6)[6]


def read_asn(path: Path) -> dict[int, list[Span]]:
    """Read only CN entries with a real AS number. Ignore the free-text column."""
    ranges = {4: [], 6: []}
    with gzip.open(path, "rb") as stream:
        for line in stream:
            if not line.strip() or line.startswith(b"#"):
                continue
            fields = line.rstrip(b"\r\n").split(b"\t", 4)
            if len(fields) < 4:
                raise ValueError("IPtoASN 格式异常")
            first, last, asn, country = fields[:4]
            if country != b"CN" or not 0 < int(asn) <= 4294967295:
                continue
            lo, hi = ip.ip_address(first.decode("ascii")), ip.ip_address(last.decode("ascii"))
            if lo.version != hi.version or lo > hi:
                raise ValueError("IPtoASN 地址范围无效")
            ranges[lo.version].append((int(lo), int(hi)))
    return ranges


def corroborate(asn: list[Span], registry: list[Span], geo: list[Span]) -> list[Span]:
    # IPtoASN is a supplementary source, not the sole basis for a direct route.
    return intersect(merge(asn), merge(registry + geo))


def size(spans: list[Span]) -> int:
    return sum(hi - lo + 1 for lo, hi in spans)


def combine(v: int, baseline: list[Span], sources: dict[str, list[Span]]):
    """Compute the exact union. A later source gets credit only for new addresses."""
    base = merge(baseline)
    selected = base
    counts = {"baseline_cidrs": len(baseline), "sources": {}}
    for name, source in sources.items():
        previous = size(selected)
        selected = merge(selected + source)
        info = {"input_ranges": len(source)}
        if v == 4:
            info["added_addresses"] = size(selected) - previous
        counts["sources"][name] = info

    networks = cidrs(selected, v)
    decoded = [ip.ip_network(value) for value in networks]
    # Some ipaddress releases mark /0 as global, so check its length explicitly.
    minimum = 8 if v == 4 else 12
    if any(net.version != v or net.prefixlen < minimum or net.is_multicast
           or not net.network_address.is_global or not net.broadcast_address.is_global
           for net in decoded):
        raise ValueError(f"IPv{v} 输出包含非公网网段")
    restored = merge([(int(n.network_address), int(n.broadcast_address)) for n in decoded])
    if restored != selected or intersect(restored, base) != base:
        raise ValueError(f"IPv{v} 合并未通过无损覆盖检查")
    counts["cidrs"] = len(networks)
    if v == 4:
        counts.update(baseline_addresses=size(base), addresses=size(selected),
                      added_addresses=size(selected) - size(base))
    return networks, counts


def check_scale(v: int, new: list[str], baseline: list[Span], old_path: Path) -> None:
    # Detect malformed broad prefixes by address count, not by number of CIDRs.
    total = sum(ip.ip_network(x).num_addresses for x in new)
    if total > size(merge(baseline)) * 12 // 10:
        raise ValueError(f"IPv{v} 覆盖量超过原综合版 120%，暂停本次发布")
    if old_path.exists():
        old = size(merge(read_networks(old_path, v)[v]))
        if total * 10 < old * 9:
            raise ValueError(f"IPv{v} 地址总量下降超过 10%，暂停本次发布")


def build(root: Path, tmp: Path, month: str) -> dict:
    gao = read_networks(tmp / "china46.txt")
    misaka = read_misaka(tmp / "chnroutes.txt")
    cn6 = read_cn6(tmp / "cn6.txt", tmp / "cn6.txt.sha256sum")
    geo = read_geo(tmp / "geo.csv.gz")
    asn = read_asn(tmp / "asn.tsv.gz")
    out = root / "enhanced"
    stats = {"dbip_month": month, "sha256": {}}
    lists = {}
    combined = []
    for v in FAMILIES:
        filename = f"ipv{v}.txt"
        base = read_networks(root / "rules" / filename, v)[v]
        apnic = read_networks(root / "apnic" / "CN" / filename, v)[v]
        extra = misaka if v == 4 else cn6
        for label, data in (("原综合版", base), ("APNIC", apnic), ("gaoyifan", gao[v]),
                            ("补充路由表", extra), ("DB-IP", geo[v]), ("IPtoASN", asn[v])):
            guard_counts(f"{label} IPv{v}", len(data), 1000 if v == 4 else 100)

        confirmed = corroborate(asn[v], apnic, geo[v])
        guard_counts(f"交叉核对 IPv{v}", len(confirmed), 500 if v == 4 else 50)
        sources = {
            ("misakaio" if v == 4 else "ChanthMiao"): extra,
            "gaoyifan": gao[v],
            "iptoasn_corroborated": confirmed,
        }
        networks, info = combine(v, base, sources)
        check_scale(v, networks, base, out / filename)
        stats[f"ipv{v}"] = info
        lists[filename] = networks
        keyword = "IP-CIDR" if v == 4 else "IP-CIDR6"
        combined.extend(f"{keyword},{net}" for net in networks)

    lists["CN.list"] = combined
    stats["total_rules"] = len(combined)
    out.mkdir(exist_ok=True)
    for name, values in lists.items():
        raw = ("\n".join(values) + "\n").encode("ascii")
        (out / name).write_bytes(raw)
        stats["sha256"][name] = hashlib.sha256(raw).hexdigest()
    (out / "stats.json").write_text(json.dumps(stats, indent=2) + "\n", encoding="utf-8")
    return stats


def main() -> None:
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        download(MISAKA, tmp / "chnroutes.txt")
        download(BGP, tmp / "china46.txt")
        download(ROUTEVIEWS6, tmp / "cn6.txt")
        download(ROUTEVIEWS6 + ".sha256sum", tmp / "cn6.txt.sha256sum")
        download(IPTOASN, tmp / "asn.tsv.gz")
        month = get_geo(tmp / "geo.csv.gz")
        stats = build(ROOT, tmp, month)
    print(json.dumps(stats, indent=2))
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as f:
            print("### 增强版纯 IP 分流\n", file=f)
            print(f"IPv4 网段 {stats['ipv4']['cidrs']:,} 条，IPv6 网段 {stats['ipv6']['cidrs']:,} 条。"
                  f"完整覆盖原综合版 IP，额外覆盖 {stats['ipv4']['added_addresses']:,} 个 IPv4 地址。\n", file=f)
            print(f"[IP Geolocation by DB-IP](https://db-ip.com/) · {month} · "
                  "[来源与许可](https://github.com/smithwhere/apnic-ip/blob/main/enhanced/NOTICE.md)", file=f)


if __name__ == "__main__":
    main()
