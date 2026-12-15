"""Build CN direct-routing rules from public data, without modifying apnic/."""
from __future__ import annotations

import csv
import gzip
import hashlib
import ipaddress as ip
import json
import os
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BGP = "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china46.txt"
DBIP = "https://download.db-ip.com/free/dbip-country-lite-{}.csv.gz"
FAMILIES = (4, 6)
Span = tuple[int, int]  # inclusive endpoints, always separated by address family


def download(url: str, path: Path) -> None:
    subprocess.run([
        "curl", "--fail", "--silent", "--show-error", "--location", "--proto", "=https",
        "--connect-timeout", "15", "--max-time", "120", "--max-filesize", "67108864",
        "--retry", "2", "--retry-max-time", "150", "--retry-connrefused",
        "--output", str(path), url,
    ], check=True)


def get_geo(path: Path) -> str:
    # The new month may not have been published yet. Do not use a partial file.
    today = datetime.now(timezone.utc).date()
    month = today.strftime("%Y-%m")
    try:
        download(DBIP.format(month), path)
    except subprocess.CalledProcessError as exc:
        if exc.returncode != 22:  # curl --fail reports HTTP errors as 22
            raise
        month = (today.replace(day=1) - timedelta(days=1)).strftime("%Y-%m")
        print(f"::warning::本月 DB-IP 文件暂不可用，尝试 {month} 版本。")
        download(DBIP.format(month), path)
    return month


def merge(spans: list[Span]) -> list[Span]:
    result = []
    for start, end in sorted(spans):
        if result and start <= result[-1][1] + 1:
            result[-1] = (result[-1][0], max(result[-1][1], end))
        else:
            result.append((start, end))
    return result


def intersect(a: list[Span], b: list[Span]) -> list[Span]:
    """Intersect two sorted, disjoint span lists, including partial overlaps."""
    result = []
    i = j = 0
    while i < len(a) and j < len(b):
        left, right = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
        if left <= right:
            result.append((left, right))
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return result


def select(bgp: list[Span], apnic: list[Span], geo: list[Span]) -> list[Span]:
    return intersect(merge(bgp), merge(apnic + geo))


def cidrs(spans: list[Span], version: int) -> list[str]:
    addr = ip.IPv4Address if version == 4 else ip.IPv6Address
    return [str(net) for lo, hi in spans for net in ip.summarize_address_range(addr(lo), addr(hi))]


# IANA IPv4/IPv6 Special-Purpose Address Registries (2026-12).
# Compare entire intervals. Endpoint-only checks miss e.g. shared space inside 100/8.
_SPECIAL = {
    4: "0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 "
       "192.0.0.0/24 192.0.2.0/24 192.88.99.2/32 192.168.0.0/16 198.18.0.0/15 "
       "198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4",
    6: "::/96 ::ffff:0:0/96 64:ff9b:1::/48 100::/64 100:0:0:1::/64 2001::/23 "
       "2001:db8::/32 2002::/16 3fff::/20 5f00::/16 fc00::/7 fe80::/10 fec0::/10 ff00::/8",
}
_BLOCKS = {v: [(int(n[0]), int(n[-1])) for n in map(ip.ip_network, items.split())]
           for v, items in _SPECIAL.items()}
_EXCEPTIONS = {
    4: tuple(map(ip.ip_network, ("192.0.0.9/32", "192.0.0.10/32"))),
    6: tuple(map(ip.ip_network, ("2001:1::1/128", "2001:1::2/128", "2001:1::3/128",
                                "2001:3::/32", "2001:4:112::/48", "2001:20::/28", "2001:30::/28"))),
}


def public_network(net) -> bool:
    v = net.version
    if net.prefixlen < (8 if v == 4 else 12):
        return False
    first, last = net.network_address, net.broadcast_address
    lo, hi = int(first), int(last)
    if any(lo <= b and a <= hi for a, b in _BLOCKS[v]):
        return any(net.subnet_of(allowed) for allowed in _EXCEPTIONS[v])
    return first.is_global and last.is_global and not net.is_multicast


def read_networks(path: Path, family: int | None = None) -> dict[int, list[Span]]:
    result = {4: [], 6: []}
    for row in path.read_text(encoding="utf-8-sig").splitlines():
        value = row.partition("#")[0].strip()
        if not value:
            continue
        net = ip.ip_network(value, strict=True)
        if (family and net.version != family) or not public_network(net):
            raise ValueError(f"{path.name}: 地址族不符或含非公网地址")
        result[net.version].append((int(net.network_address), int(net.broadcast_address)))
    return result


def read_geo(path: Path) -> dict[int, list[Span]]:
    result = {4: [], 6: []}
    with gzip.open(path, "rt", encoding="utf-8-sig", newline="") as stream:
        for first, last, cc in csv.reader(stream, strict=True):
            if cc != "CN":
                continue
            left, right = ip.ip_address(first), ip.ip_address(last)
            if left.version != right.version or left > right:
                raise ValueError("DB-IP 地址范围无效")
            result[left.version].append((int(left), int(right)))
    return result


def guard_counts(name: str, count: int, minimum: int, previous: int = 0) -> None:
    if count < minimum or (previous and count * 10 < previous * 7):
        raise ValueError(f"{name} 仅有 {count} 条，疑似数据缺失，停止发布")


def build(root: Path, tmp: Path, month: str) -> dict:
    bgp = read_networks(tmp / "bgp.txt")
    geo = read_geo(tmp / "geo.csv.gz")
    out = root / "rules"
    entries = {}
    stats = {"dbip_month": month}
    for v in FAMILIES:
        name = f"ipv{v}"
        apnic = read_networks(root / "apnic" / "CN" / f"{name}.txt", v)[v]
        for source, ranges in (("APNIC", apnic), ("BGP", bgp[v]), ("DB-IP", geo[v])):
            guard_counts(f"{source} IPv{v}", len(ranges), 1000 if v == 4 else 100)
        selected = select(bgp[v], apnic, geo[v])
        networks = cidrs(selected, v)
        entries[f"{name}.txt"] = networks
        stats[name] = {"cidrs": len(networks)}
        if v == 4:
            addresses = sum(end - start + 1 for start, end in selected)
            registered = intersect(merge(bgp[v]), merge(apnic))
            extra = addresses - sum(end - start + 1 for start, end in registered)
            stats[name].update(addresses=addresses, outside_apnic_cn=extra)

    for filename, values in entries.items():
        file = out / filename
        previous = file.read_bytes().count(b"\n") if file.exists() else 0
        minimum = {"ipv4.txt": 1500, "ipv6.txt": 300}[filename]
        guard_counts(filename, len(values), minimum, previous)

    combined = [f"IP-CIDR,{net}" for net in entries["ipv4.txt"]]
    combined.extend(f"IP-CIDR6,{net}" for net in entries["ipv6.txt"])
    entries["CN.list"] = combined
    stats["total_rules"] = len(combined)
    stats["sha256"] = {}
    out.mkdir(exist_ok=True)
    for filename, values in entries.items():
        data = ("\n".join(values) + "\n").encode("ascii")
        (out / filename).write_bytes(data)
        stats["sha256"][filename] = hashlib.sha256(data).hexdigest()
    (out / "stats.json").write_text(json.dumps(stats, indent=2) + "\n", encoding="utf-8", newline="\n")
    return stats


def main() -> None:
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        download(BGP, tmp / "bgp.txt")
        month = get_geo(tmp / "geo.csv.gz")
        stats = build(ROOT, tmp, month)
    print(json.dumps(stats, indent=2))
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as f:
            print("### 国内分流列表\n", file=f)
            print(f"共 {stats['total_rules']:,} 条规则，含 "
                  f"{stats['ipv4']['cidrs']:,} 个 IPv4 网段、{stats['ipv6']['cidrs']:,} 个 IPv6 网段。\n", file=f)
            print(f"[IP Geolocation by DB-IP](https://db-ip.com/) · {month} · "
                  "[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)", file=f)


if __name__ == "__main__":
    main()
