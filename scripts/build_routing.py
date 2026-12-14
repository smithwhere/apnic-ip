"""Build CN direct-routing rules from public data, without modifying apnic/."""
from __future__ import annotations

import csv
import gzip
import hashlib
import ipaddress as ip
import json
import os
import re
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BGP = "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china46.txt"
DNS = "https://raw.githubusercontent.com/felixonmars/dnsmasq-china-list/master/accelerated-domains.china.conf"
DBIP = "https://download.db-ip.com/free/dbip-country-lite-{}.csv.gz"
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
CN_TLDS = {"cn", "xn--fiqs8s", "xn--fiqz9s"}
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


def read_networks(path: Path, family: int | None = None) -> dict[int, list[Span]]:
    result = {4: [], 6: []}
    for row in path.read_text(encoding="utf-8-sig").splitlines():
        value = row.partition("#")[0].strip()
        if not value:
            continue
        net = ip.ip_network(value, strict=True)
        if (family and net.version != family) or not net.is_global or net.is_multicast:
            raise ValueError(f"{path.name}: 地址族不符或含非公网地址")
        if net.prefixlen < (8 if net.version == 4 else 12):
            raise ValueError(f"{path.name}: 前缀范围异常")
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


def read_domains(path: Path) -> list[str]:
    suffixes = set()
    for row in path.read_text(encoding="utf-8-sig").splitlines():
        value = row.partition("#")[0].strip()
        if not value:
            continue
        match = re.fullmatch(r"server=/([^/]+)/[^/\s]+", value)
        if not match:
            raise ValueError("国内域名源格式异常")
        host = match[1].lower().removesuffix(".").encode("idna").decode("ascii")
        parts = host.split(".")
        if len(host) > 253 or not all(map(LABEL.fullmatch, parts)) or parts[-1].isdigit():
            raise ValueError("国内域名源含无效域名")
        # Avoid blanket direct routing of generic TLDs such as .top and .wang.
        if len(parts) > 1 or host in CN_TLDS:
            suffixes.add(host)
    # A parent suffix already covers all its children. Keep unrelated siblings.
    def covered(host):
        parts = host.split(".")
        return any(".".join(parts[i:]) in suffixes for i in range(1, len(parts)))
    return sorted(host for host in suffixes if not covered(host))


def guard_counts(name: str, count: int, minimum: int, previous: int = 0) -> None:
    if count < minimum or (previous and count * 10 < previous * 7):
        raise ValueError(f"{name} 仅有 {count} 条，疑似数据缺失，停止发布")


def build(root: Path, tmp: Path, month: str) -> dict:
    bgp = read_networks(tmp / "bgp.txt")
    geo = read_geo(tmp / "geo.csv.gz")
    domains = read_domains(tmp / "domains.conf")
    out = root / "rules"
    entries = {"domains.txt": domains}
    stats = {"dbip_month": month, "domain_suffixes": len(domains)}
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
        minimum = {"ipv4.txt": 1500, "ipv6.txt": 300, "domains.txt": 30000}[filename]
        guard_counts(filename, len(values), minimum, previous)

    combined = [f"DOMAIN-SUFFIX,{name}" for name in domains]
    combined.extend(f"IP-CIDR,{net}" for net in entries["ipv4.txt"])
    combined.extend(f"IP-CIDR6,{net}" for net in entries["ipv6.txt"])
    entries["CN.list"] = combined
    stats["total_rules"] = len(combined)
    stats["sha256"] = {}
    out.mkdir(exist_ok=True)
    for filename, values in entries.items():
        data = ("\n".join(values) + "\n").encode("ascii")
        (out / filename).write_bytes(data)
        stats["sha256"][filename] = hashlib.sha256(data).hexdigest()
    (out / "stats.json").write_text(json.dumps(stats, indent=2) + "\n", encoding="utf-8")
    return stats


def main() -> None:
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        download(BGP, tmp / "bgp.txt")
        download(DNS, tmp / "domains.conf")
        month = get_geo(tmp / "geo.csv.gz")
        stats = build(ROOT, tmp, month)
    print(json.dumps(stats, indent=2))
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as f:
            print("### 国内分流列表\n", file=f)
            print(f"共 {stats['total_rules']:,} 条规则，含 {stats['domain_suffixes']:,} 个域名后缀、"
                  f"{stats['ipv4']['cidrs']:,} 个 IPv4 网段、{stats['ipv6']['cidrs']:,} 个 IPv6 网段。\n", file=f)
            print(f"[IP Geolocation by DB-IP](https://db-ip.com/) · {month} · "
                  "[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)", file=f)


if __name__ == "__main__":
    main()
