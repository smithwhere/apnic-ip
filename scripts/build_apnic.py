"""Generate the original ALL and CN allocation lists from one APNIC snapshot."""
from collections import Counter
from ipaddress import IPv4Address, IPv6Network, summarize_address_range
from pathlib import Path

URL = "https://ftp.apnic.net/stats/apnic/delegated-apnic-latest"


def build(root: Path, source: Path):
    regions = ("ALL", "CN")
    groups = {r: {"ipv4": set(), "ipv6": set()} for r in regions}
    data = source.read_text(encoding="utf-8-sig")
    rows = (s.strip() for s in data.splitlines() if s.strip() and not s.lstrip().startswith("#"))
    header = next(rows, "").split("|")
    if len(header) < 7 or header[:2] != ["2", "apnic"] or not header[2].isdigit():
        raise ValueError("APNIC 文件头异常，取消更新。")

    expected, counts = {}, Counter()
    for row in rows:
        f = [part.strip() for part in row.split("|")]
        if len(f) < 6 or f[0] != "apnic":
            raise ValueError("发现无效记录，取消更新。")
        _, cc, kind, start, value, date = f[:6]
        if cc == "*" and start == "*" and date == "summary":
            expected[kind] = int(value)
            continue
        if len(f) < 7 or kind not in ("asn", "ipv4", "ipv6"):
            raise ValueError("记录不完整或类型异常，取消更新。")
        counts[kind] += 1
        if kind == "asn" or f[6] not in ("allocated", "assigned"):
            continue
        if kind == "ipv4":
            # IPv4 的第五列是地址数量，一个范围可能需要拆成多个 CIDR。
            first = IPv4Address(start)
            last = first + (int(value) - 1)
            networks = list(summarize_address_range(first, last))
        else:
            # IPv6 的第五列是前缀长度。
            networks = [IPv6Network((start, int(value)))]
        for region in ("ALL", cc):
            if region in groups:
                groups[region][kind].update(networks)

    if sum(counts.values()) != int(header[3]) or dict(counts) != expected:
        raise ValueError("记录总数或分类计数与文件头不符，取消更新。")
    for region, families in groups.items():
        if not all(families.values()):
            raise ValueError(f"{region} 缺少 IPv4 或 IPv6 记录，请检查代码和数据源。")

    for region, families in groups.items():
        folder = root / "apnic" / region
        folder.mkdir(parents=True, exist_ok=True)
        for kind, ranges in families.items():
            path = folder / f"{kind}.txt"
            path.write_text("".join(f"{net}\n" for net in sorted(ranges)), encoding="ascii", newline="\n")
            print(f"{path} · {len(ranges)}")
    return header[2]
