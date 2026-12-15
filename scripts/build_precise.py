"""Screen only the extra addresses in enhanced/, keeping the full rules/ IP baseline."""
from __future__ import annotations

import csv
import gzip
import hashlib
import ipaddress as ip
import json
import os
import tempfile
import zipfile
from bisect import bisect_left
from collections.abc import Iterable, Iterator
from io import TextIOWrapper
from pathlib import Path
from typing import NamedTuple

from .build_enhanced import combine, size
from .build_routing import (
    FAMILIES, ROOT, Span, download, get_geo, guard_counts, intersect, merge, read_networks,
)

IPLOCATE = ("https://media.githubusercontent.com/media/iplocate/ip-address-databases/"
            "main/ip-to-country/ip-to-country.csv.zip")
# Only explicitly assigned ISO 3166-1 alpha-2 codes count as locations.
# ZZ, XX, EU, AP, anonymous proxies, missing records, etc. cannot justify removal.
COUNTRIES = frozenset("""
AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR
BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ
EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW
GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY
KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV
MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY
QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG
TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM
ZW
""".split())
GeoRow = tuple[int, int, int, str]  # family, inclusive start, inclusive end, country code


MIN_CIDRS = {4: 1500, 6: 300}


def guard_coverage(v: int, current: int, reference: int, label: str) -> None:
    """Apply the enhanced edition's 10% safety margin to whole-list comparisons."""
    if current * 10 < reference * 9:
        raise ValueError(f'{label} IPv{v} 覆盖地址数下降超过 10% ({reference} -> {current})')


def guard_screen(v: int, source: list[Span], selected: list[Span]) -> None:
    # A complete input always contains at least MIN_CIDRS[v] addresses (even all /32 or /128).
    # screen() also operates on smaller, isolated slices where a local majority can be excluded.
    total = size(source)
    if total >= MIN_CIDRS[v]:
        guard_coverage(v, size(selected), total, '核验后相对上游')


class Votes(NamedTuple):
    cn: list[Span]
    outside: list[Span]


def subtract(left: list[Span], right: list[Span]) -> list[Span]:
    """Difference of two sorted, merged interval lists. Never enumerate addresses."""
    result = []
    i = 0
    for start, end in left:
        while i < len(right) and right[i][1] < start:
            i += 1
        while i < len(right) and right[i][0] <= end:
            lo, hi = right[i]
            if start < lo:
                result.append((start, lo - 1))
            start = hi + 1
            if start > end:
                break  # A single exclusion can extend into the next input interval.
            i += 1
        if start <= end:
            result.append((start, end))
    return result


def dbip_rows(path: Path) -> Iterator[GeoRow]:
    with gzip.open(path, 'rt', encoding='utf-8-sig', newline='') as stream:
        for first, last, cc in csv.reader(stream, strict=True):
            lo, hi = ip.ip_address(first), ip.ip_address(last)
            if lo.version != hi.version or lo > hi:
                raise ValueError('DB-IP 地址区间无效')
            yield lo.version, int(lo), int(hi), cc


def iplocate_rows(path: Path) -> Iterator[GeoRow]:
    with zipfile.ZipFile(path) as archive:
        files = [f for f in archive.infolist() if f.filename.lower().endswith('.csv')]
        if len(files) != 1 or files[0].file_size > 512 * 1024**2:
            raise ValueError('IPLocate 压缩包结构或大小异常')
        with archive.open(files[0]) as data, TextIOWrapper(data, encoding='utf-8-sig', newline='') as stream:
            rows = csv.reader(stream, strict=True)
            header = next(rows, [])
            network, country = header.index('network'), header.index('country_code')
            for row in rows:
                if len(row) != len(header):
                    raise ValueError('IPLocate 数据列数错误')
                net = ip.ip_network(row[network], strict=True)
                yield net.version, int(net.network_address), int(net.broadcast_address), row[country]


def classify(rows: Iterable[GeoRow], extra: dict[int, list[Span]], name: str) -> dict[int, Votes]:
    """Keep only records touching candidates, then clip to their exact boundaries."""
    ends = {v: [end for _, end in extra[v]] for v in FAMILIES}
    counts = {v: {'cn': 0, 'outside': 0, 'unknown': 0} for v in FAMILIES}
    matches = {v: {key: [] for key in counts[v]} for v in FAMILIES}
    for v, lo, hi, code in rows:
        cc = code.strip().upper()
        key = 'cn' if cc == 'CN' else 'outside' if cc in COUNTRIES else 'unknown'
        counts[v][key] += 1
        i = bisect_left(ends[v], lo)
        if i < len(ends[v]) and extra[v][i][0] <= hi:
            matches[v][key].append((lo, hi))

    result = {}
    for v in FAMILIES:
        guard_counts(f'{name} IPv{v} CN', counts[v]['cn'], 100)
        guard_counts(f'{name} IPv{v} 非 CN', counts[v]['outside'], 1000)
        m = matches[v]
        cn = intersect(extra[v], merge(m['cn']))
        outside = intersect(extra[v], merge(m['outside']))
        # In case a provider supplies overlapping records, CN and unknown veto exclusions.
        result[v] = Votes(cn, subtract(outside, merge(cn + m['unknown'])))
    return result


def read_input(root: Path, folder: str, v: int) -> list[Span]:
    path = root / folder / f'ipv{v}.txt'
    stats = json.loads((path.parent / 'stats.json').read_text(encoding='utf-8'))
    if hashlib.sha256(path.read_bytes()).hexdigest() != stats['sha256'][path.name]:
        raise ValueError(f'{folder}/{path.name} 的 SHA-256 与发布记录不符')
    ranges = read_networks(path, v)[v]
    guard_counts(f'{folder} IPv{v}', len(ranges), MIN_CIDRS[v])
    return merge(ranges)


def build(root: Path, tmp: Path, month: str) -> dict:
    base, enhanced, extra = {}, {}, {}
    for v in FAMILIES:
        base[v] = read_input(root, 'rules', v)
        enhanced[v] = read_input(root, 'enhanced', v)
        if subtract(base[v], enhanced[v]):
            raise ValueError(f'增强版尚未完整覆盖综合版 IPv{v}，暂缓发布')
        extra[v] = subtract(enhanced[v], base[v])

    dbip = classify(dbip_rows(tmp / 'dbip.csv.gz'), extra, 'DB-IP')
    iplocate = classify(iplocate_rows(tmp / 'iplocate.zip'), extra, 'IPLocate')
    stats = {'dbip_month': month, 'geoip': ['DB-IP Country Lite', 'IPLocate IP to Country'],
             'sha256': {}}
    lists = {}
    combined = []
    for v in FAMILIES:
        a, b = dbip[v], iplocate[v]
        excluded = intersect(a.outside, b.outside)
        kept = subtract(extra[v], excluded)
        seen_cn = merge(a.cn + b.cn)
        if (subtract(excluded, extra[v]) or subtract(seen_cn, kept)
                or merge(base[v] + kept) != subtract(enhanced[v], excluded)):
            raise ValueError(f'IPv{v} 差集校验未通过')
        # combine() checks public address space, baseline coverage and CIDR round-trip.
        networks, _ = combine(v, base[v], {'retained': kept})
        counts = {
            'baseline_addresses': size(base[v]),
            'enhanced_addresses': size(enhanced[v]),
            'candidate_addresses': size(extra[v]),
            'excluded_addresses': size(excluded),
            'retained_extra_addresses': size(kept),
            'retained_with_cn': size(seen_cn),
            'retained_uncertain': size(kept) - size(seen_cn),
            'addresses': size(base[v]) + size(kept),
        }
        # Avoid rounding 128-bit counts in JSON clients.
        stats[f'ipv{v}'] = {'cidrs': len(networks),
                            **{k: n if v == 4 else str(n) for k, n in counts.items()}}
        lists[f'ipv{v}.txt'] = networks
        prefix = 'IP-CIDR' if v == 4 else 'IP-CIDR6'
        combined.extend(f'{prefix},{net}' for net in networks)

    lists['CN.list'] = combined
    stats['total_rules'] = len(combined)
    out = root / 'precise'
    out.mkdir(exist_ok=True)
    for name, lines in lists.items():
        data = ('\n'.join(lines) + '\n').encode('ascii')
        (out / name).write_bytes(data)
        stats['sha256'][name] = hashlib.sha256(data).hexdigest()
    (out / 'stats.json').write_text(json.dumps(stats, indent=2) + '\n', encoding='utf-8', newline="\n")
    return stats


def main() -> None:
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        month = get_geo(tmp / 'dbip.csv.gz')
        download(IPLOCATE, tmp / 'iplocate.zip')
        for path in sorted(tmp.iterdir()):
            print(path.name, 'SHA-256', hashlib.sha256(path.read_bytes()).hexdigest(), flush=True)
        stats = build(ROOT, tmp, month)
    print(json.dumps(stats, indent=2))
    if summary := os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(summary, 'a', encoding='utf-8') as f:
            print('### 精准版纯 IP 分流\n', file=f)
            print('完整保留综合版 IP。仅当两库均明确标为非 CN 时才从增强版新增范围中排除。\n', file=f)
            print('| 地址族 | 新增地址 | 排除地址 | 保留新增地址 | 最终网段 |', file=f)
            print('| --- | ---: | ---: | ---: | ---: |', file=f)
            for v in FAMILIES:
                data = stats[f'ipv{v}']
                print(f"| IPv{v} | {int(data['candidate_addresses']):,} | {int(data['excluded_addresses']):,} "
                      f"| {int(data['retained_extra_addresses']):,} | {data['cidrs']:,} |", file=f)
            print(f'\n[IP Geolocation by DB-IP](https://db-ip.com/) · {month} · '
                  '[IPLocate.io](https://www.iplocate.io/) · '
                  '[数据来源与许可](https://github.com/smithwhere/apnic-ip/blob/main/precise/NOTICE.md)', file=f)


if __name__ == '__main__':
    main()
