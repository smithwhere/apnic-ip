"""Check every address in precise/ against two GeoIP sources and publish only IP rules."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path

from .build_enhanced import combine, size
from .build_precise import (
    IPLOCATE, Votes, classify, dbip_rows, guard_screen, iplocate_rows, read_input, subtract,
)
from .build_routing import FAMILIES, ROOT, Span, cidrs, download, get_geo, intersect, merge


def database_sha256(tmp: Path) -> dict[str, str]:
    return {name: hashlib.sha256((tmp / name).read_bytes()).hexdigest()
            for name in ('dbip.csv.gz', 'iplocate.zip')}


def dispute_sha256(v: int, spans: list[Span]) -> str:
    """Hash the address set, independent of ordering, overlap or splitting."""
    data = f'disputes-v1:ipv{v}\n' + ''.join(f'{lo}-{hi}\n' for lo, hi in merge(spans))
    return hashlib.sha256(data.encode('ascii')).hexdigest()


def screen(v: int, source: list[Span], a: Votes, b: Votes) -> tuple[list[str], dict]:
    """Use sorted inclusive ranges. Only two explicit non-CN votes permit removal."""
    excluded = intersect(a.outside, b.outside)
    selected = subtract(source, excluded)
    agreed_cn = intersect(a.cn, b.cn)
    disputed = merge(intersect(a.cn, b.outside) + intersect(b.cn, a.outside))
    uncertain = subtract(selected, merge(agreed_cn + disputed))

    # The four disjoint classes must partition the input, even with gaps in either database.
    parts = [agreed_cn, disputed, uncertain, excluded]
    if (not selected or merge(selected + excluded) != source or intersect(selected, excluded)
            or subtract(merge(a.cn + b.cn), selected) or sum(map(size, parts)) != size(source)):
        raise ValueError(f'IPv{v} 全量核验未通过，停止发布')

    # Reuse the existing public-prefix and lossless CIDR round-trip checks.
    guard_screen(v, source, selected)
    networks, _ = combine(v, selected, {})
    counts = {
        'input_addresses': size(source),
        'excluded_addresses': size(excluded),
        'retained_both_cn': size(agreed_cn),
        'retained_disputed': size(disputed),
        'retained_uncertain': size(uncertain),
        'addresses': size(selected),
    }
    info = {
        'input_cidrs': len(cidrs(source, v)),
        'excluded_cidrs': len(cidrs(excluded, v)),
        'cidrs': len(networks),
        'disputed_sha256': dispute_sha256(v, disputed),
        # Keep IPv6 quantities exact even when parsed by JavaScript.
        **{key: count if v == 4 else str(count) for key, count in counts.items()},
    }
    return networks, info


def build(root: Path, tmp: Path, month: str) -> dict:
    # Always start over from the entire current precise list, never yesterday's output.
    source = {v: read_input(root, 'precise', v) for v in FAMILIES}
    databases = database_sha256(tmp)
    dbip = classify(dbip_rows(tmp / 'dbip.csv.gz'), source, 'DB-IP')
    iplocate = classify(iplocate_rows(tmp / 'iplocate.zip'), source, 'IPLocate')

    stats = {'dbip_month': month, 'geoip': ['DB-IP Country Lite', 'IPLocate IP to Country'],
             'database_sha256': databases, 'precise_sha256': {}, 'sha256': {}}
    files = {}
    combined = []
    for v in FAMILIES:
        name = f'ipv{v}.txt'
        stats['precise_sha256'][name] = hashlib.sha256((root / 'precise' / name).read_bytes()).hexdigest()
        networks, stats[f'ipv{v}'] = screen(v, source[v], dbip[v], iplocate[v])
        files[name] = networks
        prefix = 'IP-CIDR' if v == 4 else 'IP-CIDR6'
        combined.extend(f'{prefix},{net}' for net in networks)
    files['CN.list'] = combined
    stats['total_rules'] = len(combined)

    out = root / 'verified'
    out.mkdir(exist_ok=True)
    for name, lines in files.items():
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
            print('### 全量核验版纯 IP 分流\n', file=f)
            print('核对精准版全部 IP。两库均明确标为非 CN 时才剔除，保留分歧及未知地址。\n', file=f)
            print('| 地址族 | 输入网段 | 剔除网段 | 剔除地址 | 保留的分歧地址 | 输出网段 |', file=f)
            print('| --- | ---: | ---: | ---: | ---: | ---: |', file=f)
            for v in FAMILIES:
                d = stats[f'ipv{v}']
                print(f"| IPv{v} | {d['input_cidrs']:,} | {d['excluded_cidrs']:,} | "
                      f"{int(d['excluded_addresses']):,} | {int(d['retained_disputed']):,} | "
                      f"{d['cidrs']:,} |", file=f)
            print(f'\n[IP Geolocation by DB-IP](https://db-ip.com/) · {month} · '
                  '[IPLocate.io](https://www.iplocate.io/) · '
                  '[来源与许可](https://github.com/smithwhere/apnic-ip/blob/main/verified/NOTICE.md)', file=f)


if __name__ == '__main__':
    main()
