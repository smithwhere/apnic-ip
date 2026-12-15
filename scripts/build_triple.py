"""Recheck only the CN/non-CN disagreements in verified/ with GeoLite2 Country."""
from __future__ import annotations

import hashlib
import ipaddress as ip
import json
import os
import re
import tarfile
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .build_enhanced import combine, size
from .build_precise import (
    COUNTRIES, IPLOCATE, Votes, classify, dbip_rows, guard_screen, iplocate_rows, read_input, subtract,
)
from .build_routing import DBIP, FAMILIES, ROOT, Span, cidrs, download, intersect, merge
from .build_verified import database_sha256, dispute_sha256

GEOLITE = ('https://raw.githubusercontent.com/GitSquared/node-geolite2-redist/'
           'master/redist/GeoLite2-Country.tar.gz')


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def unpack(archive: Path, expected: str, target: Path) -> None:
    if digest(archive) != expected:
        raise ValueError('GeoLite2 压缩包 SHA-256 校验失败')
    # Read only the expected database, never extract archive paths or links.
    with tarfile.open(archive, 'r:gz') as package:
        files = [f for f in package if f.isfile() and re.fullmatch(
            r'GeoLite2-Country_[0-9]{8}/GeoLite2-Country\.mmdb', f.name)]
        if len(files) != 1 or not 0 < files[0].size <= 32 * 1024**2:
            raise ValueError('GeoLite2 压缩包结构或大小异常')
        with package.extractfile(files[0]) as data:
            target.write_bytes(data.read())


def disputes(v: int, source: list[Span], a: Votes, b: Votes, published: dict) -> list[Span]:
    """Reconstruct opposing votes and verify their exact published address set."""
    agreed = intersect(a.cn, b.cn)
    different = merge(intersect(a.cn, b.outside) + intersect(b.cn, a.outside))
    counts = {'addresses': size(source), 'retained_both_cn': size(agreed),
              'retained_disputed': size(different),
              'retained_uncertain': size(source) - size(agreed) - size(different)}
    if (intersect(a.outside, b.outside)
            or any(int(published[k]) != n for k, n in counts.items())):
        raise ValueError(f'IPv{v} 两库判定与全量核验版不一致，暂缓发布')
    if published.get('disputed_sha256') != dispute_sha256(v, different):
        raise ValueError(f'IPv{v} 分歧范围 SHA-256 与全量核验版不一致或缺失，暂缓发布')
    return different


def screen(v: int, source: list[Span], disputed: list[Span], reader) -> tuple[list[str], dict]:
    """Walk MMDB leaves clipped to each dispute, including empty leaves."""
    address, bits = (ip.IPv4Address, 32) if v == 4 else (ip.IPv6Address, 128)
    cn, outside, unknown = [], [], []
    for start, end in disputed:
        while start <= end:
            record, prefix = reader.get_with_prefix_len(address(start))
            if not 0 <= prefix <= bits:
                raise ValueError('GeoLite2 前缀长度无效')
            # A dispute may begin or end halfway through a MaxMind prefix.
            last = min(end, start | ((1 << (bits - prefix)) - 1))
            country = (record or {}).get('country') or {}
            code = country.get('iso_code')
            # Never use registered_country or represented_country as location.
            bucket = cn if code == 'CN' else outside if code in COUNTRIES else unknown
            bucket.append((start, last))
            start = last + 1

    kept, excluded, unlocated = map(merge, (cn, outside, unknown))
    selected = subtract(source, excluded)
    if (not selected or subtract(disputed, source)
            or merge(kept + excluded + unlocated) != disputed
            or size(kept) + size(excluded) + size(unlocated) != size(disputed)
            or intersect(selected, excluded) or merge(selected + excluded) != source):
        raise ValueError(f'IPv{v} 三库核验未通过，停止发布')
    guard_screen(v, source, selected)
    networks, _ = combine(v, selected, {})
    counts = {'input_addresses': size(source), 'disputed_addresses': size(disputed),
              'retained_cn': size(kept), 'retained_unknown': size(unlocated),
              'excluded_addresses': size(excluded), 'addresses': size(selected)}
    info = {'input_cidrs': len(cidrs(source, v)), 'disputed_cidrs': len(cidrs(disputed, v)),
            'retained_cn_cidrs': len(cidrs(kept, v)), 'retained_unknown_cidrs': len(cidrs(unlocated, v)),
            'excluded_cidrs': len(cidrs(excluded, v)), 'cidrs': len(networks),
            **{k: n if v == 4 else str(n) for k, n in counts.items()}}
    return networks, info


def build(root: Path, tmp: Path, reader) -> dict:
    meta = reader.metadata()
    built = datetime.fromtimestamp(meta.build_epoch, timezone.utc)
    age = datetime.now(timezone.utc) - built
    if (meta.database_type != 'GeoLite2-Country' or meta.ip_version != 6
            or not timedelta(0) <= age < timedelta(days=30)):
        raise ValueError('GeoLite2 Country 库类型、地址族或构建时间异常')

    verified = json.loads((root / 'verified/stats.json').read_text(encoding='utf-8'))
    source = {v: read_input(root, 'verified', v) for v in FAMILIES}
    databases = database_sha256(tmp)
    if verified.get('database_sha256') != databases:
        raise ValueError('两库数据库 SHA-256 与全量核验版不一致或缺失，暂缓发布')
    dbip = classify(dbip_rows(tmp / 'dbip.csv.gz'), source, 'DB-IP')
    iplocate = classify(iplocate_rows(tmp / 'iplocate.zip'), source, 'IPLocate')
    stats = {
        'geoip': ['DB-IP Country Lite', 'IPLocate IP to Country', 'MaxMind GeoLite2 Country'],
        'dbip_month': verified['dbip_month'], 'geolite2_date': built.date().isoformat(),
        'database_sha256': databases, 'geolite2_sha256': digest(tmp / 'country.mmdb'),
        'verified_sha256': {}, 'sha256': {},
    }
    files, combined = {}, []
    for v in FAMILIES:
        name, family = f'ipv{v}.txt', f'ipv{v}'
        stats['verified_sha256'][name] = verified['sha256'][name]
        different = disputes(v, source[v], dbip[v], iplocate[v], verified[family])
        networks, stats[family] = screen(v, source[v], different, reader)
        files[name] = networks
        prefix = 'IP-CIDR' if v == 4 else 'IP-CIDR6'
        combined.extend(f'{prefix},{net}' for net in networks)
    files['CN.list'] = combined
    stats['total_rules'] = len(combined)

    # Validate both families before writing any of the release files.
    out = root / 'triple'
    out.mkdir(exist_ok=True)
    for name, lines in files.items():
        data = ('\n'.join(lines) + '\n').encode('ascii')
        (out / name).write_bytes(data)
        stats['sha256'][name] = hashlib.sha256(data).hexdigest()
    (out / 'stats.json').write_text(json.dumps(stats, indent=2) + '\n', encoding='utf-8', newline="\n")
    return stats


def main() -> None:
    import maxminddb

    verified = json.loads((ROOT / 'verified/stats.json').read_text(encoding='utf-8'))
    month = verified['dbip_month']
    if not re.fullmatch(r'[0-9]{4}-(0[1-9]|1[0-2])', month):
        raise ValueError('全量核验版的 DB-IP 月份无效')
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        download(DBIP.format(month), tmp / 'dbip.csv.gz')
        download(IPLOCATE, tmp / 'iplocate.zip')
        archive, database = tmp / 'country.tar.gz', tmp / 'country.mmdb'
        download(GEOLITE + '.sha256', tmp / 'country.sha256')
        download(GEOLITE, archive)
        unpack(archive, (tmp / 'country.sha256').read_text(encoding='ascii').strip(), database)
        for path in (tmp / 'dbip.csv.gz', tmp / 'iplocate.zip', database):
            print(path.name, 'SHA-256', digest(path), flush=True)
        with maxminddb.open_database(str(database)) as reader:
            stats = build(ROOT, tmp, reader)
    print(json.dumps(stats, indent=2))
    if summary := os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(summary, 'a', encoding='utf-8') as f:
            print('### 三库核验版纯 IP 分流\n', file=f)
            print(f"仅复核两库分歧范围，GeoLite2 Country 数据日期 {stats['geolite2_date']}。\n", file=f)
            print('| 地址族 | 分歧网段 | 剔除网段 | 剔除地址 | 未定位保留网段 | 输出网段 |', file=f)
            print('| --- | ---: | ---: | ---: | ---: | ---: |', file=f)
            for v in FAMILIES:
                d = stats[f'ipv{v}']
                print(f"| IPv{v} | {d['disputed_cidrs']:,} | {d['excluded_cidrs']:,} | "
                      f"{int(d['excluded_addresses']):,} | {d['retained_unknown_cidrs']:,} | "
                      f"{d['cidrs']:,} |", file=f)
            print('\n[IP Geolocation by DB-IP](https://db-ip.com/) · [IPLocate.io](https://www.iplocate.io/) · '
                  '[MaxMind](https://www.maxmind.com/) · '
                  '[来源与许可](https://github.com/smithwhere/apnic-ip/blob/main/triple/NOTICE.md)', file=f)


if __name__ == '__main__':
    main()
