"""Daily, reversible IPv4 corrections to the latest triple/ snapshot."""
from __future__ import annotations

import csv
import gzip
import hashlib
import ipaddress as ip
import json
import os
import re
import tempfile
from bisect import bisect_left
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .build_enhanced import combine, size
from .build_precise import (
    COUNTRIES, IPLOCATE, dbip_rows, iplocate_rows, read_input, subtract,
)
from .build_routing import (
    DBIP, ROOT, Span, cidrs, download, get_geo, guard_counts, intersect, merge,
)
from .build_triple import GEOLITE, digest, unpack
from .build_verified import database_sha256

IPINFO_REPO = 'NetworkCats/IPinfoLite-Download'
SOURCES = {
    'iplocate.zip': IPLOCATE,
    'country.tar.gz': GEOLITE,
    'country.sha256': GEOLITE + '.sha256',
    'release.json': f'https://api.github.com/repos/{IPINFO_REPO}/releases/latest',
    'r2.txt': 'https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ipv4_source.txt',
    'aws.csv': 'https://ip-ranges.amazonaws.com/geo-ip-feed.csv',
    'hw.csv': 'https://res-static.hc-cdn.cn/cloudbu-site/china/zh-cn/IP-location/google-geo-feed.csv',
    'zen.csv': 'https://geofeed.zenlayer.net/geofeed.csv',
    'cf.json': 'https://api.cloudflare.com/client/v4/ips?networks=jdcloud',
    'ris4.gz': 'https://www.ris.ripe.net/dumps/riswhoisdump.IPv4.gz',
}
MAINLAND_REGIONS = set('AH BJ CQ FJ GD GS GX GZ HA HB HE HI HL HN JL JS JX LN NM NX '
                       'QH SC SD SH SN SX TJ XJ XZ YN ZJ'.split())
PROVINCES = set('北京市 天津市 河北省 山西省 内蒙古 辽宁省 吉林省 黑龙江省 上海市 江苏省 浙江省 '
                '安徽省 福建省 江西省 山东省 河南省 湖北省 湖南省 广东省 广西 海南省 重庆市 四川省 '
                '贵州省 云南省 西藏 陕西省 甘肃省 青海省 宁夏 新疆'.split())
SPECIAL = {'香港特别行政区': 'HK', '澳门特别行政区': 'MO', '台湾省': 'TW'}


def fetch(tmp: Path, month: str | None = None, *, release_file=None) -> str:
    # The combined run resolves DB-IP once. Standalone builds retain triple/'s month.
    if month is None:
        month = get_geo(tmp / 'dbip.csv.gz')
    elif not re.fullmatch(r'[0-9]{4}-(0[1-9]|1[0-2])', month):
        raise ValueError('三库版的 DB-IP 月份无效')
    else:
        download(DBIP.format(month), tmp / 'dbip.csv.gz')
    for name, url in SOURCES.items():
        if name == 'release.json' and release_file:
            (tmp / name).write_bytes(Path(release_file).read_bytes())
        else:
            download(url, tmp / name)
    unpack(tmp / 'country.tar.gz', (tmp / 'country.sha256').read_text('ascii').strip(),
           tmp / 'country.mmdb')
    release = json.loads((tmp / 'release.json').read_bytes())
    tag = release['tag_name']
    if not re.fullmatch(r'\d{4}\.\d{2}\.\d{2}', tag):
        raise ValueError('IPinfo 发布版本异常')
    asset, = [a for a in release['assets'] if a['name'] == 'ipinfo_lite.mmdb']
    download(f'https://github.com/{IPINFO_REPO}/releases/download/{tag}/ipinfo_lite.mmdb',
             tmp / 'ipinfo.mmdb')
    if asset['digest'] != 'sha256:' + digest(tmp / 'ipinfo.mmdb'):
        raise ValueError('IPinfo Lite 的 SHA-256 校验失败')
    return month


def check_mmdb(reader, expected: str) -> str:
    meta = reader.metadata()
    built = datetime.fromtimestamp(meta.build_epoch, timezone.utc)
    if (meta.database_type != expected or meta.ip_version != 6
            or not timedelta(0) <= datetime.now(timezone.utc) - built < timedelta(days=30)):
        raise ValueError(f'{expected} 数据库类型、地址族或日期异常')
    return built.date().isoformat()


def region_code(cc: str, province: str) -> str:
    if cc != 'CN':
        return cc if cc in COUNTRIES else '?'
    return 'CN' if province in PROVINCES else SPECIAL.get(province, '?')


def region_rows(path: Path):
    end = -1
    with path.open(encoding='utf-8-sig') as stream:
        for line in stream:
            first, last, _, province, _, _, code = line.rstrip('\r\n').split('|')
            lo, hi = int(ip.IPv4Address(first)), int(ip.IPv4Address(last))
            if lo != end + 1 or hi < lo:
                raise ValueError('ip2region 数据不连续或有重叠')
            yield 4, lo, hi, region_code(code, province)
            end = hi
    if end != 2**32 - 1:
        raise ValueError('ip2region 数据不完整')


def mmdb_rows(reader, targets: list[Span], *, ipinfo=False):
    for start, end in targets:
        while start <= end:
            record, prefix = reader.get_with_prefix_len(ip.IPv4Address(start))
            if not 0 <= prefix <= 32:
                raise ValueError('MMDB IPv4 前缀错误')
            last = min(end, start | ((1 << (32 - prefix)) - 1))
            row = record or {}
            code = row.get('country_code') if ipinfo else (row.get('country') or {}).get('iso_code')
            yield 4, start, last, code
            start = last + 1


class Locations:
    """Retain only intersecting rows. Missing intervals are explicit abstentions."""
    def __init__(self, rows, targets: list[Span], check_source=''):
        ends = [hi for _, hi in targets]
        self.rows = []
        cn = outside = 0
        for version, lo, hi, code in rows:
            if version != 4:
                continue
            cc = code if code in COUNTRIES else '?'
            cn += cc == 'CN'
            outside += cc not in ('CN', '?')
            i = bisect_left(ends, lo)
            if i < len(targets) and targets[i][0] <= hi:
                self.rows.append((lo, hi, cc))
        if check_source:
            guard_counts(check_source + ' CN', cn, 100)
            guard_counts(check_source + ' 非 CN', outside, 1000)
        self.rows.sort()
        self.ends = [hi for _, hi, _ in self.rows]
        if any(a <= prev for (a, _, _), prev in zip(self.rows[1:], self.ends)):
            raise ValueError(f'{check_source} 定位记录重叠')
        if targets and not any(cc != '?' for _, _, cc in self.rows):
            raise ValueError(f'{check_source} 在复核范围内无有效定位')

    def outside(self):
        return merge([(lo, hi) for lo, hi, cc in self.rows if cc not in ('CN', '?')])

    def lookup(self, start, end):
        i = bisect_left(self.ends, start)
        if i == len(self.rows):
            return '?', end
        lo, hi, cc = self.rows[i]
        return ('?', min(end, lo - 1)) if start < lo else (cc, min(hi, end))


def feed_mainland(cc, region):
    return cc == 'CN' and region.startswith('CN-') and region[3:] in MAINLAND_REGIONS


def geofeed(path: Path, minimum: int):
    count = 0
    with path.open(encoding='utf-8-sig', newline='') as stream:
        for row in csv.reader(stream, strict=True):
            if not row or not row[0].strip() or row[0].lstrip().startswith('#'):
                continue
            if row[0].lower().strip() in ('network', 'ip_prefix', 'prefix', 'ip_range'):
                continue
            prefix, cc, region = (s.strip().upper() for s in (row + ['', ''])[:3])
            n = ip.ip_network(prefix)
            if n.version != 4:
                continue
            if n.prefixlen < 8:
                raise ValueError('异常 Geofeed 网段')
            if cc == 'CN':
                code = 'CN' if feed_mainland(cc, region) else {
                    'CN-HK': 'HK', 'CN-MO': 'MO', 'CN-TW': 'TW'}.get(region, '?')
            else:
                consistent = not region or re.fullmatch(re.escape(cc) + r'-[A-Z0-9]{1,3}', region)
                code = cc if cc in COUNTRIES and consistent else '?'
            count += code != '?'
            yield n, code
    print(path.name, 'identified IPv4 rows', count, flush=True)
    guard_counts(path.name, count, minimum)


def operators(tmp: Path):
    """Use explicit mainland subdivisions, and only the JD Cloud subset of Cloudflare."""
    positive, other = [], []
    for name, minimum in [('aws.csv', 2000), ('hw.csv', 300), ('zen.csv', 500)]:
        for n, code in geofeed(tmp / name, minimum):
            dest = positive if code == 'CN' else other
            dest.append((int(n[0]), int(n[-1])))
    doc = json.loads((tmp / 'cf.json').read_bytes())
    if doc['success'] is not True:
        raise ValueError('Cloudflare 数据错误')
    jd = [n for n in map(ip.ip_network, doc['result']['jdcloud_cidrs']) if n.version == 4]
    guard_counts('JD Cloud', len(jd), 10)
    positive.extend((int(n[0]), int(n[-1])) for n in jd)
    if any(hi - lo + 1 > 2**24 for lo, hi in positive):
        raise ValueError('厂商大陆网段异常')
    mainland = merge(positive)
    guard_counts('厂商大陆地址', size(mainland), 1_000_000)
    # Conflicting operator declarations forbid both an addition and a removal.
    return mainland, subtract(mainland, merge(other))


def visible(path: Path, targets: list[Span], *, min_peers=1):
    """Clip the RIS snapshot to targets. A default route is never sufficient."""
    ends = [hi for _, hi in targets]
    matches = []
    total = 0
    finished = False
    with gzip.open(path, 'rt', encoding='ascii') as stream:
        for line in stream:
            if line.startswith('%') or not line.strip():
                if line.startswith('% End of dump'):
                    finished = True
                continue
            _, prefix, peers = line.split()
            first, length = prefix.split('/')
            bits = int(length)
            if not bits or int(peers) < 1:
                continue
            total += 1
            if int(peers) < min_peers:
                continue
            lo = int(ip.IPv4Address(first))
            hi = lo | ((1 << (32 - bits)) - 1)
            if bits < 1 or hi - lo + 1 != 1 << (32 - bits):
                raise ValueError('RIS 前缀异常')
            i = bisect_left(ends, lo)
            if i < len(targets) and targets[i][0] <= hi:
                matches.append((lo, hi))
    guard_counts('RIS 路由', total, 500_000)
    if not finished:
        raise ValueError('RIPE RIS 快照不完整')
    return intersect(targets, merge(matches))


def decision(votes, missing, protected=False):
    """The two external locations come first. Unknowns never cast a vote."""
    info, region, *original = votes
    cn = votes.count('CN')
    outside = len(votes) - cn - votes.count('?')
    if missing:
        if cn >= 3 and 'CN' in (info, region):
            action, reason = 'add', 'operator_and_cn_majority'
        else:
            action, reason = 'defer', 'insufficient_cn'
    elif protected:
        action, reason = 'keep', 'operator_cn'
    elif info != region or info in ('?', 'CN'):
        action, reason = 'keep', 'external_disagreement'
    elif info not in original:
        action, reason = 'keep', 'no_third_match'
    else:
        action, reason = 'remove', 'same_non_cn_region'
    return action, reason, cn, outside


def assess(suspects, gaps, protected, databases):
    groups = defaultdict(list)
    for spans, missing, veto in [(subtract(suspects, protected), False, False),
                                 (intersect(suspects, protected), False, True),
                                 (gaps, True, False)]:
        for start, end in spans:
            while start <= end:
                votes, ends = zip(*(db.lookup(start, end) for db in databases))
                last = min(ends)
                groups[decision(votes, missing, veto)].append((start, last))
                start = last + 1
    by_action = defaultdict(list)
    counts = Counter()
    lines = []
    for (action, reason, cn, outside), spans in groups.items():
        counts[reason] += size(spans)
        by_action[action].extend(spans)
        for net in map(ip.IPv4Network, cidrs(merge(spans), 4)):
            lines.append((int(net[0]), f'{net}\t{net.num_addresses}\t{action}\t{reason}\t{cn}\t{outside}'))
    if (intersect(suspects, gaps) or merge(by_action['remove'] + by_action['keep']) != suspects
            or merge(by_action['add'] + by_action['defer']) != gaps
            or sum(counts.values()) != size(suspects) + size(gaps)):
        raise ValueError('复核明细与候选集合不一致')
    audit = ['cidr\taddresses\tdecision\treason\tcn_votes\tnon_cn_votes']
    audit.extend(line for _, line in sorted(lines))
    return merge(by_action['remove']), merge(by_action['add']), dict(counts), audit


def correct(base, removed, added):
    selected = merge(subtract(base, removed) + added)
    if (subtract(base, selected) != removed or subtract(selected, base) != added
            or size(selected) != size(base) - size(removed) + size(added)):
        raise ValueError('复核版增删范围与原表差集不一致')
    networks, _ = combine(4, selected, {})
    return networks, size(selected)


def encode(lines):
    return ''.join(line + '\n' for line in lines).encode('ascii')


def build(root: Path, tmp: Path, info, country) -> dict:
    dates = {'ipinfo': check_mmdb(info, 'ipinfo bundle_location_lite.mmdb'),
             'geolite2': check_mmdb(country, 'GeoLite2-Country')}
    triple = json.loads((root / 'triple/stats.json').read_bytes())
    if (triple.get('database_sha256') != database_sha256(tmp)
            or triple.get('geolite2_sha256') != digest(tmp / 'country.mmdb')
            or triple.get('geolite2_date') != dates['geolite2']):
        raise ValueError('五库与三库使用的定位数据库日期或 SHA-256 不一致，请统一重建')
    base, v6 = (read_input(root, 'triple', v) for v in (4, 6))
    ipv6, _ = combine(6, v6, {})
    if (encode(ipv6) != (root / 'triple/ipv6.txt').read_bytes()
            or encode(cidrs(base, 4)) != (root / 'triple/ipv4.txt').read_bytes()
            or size(base) != triple['ipv4']['addresses']):
        raise ValueError('三库版未通过无损还原校验')

    cloud, unambiguous = operators(tmp)
    gaps = visible(tmp / 'ris4.gz', subtract(unambiguous, base))
    # Intersect in stages to avoid enumerating IPv4 addresses or querying a remote API per IP.
    region = Locations(region_rows(tmp / 'r2.txt'), merge(base + gaps), 'ip2region')
    first = intersect(base, region.outside())
    scope = merge(first + gaps)
    lite = Locations(mmdb_rows(info, scope, ipinfo=True), scope)
    suspects = intersect(first, lite.outside())
    targets = merge(suspects + gaps)
    if size(targets) > size(base) // 100:
        raise ValueError('复核范围超过三库版 IPv4 的 1%，暂停发布并检查上游')
    databases = [lite, region,
                 Locations(dbip_rows(tmp / 'dbip.csv.gz'), targets, 'DB-IP'),
                 Locations(iplocate_rows(tmp / 'iplocate.zip'), targets, 'IPLocate'),
                 Locations(mmdb_rows(country, targets), targets)]
    removed, added, reasons, audit = assess(suspects, gaps, cloud, databases)
    ipv4, n = correct(base, removed, added)
    combined = [f'IP-CIDR,{net}' for net in ipv4] + [f'IP-CIDR6,{net}' for net in ipv6]
    files = {'ipv4.txt': encode(ipv4), 'ipv6.txt': encode(ipv6), 'CN.list': encode(combined),
             'removed.txt': encode(cidrs(removed, 4)), 'added.txt': encode(cidrs(added, 4)),
             'audit.tsv': encode(audit)}
    stats = {
        'triple_sha256': {key: triple['sha256'][key] for key in ('ipv4.txt', 'ipv6.txt')},
        'geoip': ['IPinfo Lite', 'ip2region', 'DB-IP Country Lite', 'IPLocate', 'MaxMind GeoLite2 Country'],
        'dbip_month': triple['dbip_month'], 'database_dates': dates,
        'database_sha256': triple['database_sha256'],
        'geolite2_sha256': triple['geolite2_sha256'],
        'candidate_sha256': {key: hashlib.sha256(encode(cidrs(spans, 4))).hexdigest()
                             for key, spans in [('suspected_outside', suspects), ('missing', gaps)]},
        'ipv4': {'input_addresses': size(base), 'suspected_outside': size(suspects),
                 'removed': size(removed), 'kept': size(suspects) - size(removed),
                 'missing': size(gaps), 'added': size(added), 'deferred': size(gaps) - size(added),
                 'addresses': n, 'cidrs': len(ipv4), 'reasons': reasons},
        'ipv6': {'source': 'triple/ipv6.txt', 'addresses': str(size(v6)), 'cidrs': len(ipv6)},
        'total_rules': len(combined),
        'sha256': {key: hashlib.sha256(data).hexdigest() for key, data in files.items()},
    }
    out = root / 'reviewed'
    out.mkdir(exist_ok=True)
    for name, data in files.items():
        (out / name).write_bytes(data)
    (out / 'stats.json').write_text(json.dumps(stats, indent=2) + '\n', encoding='utf-8', newline="\n")
    return stats


def main() -> None:
    import maxminddb

    triple = json.loads((ROOT / 'triple/stats.json').read_bytes())
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        fetch(tmp, triple['dbip_month'])
        for path in sorted(tmp.iterdir()):
            print(path.name, 'SHA-256', digest(path), flush=True)
        with maxminddb.open_database(str(tmp / 'ipinfo.mmdb')) as info, \
                maxminddb.open_database(str(tmp / 'country.mmdb')) as country:
            stats = build(ROOT, tmp, info, country)
    print(json.dumps(stats, indent=2))
    if summary := os.environ.get('GITHUB_STEP_SUMMARY'):
        v4 = stats['ipv4']
        with open(summary, 'a', encoding='utf-8') as f:
            print('### 复核版纯 IP 分流\n', file=f)
            print('| IPv4 地址 | 候选 | 调整 | 维持原判 |', file=f)
            print('| --- | ---: | ---: | ---: |', file=f)
            print(f"| 疑似误收 | {v4['suspected_outside']:,} | 剔除 {v4['removed']:,} | "
                  f"{v4['kept']:,} |", file=f)
            print(f"| 疑似漏收 | {v4['missing']:,} | 补入 {v4['added']:,} | "
                  f"{v4['deferred']:,} |", file=f)
            print(f"\n输出 {v4['cidrs']:,} 条 IPv4 和 {stats['ipv6']['cidrs']:,} 条 IPv6 规则。"
                  'IPv6 与三库版逐字节一致。\n', file=f)
            print('[复核明细](https://github.com/smithwhere/apnic-ip/blob/main/reviewed/audit.tsv) · '
                  '[来源与许可](https://github.com/smithwhere/apnic-ip/blob/main/reviewed/NOTICE.md)', file=f)


if __name__ == '__main__':
    main()
