"""Extra, bounded evidence for the IPv4 discrepancies in the 9174c6a audit."""
from __future__ import annotations

import csv
import gzip
import ipaddress as ip
import json
from bisect import bisect_left
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from .build_enhanced import size
from .build_precise import COUNTRIES
from .build_reviewed import encode, feed_mainland
from .build_routing import ROOT, cidrs, download, guard_counts, merge
from .build_triple import digest

TARGETS = ROOT / 'measured/priority.tsv'
TARGET_SHA256 = '1a8d4c00b489ed7919ac80d781d65b2ef9f58a93bbad43bf8c0f48d3d170b7e8'
EXPECTED = {'suspect': 4249, 'gap': 42976, 'hop': 7}
RELEASE = 'https://github.com/ipanalytics/GeoFeed-Harvester/releases/latest/download/'
INPUTS = ('manifest.json', 'geofeed.csv.gz')
HEADER = ('cidr addresses cohort listed reason cn_votes non_cn_votes providers '
          'atlas probes routed cn_registered_100_peers asn asn_cc').split()


def targets(path=TARGETS):
    """These are questions to re-evaluate, never an allowlist or a blocklist."""
    if digest(path) != TARGET_SHA256:
        raise ValueError('重点复核范围 SHA-256 不符')
    groups = defaultdict(list)
    end = -1
    with path.open(encoding='ascii') as f:
        for row in csv.DictReader(f, delimiter='\t'):
            n = ip.IPv4Network(row['cidr'])
            if int(n[0]) <= end or n.prefixlen < 16 or not n.is_global or n.is_multicast:
                raise ValueError('重点复核网段无效或重叠')
            end = int(n[-1])
            groups[row['cohort']].append((int(n[0]), end))
    if {key: size(v) for key, v in groups.items()} != EXPECTED:
        raise ValueError('重点复核数量不一致')
    return {k: merge(v) for k, v in groups.items()}


def scope(groups):
    return merge([span for spans in groups.values() for span in spans])


def clipped(lo, hi, ranges, ends):
    i = bisect_left(ends, lo)
    while i < len(ranges) and ranges[i][0] <= hi:
        yield max(lo, ranges[i][0]), min(hi, ranges[i][1])
        i += 1


def recent(when, now):
    try:
        age = now - datetime.fromisoformat(when.replace('Z', '+00:00'))
        return timedelta() <= age <= timedelta(hours=72)
    except (ValueError, TypeError):
        return False


def claim(row, net, now):
    """A bad or ambiguous overlapping declaration vetoes an edit at this boundary."""
    cc, region = row['country'].upper(), row['region'].upper()
    source = urlsplit(row['url'])
    if (row['flags'] or source.scheme != 'https' or not source.hostname
            or row['rir'].upper() not in {'APNIC', 'RIPE', 'LACNIC', 'AFRINIC'}
            or not recent(row['fetched_at'], now) or net.prefixlen < 8
            or row['bgp_valid'] == 'false'
            or (row['signed'] == 'true' and row['signature_valid'] != 'true')
            or not net.subnet_of(ip.IPv4Network(row['inetnum']))
            or cc not in COUNTRIES or (region and not region.startswith(cc + '-'))):
        return '?'
    if cc == 'CN':
        if feed_mainland(cc, region):
            return 'CN'
        return {'CN-HK': 'HK', 'CN-MO': 'MO', 'CN-TW': 'TW'}.get(region, '?')
    return cc


def feeds(tmp, ranges, now=None):
    """Use the digest of the compressed asset, and never follow URLs found inside it."""
    now = now or datetime.now(timezone.utc)
    for name in INPUTS:
        download(RELEASE + name, tmp / name)
    meta = json.loads((tmp / INPUTS[0]).read_bytes())
    path = tmp / INPUTS[1]
    expected = meta['files'][path.name]
    if (meta['schema_version'] != 1 or not recent(meta['generated_at'], now)
            or path.stat().st_size != expected['bytes'] or digest(path) != expected['sha256']):
        raise ValueError('运营商 Geofeed 的日期、大小或 SHA-256 校验失败')
    ends = [b for _, b in ranges]
    out = defaultdict(list)
    count = 0
    with gzip.open(path, 'rt', encoding='utf-8-sig', newline='') as lines:
        rows = csv.DictReader(lines, strict=True)
        fields = {'prefix', 'country', 'region', 'url', 'rir', 'inetnum', 'flags',
                  'fetched_at', 'bgp_valid', 'signed', 'signature_valid'}
        if not fields.issubset(rows.fieldnames or ()):
            raise ValueError('运营商 Geofeed 列不完整')
        for row in rows:
            count += 1
            if ':' in row['prefix']:
                continue
            net = ip.IPv4Network(row['prefix'])
            for span in clipped(int(net[0]), int(net[-1]), ranges, ends):
                out['rir', claim(row, net, now)].append(span)
    guard_counts('运营商 Geofeed', count, 100000)
    if count != meta['stats']['valid_rows']:
        raise ValueError('运营商 Geofeed 行数不符')
    return {k: merge(v) for k, v in out.items()}, meta['generated_at']


def asn_index(path, ranges):
    """Annotate the review with the existing IPtoASN snapshot. No extra vote."""
    ends = [b for _, b in ranges]
    index = {}
    with gzip.open(path, 'rb') as stream:
        for line in stream:
            if not line.strip() or line.startswith(b'#'):
                continue
            a, b, asn, cc, *_ = line.rstrip(b'\r\n').split(b'\t', 4)
            if b':' in a:
                continue
            lo, hi = int(ip.IPv4Address(a.decode())), int(ip.IPv4Address(b.decode()))
            for first, last in clipped(lo, hi, ranges, ends):
                code = cc.decode('ascii')
                value = (str(int(asn)), code if code in COUNTRIES else '?')
                for address in range(first, last + 1):
                    if address in index and index[address] != value:
                        index[address] = ('?', '?')
                    else:
                        index[address] = value
    return index


def report(folder, groups, origins):
    """Reconcile every priority address with both the audit and the actual final list."""
    membership = {a: g for g, spans in groups.items() for lo, hi in spans for a in range(lo, hi+1)}
    ranges = scope(groups)
    ends = [b for _, b in ranges]
    listed = []
    for line in (folder / 'ipv4.txt').read_text('ascii').splitlines():
        n = ip.IPv4Network(line)
        listed.extend(clipped(int(n[0]), int(n[-1]), ranges, ends))
    included = {a for lo, hi in listed for a in range(lo, hi+1)}
    counts = {k: Counter(total=size(spans), included=0, excluded=0, observed=0, geofeed=0)
              for k, spans in groups.items()}
    by_result = defaultdict(list)
    with (folder / 'audit.tsv').open(encoding='ascii') as f:
        for r in csv.DictReader(f, delimiter='\t'):
            net = ip.IPv4Network(r['cidr'])
            for lo, hi in clipped(int(net[0]), int(net[-1]), ranges, ends):
                for a in range(lo, hi+1):
                    group = membership.pop(a, None)
                    inside = a in included
                    if not group or (r['decision'] in ('add', 'keep')) != inside:
                        raise ValueError('重点复核存在重复或与最终订阅不符')
                    stats = counts[group]
                    stats['included' if inside else 'excluded'] += 1
                    stats['observed'] += int(r['probes']) > 0
                    stats['geofeed'] += 'rir=' in r['providers']
                    key = (group, str(int(inside)), *(r[k] for k in HEADER[4:12]),
                           *origins.get(a, ('?', '?')))
                    by_result[key].append((a, a))
    if membership:
        raise ValueError('重点复核有地址未覆盖')
    rows = []
    for fields, items in by_result.items():
        # Keep every actual response tied to a single /32 even when counts agree.
        for block in cidrs(items if fields[HEADER.index('probes')-2] != '0' else merge(items), 4):
            n = ip.IPv4Network(block)
            rows.append((int(n[0]), '\t'.join([block, str(n.num_addresses), *fields])))
    out = ['\t'.join(HEADER)] + [s for _, s in sorted(rows)]
    (folder / 'recheck.tsv').write_bytes(encode(out))
    return counts


def finalize(folder, tmp, groups, generated_at):
    counts = report(folder, groups, asn_index(tmp / 'asn.tsv.gz', scope(groups)))
    path = folder / 'stats.json'
    data = json.loads(path.read_bytes())
    data['priority'] = {'baseline': '9174c6a', 'cohorts': counts, 'feed_generated_at': generated_at}
    data['input_sha256'].update({p: digest(tmp / p) for p in (*INPUTS, 'asn.tsv.gz')})
    data['input_sha256']['measured/priority.tsv'] = digest(TARGETS)
    data['sha256']['recheck.tsv'] = digest(folder / 'recheck.tsv')
    path.write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8', newline="\n")
