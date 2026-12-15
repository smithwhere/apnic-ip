"""Independent checks on the bytes to publish, after all generators have finished."""
from __future__ import annotations

import csv
import ipaddress as ip
from collections import Counter, defaultdict
from pathlib import Path

from .build_enhanced import size
from .build_precise import guard_coverage, subtract
from .build_routing import cidrs, intersect, merge, public_network


def read_cidrs(path: Path, version: int, *, allocation=False, allow_empty=False):
    """Parse every line including the family, order, boundaries and LF encoding."""
    data = path.read_bytes()
    if (not data and not allow_empty) or (data and not data.endswith(b'\n')) or b'\r' in data:
        raise ValueError(f'{path} 为空或换行符异常')
    lines = data.decode('ascii').splitlines()
    spans = []
    for value in lines:
        net = ip.ip_network(value, strict=True)
        lo, hi = int(net.network_address), int(net.broadcast_address)
        if (net.version != version or str(net) != value or not net.prefixlen
                or (not allocation and not public_network(net))
                or (spans and lo <= spans[-1][1])):
            raise ValueError(f'{path} 无效、非公网、重复或乱序的地址段 {value}')
        spans.append((lo, hi))
    merged = merge(spans)
    if not allocation and cidrs(merged, version) != lines:
        raise ValueError(f'{path} 未按最小 CIDR 集合聚合')
    return merged, len(lines)


def audit_changes(folder, before, after, stats):
    removed, added = subtract(before, after), subtract(after, before)
    for key, expected in [('removed', removed), ('added', added)]:
        actual, _ = read_cidrs(folder / f'{key}.txt', 4, allow_empty=True)
        if actual != expected or stats[key] != size(expected):
            raise ValueError(f'{folder.name} {key} 与实际地址差集不符')

    groups, reasons = defaultdict(list), Counter()
    with (folder / 'audit.tsv').open(encoding='ascii', newline='') as fh:
        rows = csv.DictReader(fh, delimiter='\t')
        end = -1
        for row in rows:
            net = ip.IPv4Network(row['cidr'])
            action = row['decision']
            if (action not in ('add', 'remove', 'keep', 'defer') or int(net[0]) <= end
                    or net.num_addresses != int(row['addresses'])):
                raise ValueError(f'{folder.name} 复核明细范围异常')
            end = int(net[-1])
            groups[action].append((int(net[0]), end))
            reasons[row['reason']] += net.num_addresses
    if (merge(groups['remove']) != removed or merge(groups['add']) != added
            or subtract(groups['keep'], after) or intersect(groups['defer'], before)
            or dict(reasons) != stats['reasons']):
        raise ValueError(f'{folder.name} 复核明细与订阅或统计不符')
    if folder.name == 'reviewed':
        if size(groups['keep']) != stats['kept'] or size(groups['defer']) != stats['deferred']:
            raise ValueError('五库待决计数异常')
    elif sum(reasons.values()) != stats['candidates']:
        raise ValueError('实测候选计数异常')


def verify_sets(root: Path, stats: dict, previous: Path | None = None):
    """Compare complete address sets. No inference from matching file hashes alone."""
    for v in (4, 6):
        key = f'ipv{v}'
        filename = key + '.txt'
        ranges = {}
        for name in ('apnic/ALL', 'apnic/CN', *stats):
            path = Path(name) / filename
            allocation = name.startswith('apnic/')
            spans, count = read_cidrs(root / path, v, allocation=allocation)
            ranges[name] = spans
            if previous is not None and (previous / path).exists():
                old, _ = read_cidrs(previous / path, v, allocation=allocation)
                guard_coverage(v, size(spans), size(old), f'{name} 相比上一版')
            if not allocation:
                data = stats[name][key]
                if (count != data['cidrs'] or ('addresses' in data and size(spans) != int(data['addresses']))):
                    raise ValueError(f'{name} {key} 统计与文件不一致')

        for child, parent in [('apnic/CN', 'apnic/ALL'), ('rules', 'precise'),
                              ('precise', 'enhanced'), ('verified', 'precise'),
                              ('triple', 'verified')]:
            if subtract(ranges[child], ranges[parent]):
                raise ValueError(f'{child} {key} 超出 {parent} 范围')
        for name, parent in [('precise', 'enhanced'), ('verified', 'precise'),
                             ('triple', 'verified'), ('reviewed', 'triple'),
                             ('measured', 'reviewed')]:
            before, after = ranges[parent], ranges[name]
            data = stats[name][key]
            if name in ('verified', 'triple'):
                guard_coverage(v, size(after), size(before), f'{name} 相对 {parent}')
            if name in ('precise', 'verified', 'triple'):
                if size(before) - size(after) != int(data['excluded_addresses']):
                    raise ValueError(f'{name} {key} 剔除统计异常')
            elif v == 4:
                audit_changes(root / name, before, after, data)
            if 'input_addresses' in data and int(data['input_addresses']) != size(before):
                raise ValueError(f'{name} {key} 输入统计异常')
            if name != 'precise' and stats[name][parent + '_sha256'][filename] != stats[parent]['sha256'][filename]:
                raise ValueError(f'{name} {filename} 与上游 SHA-256 不符')
