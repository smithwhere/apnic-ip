"""Apply exact, reversible cloud and public network checks to reviewed/."""
from __future__ import annotations

import csv
import hashlib
import ipaddress as ip
import json
from bisect import bisect_left
from collections import Counter, defaultdict
from pathlib import Path

from . import atlas, cloud
from .build_enhanced import size
from .build_precise import dbip_rows, iplocate_rows, read_input, subtract
from .build_reviewed import Locations, correct, encode, mmdb_rows, region_rows, visible
from .build_routing import cidrs, intersect, merge, read_networks
from .build_triple import digest

AUDIT = 'cidr\taddresses\tdecision\treason\tcn_votes\tnon_cn_votes\tproviders\tatlas\tprobes\trouted\tcn_registered_100_peers'
EVIDENCE = 'ip\tmeasurement\tprobe\tasn\tprobe_cc\tunix_time\trtt_ms\tconstraint'


def baseline(root):
    folder = root / 'reviewed'
    stats = json.loads((folder / 'stats.json').read_bytes())
    v4, v6 = (read_input(root, 'reviewed', v) for v in (4, 6))
    path = folder / 'audit.tsv'
    if digest(path) != stats['sha256']['audit.tsv']:
        raise ValueError('五库复核明细 SHA-256 不符')
    if (size(v4) != stats['ipv4']['addresses'] or size(v6) != int(stats['ipv6']['addresses'])
            or any(encode(cidrs(spans, v)) != (folder / f'ipv{v}.txt').read_bytes()
                   for v, spans in ((4, v4), (6, v6)))):
        raise ValueError('五库复核版无损还原失败')
    rows = defaultdict(list)
    end = -1
    with path.open(encoding='ascii') as data:
        for row in csv.DictReader(data, delimiter='\t'):
            net = ip.IPv4Network(row['cidr'])
            if (row['decision'] not in ('keep', 'remove', 'add', 'defer')
                    or int(net[0]) <= end or net.num_addresses != int(row['addresses'])):
                raise ValueError('五库复核明细边界错误')
            end = int(net[-1])
            rows[row['decision']].append((int(net[0]), end))
    for action, field in [('keep', 'kept'), ('remove', 'removed'), ('add', 'added'), ('defer', 'deferred')]:
        spans = merge(rows[action])
        inside = intersect(spans, v4)
        if (size(spans) != stats['ipv4'][field]
                or inside != (spans if action in ('keep', 'add') else [])):
            raise ValueError('五库复核明细与已发布地址不符')
    return v4, v6, merge(rows['keep'] + rows['defer']), stats


def locations(tmp, info, geo, scope):
    return [Locations(mmdb_rows(info, scope, ipinfo=True), scope),
            Locations(region_rows(tmp / 'r2.txt'), scope, 'ip2region'),
            Locations(dbip_rows(tmp / 'dbip.csv.gz'), scope, 'DB-IP'),
            Locations(iplocate_rows(tmp / 'iplocate.zip'), scope, 'IPLocate'),
            Locations(mmdb_rows(geo, scope), scope)]


def choose(inside, providers, votes, signal, routed, registered=False, widespread=False):
    """An observed hop never changes any IP other than that exact hop."""
    abstain = 'keep' if inside else 'defer'
    countries = {cc for _, cc in providers}
    if '?' in countries or len(countries) > 1:
        return abstain, 'cloud_conflict'
    if signal in ('conflict', 'crowded'):
        return abstain, 'incompatible_measurements'
    if not routed:
        return abstain, 'no_route'
    cc = next(iter(countries), None)
    cn = votes.count('CN')
    outside = 5 - cn - votes.count('?')
    if inside:
        if cc == 'CN' or signal in ('mainland', 'near_cn', 'compatible'):
            return abstain, 'mainland_evidence'
        if signal == 'outside_3' and outside >= 1:
            return 'remove', 'three_distant_sites'
        if signal == 'outside' and outside >= 2:
            return 'remove', 'measured_outside'
        if cc and outside >= 3 and votes.count(cc) >= 2 and cc in votes[:2]:
            return 'remove', 'provider_outside'
    else:
        if cc not in (None, 'CN') or signal in ('outside', 'outside_3', 'near_outside'):
            return abstain, 'outside_evidence'
        if cn >= 3 and 'CN' in votes[:2]:
            if signal == 'mainland':
                return 'add', 'measured_mainland'
            if cc == 'CN' and (any(name != 'rir' for name, _ in providers)
                               or (registered and widespread and cn >= 4)):
                return 'add', 'provider_mainland'
        if registered and cn == 5 and widespread:
            return 'add', 'unanimous_registered_routed'
        if registered and cn == 5 and signal == 'compatible':
            return 'add', 'registered_five_and_observed'
    return abstain, 'insufficient_evidence'


def constraints(samples):
    result = atlas.verdict(samples)
    if result == 'outside':
        return 'outside_3' if atlas.strong_outside(samples) else 'outside'
    if result in ('conflict', 'crowded', 'mainland'):
        return result
    sides = {atlas.side(x) for x in samples}
    if 'outside' in sides:
        return 'near_outside'
    if result == 'uncertain' and any(x.site.cc == 'CN' and x.ms < 10 for x in samples):
        return 'compatible'
    if 'mainland' in sides:
        return 'near_cn'
    return result


def candidates(base, pending, registered, claims, samples, widespread=(), priority=(), *, tracked=()):
    mainland = merge([r for (_, cc), spans in claims.items() if cc == 'CN' for r in spans])
    overseas = merge([r for (_, cc), spans in claims.items() if cc not in ('CN', '?') for r in spans])
    official = merge(intersect(base, overseas) + subtract(mainland, base))
    observed = [(a, a) for a, xs in samples.items() if len(xs) >= 2]
    # Work only with observed addresses in or near the current list and registration set.
    # No network or registration is expanded to all of its neighbours.
    inside = intersect(base, merge(observed))
    outside = subtract(merge(observed), base)
    new = []
    for lo, hi in inside:
        for a in range(lo, hi + 1):
            # Record vetoes even if this /32 has never been a candidate. Otherwise
            # a few probes in the next round could reverse a still-live veto.
            if atlas.verdict(samples[a]) in ('outside', 'crowded', 'conflict'):
                new.append((a, a))
    for lo, hi in outside:
        for a in range(lo, hi + 1):
            if any(x.site.cc == 'CN' and x.ms < 10 for x in samples[a]):
                signal = constraints(samples[a])
                if signal in ('mainland', 'crowded', 'conflict') or (
                        signal == 'compatible' and intersect([(a, a)], registered)):
                    new.append((a, a))
    scope = merge(pending + official + new + list(widespread) + list(priority) + list(tracked))
    if size(scope) > size(base) // 100:
        raise ValueError('实测复核范围超过五库复核版 IPv4 的 1%')
    return scope


def segments(scope, base, registered, routes, claims, samples, widespread=()):
    """Split on every evidence boundary; a measured IP always forms a singleton."""
    marks = defaultdict(list)
    def mark(spans, key):
        for lo, hi in intersect(scope, spans):
            marks[lo].append((key, True))
            marks[hi + 1].append((key, False))

    for ranges, label in [(scope, 'scope'), (base, 'inside'), (registered, 'registered'),
                          (routes, 'routed'), (widespread, 'widespread')]:
        mark(ranges, label)
    for source, spans in claims.items():
        mark(spans, source)
    ends = [hi for _, hi in scope]
    for addr in samples:
        i = bisect_left(ends, addr)
        if i < len(scope) and scope[i][0] <= addr:
            marks.setdefault(addr, [])
            marks.setdefault(addr + 1, [])
    state = set()
    prev = 0
    for start, updates in sorted(marks.items()):
        if 'scope' in state:
            providers = sorted(s for s in state if isinstance(s, tuple))
            yield (prev, start - 1, 'inside' in state, 'registered' in state, 'routed' in state,
                   providers, 'widespread' in state)
        for key, begin in updates:
            if begin:
                state.add(key)
            else:
                state.remove(key)
        prev = start
    if state:
        raise ValueError('未闭合的复核区间')


def assess(scope, base, registered, routes, claims, samples, dbs, widespread=()):
    by_action = defaultdict(list)
    reasons = Counter()
    signals = Counter()
    audit, evidence = [AUDIT], [EVIDENCE]
    multi = 0
    parts = segments(scope, base, registered, routes, claims, samples, widespread)
    for lo, hi, inside, reg, routed, providers, broad in parts:
        obs = sorted(samples.get(lo, []), key=lambda s: s.probe)
        signal = constraints(obs)
        if obs:
            if lo != hi:
                raise ValueError('禁止跨地址使用实测结果')
            multi += int(atlas.independent(obs))
            for s in obs:
                evidence.append(f"{ip.IPv4Address(lo)}\t{s.msm}\t{s.probe}\t{s.site.asn}\t{s.site.cc or ''}"
                                f'\t{s.ts}\t{s.ms}\t{atlas.side(s)}')
        sources = ','.join(f'{name}={cc}' for name, cc in providers) or '-'
        while lo <= hi:
            votes, limits = zip(*(db.lookup(lo, hi) for db in dbs))
            last = min(limits)
            action, reason = choose(inside, providers, votes, signal, routed, reg, broad)
            by_action[action].append((lo, last))
            signals[signal] += last - lo + 1
            reasons[reason] += last - lo + 1
            cn = votes.count('CN')
            other = len(votes) - cn - votes.count('?')
            for n in map(ip.IPv4Network, cidrs([(lo, last)], 4)):
                audit.append(f'{n}\t{n.num_addresses}\t{action}\t{reason}\t{cn}\t{other}'
                             f'\t{sources}\t{signal}\t{len(obs)}\t{int(routed)}\t{int(broad)}')
            lo = last + 1
    if (sum(reasons.values()) != size(scope)
            or merge(by_action['keep'] + by_action['remove']) != intersect(scope, base)
            or merge(by_action['add'] + by_action['defer']) != subtract(scope, base)):
        raise ValueError('实测复核范围与明细不符')
    counts = {'candidates': size(scope), 'observed': size(scope) - signals['unseen'],
              'multisite': multi, 'signals': dict(signals), 'reasons': dict(reasons)}
    return merge(by_action['remove']), merge(by_action['add']), counts, audit, evidence


def build(root: Path, tmp: Path, info, geo, samples, meta, week, *, claims=None, priority=()):
    base, v6, pending, source = baseline(root)
    registered = merge(read_networks(root / 'apnic/CN/ipv4.txt', 4)[4])
    if claims is None:
        claims = cloud.claims(tmp)
    widespread = visible(tmp / 'ris4.gz', subtract(registered, base), min_peers=100)
    # Track evidence, not decisions: collect() has already revalidated samples.
    # A changed verdict must not erase still-live historical observations.
    previous = {int(ip.IPv4Address(row['ip'])) for row in atlas.history_rows(root / 'measured')}
    tracked = [(a, a) for a in previous if samples.get(a)]
    scope = candidates(base, pending, registered, claims, samples, widespread, priority,
                       tracked=tracked)
    routes = visible(tmp / 'ris4.gz', scope)
    dbs = locations(tmp, info, geo, scope)
    removed, added, counts, audit, evidence = assess(
        scope, base, registered, routes, claims, samples, dbs, widespread)
    counts['cn_registered_100_peers'] = size(widespread)
    seen = merge([(a, a) for a in samples])
    multi = merge([(a, a) for a, obs in samples.items() if atlas.independent(obs)])
    counts['pending_observed'] = size(intersect(pending, seen))
    counts['pending_multisite'] = size(intersect(pending, multi))
    if (size(intersect(scope, seen)) != counts['observed']
            or size(intersect(scope, multi)) != counts['multisite']):
        raise ValueError('实测覆盖计数不一致')
    if size(removed) + size(added) > size(base) // 1000:
        raise ValueError('单次增删超过五库复核版的千分之一')
    v4, total = correct(base, removed, added)
    v6 = cidrs(v6, 6)
    combined = [f'IP-CIDR,{net}' for net in v4] + [f'IP-CIDR6,{net}' for net in v6]
    files = {'ipv4.txt': encode(v4), 'ipv6.txt': encode(v6), 'CN.list': encode(combined),
             'removed.txt': encode(cidrs(removed, 4)), 'added.txt': encode(cidrs(added, 4)),
             'audit.tsv': encode(audit), 'observations.tsv': encode(evidence)}
    inputs = ['ipinfo.mmdb', 'r2.txt', 'country.mmdb', 'dbip.csv.gz', 'iplocate.zip',
              'ris4.gz', 'aws.csv', 'hw.csv', 'zen.csv', 'cf.json', *cloud.FEEDS, 'azure.json',
              'probes.bz2', *(f'atlas-{m}.json' for m in atlas.TOPOLOGY)]
    if priority:
        inputs.extend(f'earlier/atlas-{m}.json' for m in atlas.TOPOLOGY)
    # Keep hashes of the unmodified source responses alongside a reassembled window.
    for window in (tmp, tmp / 'earlier'):
        inputs.extend(p.relative_to(tmp).as_posix() for p in sorted(window.glob('atlas-*-part*.json')))
    stats = {'reviewed_sha256': source['sha256'], 'azure_week': week, 'atlas': meta,
             'input_sha256': {'apnic/CN/ipv4.txt': digest(root / 'apnic/CN/ipv4.txt'),
                              **{key: digest(tmp / key) for key in inputs}},
             'ipv4': {'input_addresses': size(base), 'from_reviewed_pending': size(pending),
                      **counts, 'removed': size(removed), 'added': size(added),
                      'addresses': total, 'cidrs': len(v4)},
             'ipv6': {**source['ipv6'], 'source': 'reviewed/ipv6.txt'},
             'total_rules': len(combined),
             'sha256': {k: hashlib.sha256(v).hexdigest() for k, v in files.items()}}
    folder = root / 'measured'
    folder.mkdir(exist_ok=True)
    for name, data in files.items():
        (folder / name).write_bytes(data)
    (folder / 'stats.json').write_text(json.dumps(stats, indent=2) + '\n', encoding='utf-8', newline="\n")
    return stats
