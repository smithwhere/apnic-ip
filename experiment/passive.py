"""Paired 2/4-window experiment. Never install either staging tree or contact candidate IPs."""
from __future__ import annotations

import csv
import gzip
import ipaddress as ip
import json
import shutil
import sys
import tempfile
import time
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from statistics import median

from scripts import atlas, build_all as builds, build_measured as measured, recheck
from scripts.build_routing import ROOT, guard_counts
from scripts.build_triple import digest

START = date(2026, 12, 17)
DAYS = [(START + timedelta(days=i)).isoformat() for i in range(7)]
TZ = timezone(timedelta(hours=8))
OUT = ROOT / 'experiment/results'
ARMS = ('base', 'trial')
LEDGER = ('observations.tsv', 'stats.json')
GROUPS = tuple(recheck.EXPECTED)
METRICS = ('addresses', 'observed', 'multisite', 'directional', 'partial', 'conflicts',
           'pairs', 'new', 'lost', 'expired', 'provider_hits', 'valid_provider',
           'missing', 'stale', 'rejected', 'unknown', 'provider_conflict', 'veto',
           'changes', 'cn100', 'listed')


def read_json(path):
    return json.loads(path.read_bytes())


def save_json(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + '\n',
                    encoding='utf-8')


def feed_diagnostics(tmp, priority, when):
    """Classify only intersections in the already validated snapshot. No URL is fetched."""
    ends = [hi for _, hi in priority]
    flags = defaultdict(set)
    with gzip.open(tmp / 'geofeed.csv.gz', 'rt', encoding='utf-8-sig', newline='') as stream:
        for row in csv.DictReader(stream, strict=True):
            if ':' in row['prefix']:
                continue
            net = ip.IPv4Network(row['prefix'])
            for lo, hi in recheck.clipped(int(net[0]), int(net[-1]), priority, ends):
                if recheck.claim(row, net, when) != '?':
                    continue
                if not recheck.recent(row['fetched_at'], when):
                    reason = 'stale'
                elif (row['flags'] or not row['url'].lower().startswith('https://')
                      or row['bgp_valid'] == 'false' or net.prefixlen < 8
                      or (row['signed'] == 'true' and row['signature_valid'] != 'true')
                      or row['rir'].upper() not in {'APNIC', 'RIPE', 'LACNIC', 'AFRINIC'}
                      or not net.subnet_of(ip.IPv4Network(row['inetnum']))):
                    reason = 'rejected'
                else:
                    reason = 'unknown'
                for address in range(lo, hi+1):
                    flags[address].add(reason)
    return flags


def provider_status(providers, flags):
    if providers == '-':
        return 'missing'
    codes = {item.split('=')[1] for item in providers.split(',')}
    if len(codes - {'?'}) > 1:
        return 'provider_conflict'
    if '?' in codes:
        return next((v for v in ('stale', 'rejected') if v in flags), 'unknown')
    return 'valid_provider'


def extra_window(folder, now, end, places, focus):
    """One bounded public results window. Repeat replies, second RTT and site filters are unchanged."""
    folder.mkdir()
    best = defaultdict(dict)
    counts = {}
    for msm in atlas.TOPOLOGY:
        rows = atlas.records(folder, msm, end)
        count = 0
        for row in rows:
            for address, sample in atlas.replies(row, places, now, msm, window_end=end):
                count += 1
                if address in focus:
                    old = best[address].get(sample.probe)
                    if old is None or sample.ms < old.ms:
                        best[address][sample.probe] = sample
        del rows
        guard_counts('extra Atlas '+str(msm), count, 5000)
        counts[msm] = count
    files = sorted(folder.glob('atlas-*.json'))
    return best, {'utc': [end-1800, end], 'valid_hops': counts,
                  'bytes': sum(p.stat().st_size for p in files if '-part' not in p.name),
                  'sha256': {p.name: digest(p) for p in files}}


def overlay(seen, fresh):
    """Keep the newest window per exact (IP, probe), even when an older RTT was lower."""
    for address, probes in fresh.items():
        for probe, sample in probes.items():
            old = seen[address].get(probe)
            if old is None or sample.ts > old.ts:
                seen[address][probe] = sample


def extend(tmp, previous, now, places, focus, baseline, meta):
    seen = defaultdict(dict)
    atlas.history(previous, places, now, seen)
    # Non-focus data stay identical. Only this round's shared windows seed the trial.
    for key in list(seen):
        if key not in focus:
            del seen[key]
    windows = (meta['window_utc'], meta['priority_window_utc'])
    for address, samples in baseline.items():
        key = str(ip.IPv4Address(address))
        if key in focus:
            overlay(seen, {key: {s.probe: s for s in samples
                                 if any(start <= s.ts < stop for start, stop in windows)}})
    extra = {}
    for hours in (12, 18):
        end = windows[0][1] - hours * 3600
        values, stats = extra_window(tmp / f'offset-{hours}', now, end, places, focus)
        before = len(seen)
        overlay(seen, values)
        stats['newly_seen'] = len(seen) - before
        stats['matched_pairs'] = sum(len(v) for v in values.values())
        extra[str(hours)] = stats
    result = {address: samples for address, samples in baseline.items()
              if str(ip.IPv4Address(address)) not in focus}
    result.update({int(ip.IPv4Address(k)): list(v.values()) for k, v in seen.items() if v})
    return result, extra


def stage_at(root, previous):
    root.mkdir()
    for name in ('rules', 'enhanced'):
        (root / name).mkdir()
        for item in builds.DATA[:2]:
            shutil.copyfile(ROOT / name / item, root / name / item)
    (root / 'measured').mkdir()
    for name in LEDGER:
        shutil.copyfile(previous / name, root / 'measured' / name)


def upstream(stage, tmp, month, info, geo):
    """The production builders run once. All output stays inside TemporaryDirectory."""
    builds.apnic.build(stage, tmp / 'delegated')
    for builder in (builds.routing, builds.enhanced, builds.precise, builds.verified):
        builder.build(stage, tmp, month)
    builds.triple.build(stage, tmp, geo)
    builds.reviewed.build(stage, tmp, info, geo)


def read_table(path):
    with path.open(encoding='ascii', newline='') as f:
        yield from csv.DictReader(f, delimiter='\t')


def table(path, fields, rows):
    with path.open('w', encoding='utf-8', newline='') as stream:
        writer = csv.writer(stream, delimiter='\t', lineterminator='\n')
        writer.writerow(fields)
        writer.writerows(rows)


def describe(folder, previous, samples, flags, now, arm, asns, prefixes, sites):
    prior = {}
    for row in atlas.ledger(previous):
        key = int(ip.IPv4Address(row['ip']))
        prior[key] = max(prior.get(key, 0), int(row['unix_time']))
    totals = defaultdict(Counter)
    covered = set()
    for row in read_table(folder / 'recheck.tsv'):
        group, asn = row['cohort'], row['asn']
        block = ip.IPv4Network(row['cidr'])
        for a in range(int(block[0]), int(block[-1])+1):
            obs = samples.get(a, [])
            if a in covered or len(obs) != int(row['probes']) or (obs and block.prefixlen != 32):
                raise ValueError('复核样本未逐地址对齐')
            covered.add(a)
            signal = row['atlas']
            reason = row['reason']
            status = provider_status(row['providers'], flags.get(a, ()))
            multi = bool(obs) and atlas.independent(obs)
            if obs:
                sites.append([arm, group, str(ip.IPv4Address(a)), asn, signal, len(obs),
                              len({x.site.asn for x in obs}), int(multi),
                              sum(atlas.side(x) == 'mainland' for x in obs),
                              sum(atlas.side(x) == 'outside' for x in obs),
                              max(x.ts for x in obs) + atlas.MAX_AGE, reason])
            inc = Counter(addresses=1, observed=int(bool(obs)), pairs=len(obs),
                          multisite=int(multi), listed=int(row['listed']),
                          cn100=int(row['cn_registered_100_peers']),
                          provider_hits=int(status != 'missing'),
                          directional=int(signal in ('outside', 'outside_3', 'mainland')),
                          partial=int(signal in ('near_outside', 'near_cn')),
                          conflicts=int(signal in ('crowded', 'conflict')),
                          new=int(bool(obs) and a not in prior),
                          lost=int(not obs and a in prior),
                          expired=int(not obs and a in prior and now-prior[a] > atlas.MAX_AGE),
                          veto=int(reason in ('outside_evidence', 'mainland_evidence',
                                              'cloud_conflict', 'incompatible_measurements')),
                          changes=int(reason in ('provider_outside', 'measured_outside',
                                      'three_distant_sites', 'unanimous_registered_routed',
                                      'provider_mainland', 'measured_mainland',
                                      'registered_five_and_observed')))
            inc[status] += 1
            totals[group].update(inc)
            asns[arm, group, asn, row['asn_cc']].update(inc)
            prefixes[arm, group, ORIGINAL[a]].update(inc)
    if covered != ORIGINAL.keys():
        raise ValueError('重点范围不完整')
    stats = read_json(folder / 'stats.json')['priority']['cohorts']
    for group, expected in recheck.EXPECTED.items():
        v = totals[group]
        if (v['addresses'], v['observed'], v['listed']) != (
                expected, stats[group]['observed'], stats[group]['included']):
            raise ValueError('分组统计与审计不符')
    return {g: {key: totals[g][key] for key in METRICS} for g in GROUPS}


def originals():
    recheck.targets()
    return {a: r['cidr'] for r in read_table(recheck.TARGETS)
            for net in [ip.IPv4Network(r['cidr'])]
            for a in range(int(net[0]), int(net[-1])+1)}


ORIGINAL = originals()


def aggregate(path, keys, counters):
    table(path, [*keys, *METRICS],
          [(*k, *(v[m] for m in METRICS)) for k, v in sorted(counters.items())])


def medians(days):
    return {g: {m: median(d['trial'][g][m] - d['base'][g][m] for d in days)
                for m in ('observed', 'multisite', 'valid_provider', 'directional')}
            for g in ('suspect', 'gap')}


def summary(days, day):
    days = sorted(days, key=lambda r: r['day'])
    labels = {'suspect': '疑似误纳', 'gap': '疑似漏纳', 'hop': '跳点对照'}
    missing = [s for s in DAYS if s <= day and s not in {d['day'] for d in days}]
    lines = ['# 重点 IPv4 被动证据试验', '',
             f'有效对照 {len(days)} / 7 天。缺失日期为 {", ".join(missing) or "无"}。',
             '表内配对数字依次为基线和试验。厂商命中仅计无冲突的明确声明，判定仍需满足原有条件。', '',
             '| 北京日期 | 分组 | 观测 IP | 独立多地 | 方向明确 | 厂商命中 | 冲突或过密 | 增删 |',
             '|---|---|---:|---:|---:|---:|---:|---:|']
    for d in days:
        for g in GROUPS:
            pairs = [str(d['base'][g][k])+' / '+str(d['trial'][g][k]) for k in
                     ('observed', 'multisite', 'directional', 'valid_provider', 'conflicts', 'changes')]
            lines.append('| '+' | '.join([d['day'], labels[g], *pairs])+' |')
    delta = medians(days)
    lines.extend(['', '## 每日配对差值的中位数', ''])
    for group, v in delta.items():
        lines.append(f"- {labels[group]}的观测地址 {v['observed']:+g}，独立多地 {v['multisite']:+g}，"
                     f"明确厂商声明 {v['valid_provider']:+g}，方向明确 {v['directional']:+g}。")
    values = [v[k] for v in delta.values() for k in ('multisite', 'valid_provider')]
    verdict = '未收齐七个有效日，暂不评价。'
    if len(days) == 7:
        verdict = ('覆盖指标达到预设条件，待人工复审。' if min(values) >= 0 and max(values) > 0
                   else '未达到覆盖改善条件。')
    lines += ['', verdict + ' 试验不会更新订阅或合并主分支。', '',
              '详见各日期目录下的 report.json、asn.tsv、prefixes.tsv、sites.tsv 和两组逐段复核表。']
    return '\n'.join(lines)+'\n'


def pending(day, existing, today):
    if day != today or day not in DAYS or day in existing or any(k >= day for k in existing):
        raise ValueError('只接受试验期内当日的一次顺序写入')


def compare(tmp, scratch, output, previous):
    import maxminddb
    begin = time.monotonic()
    groups = recheck.targets()
    priority = recheck.scope(groups)
    focus = {str(ip.IPv4Address(a)) for a in ORIGINAL}
    stages = {arm: scratch / arm for arm in ARMS}
    stage_at(stages['base'], previous['base'])
    month, week = builds.snapshot(tmp)
    claims = builds.cloud.claims(tmp)
    report = {'day': output.name, 'priority_sha256': recheck.TARGET_SHA256}
    asns, prefixes, sites = defaultdict(Counter), defaultdict(Counter), []
    with maxminddb.open_database(str(tmp / 'country.mmdb')) as geo, \
            maxminddb.open_database(str(tmp / 'ipinfo.mmdb')) as info:
        upstream(stages['base'], tmp, month, info, geo)
        shutil.copytree(stages['base'], stages['trial'])
        for name in LEDGER:
            shutil.copyfile(previous['trial'] / name, stages['trial'] / 'measured' / name)
        when = datetime.now(timezone.utc)
        feeds, generated = recheck.feeds(tmp, priority, now=when)
        claims.update(feeds)
        flags = feed_diagnostics(tmp, priority, when)
        now = int(time.time())
        report['as_of'] = now
        snapshot = atlas.probes(tmp, now)
        baseline, meta = atlas.collect(tmp, now, previous['base'], priority=priority,
                                       probe_snapshot=snapshot)
        report['shared_seconds'] = round(time.monotonic()-begin, 2)
        started = time.monotonic()
        trial, extra = extend(tmp, previous['trial'], now, snapshot[1], focus, baseline, meta)
        report['extra_seconds'] = round(time.monotonic()-started, 2)
        report['extra_windows'] = extra
        report['shared_atlas_bytes'] = sum((p / f'atlas-{m}.json').stat().st_size
                                          for p in (tmp, tmp / 'earlier') for m in atlas.TOPOLOGY)
        report['window_utc'] = meta['window_utc']
        report['priority_window_utc'] = meta['priority_window_utc']
        input_hashes = []
        for arm, samples in [('base', baseline), ('trial', trial)]:
            stage = stages[arm]
            folder = stage / 'measured'
            start = time.monotonic()
            evidence = meta if arm == 'base' else {
                'shared': meta, 'extra': extra, 'public_ips': len(trial)}
            measured.build(stage, tmp, info, geo, samples, evidence, week,
                           claims=claims, priority=priority)
            recheck.finalize(folder, tmp, groups, generated)
            builds.check(stage, previous=ROOT)
            stats = read_json(folder / 'stats.json')
            input_hashes.append(stats['input_sha256'])
            report[arm] = describe(folder, previous[arm], samples, flags, now, arm,
                                   asns, prefixes, sites)
            for filename in (*LEDGER, 'recheck.tsv'):
                shutil.copyfile(folder / filename, output / f'{arm}-{filename}')
            report[arm+'_seconds'] = round(time.monotonic()-start, 2)
        if input_hashes[0] != input_hashes[1]:
            raise ValueError('两组共用输入不一致')
        # Any membership discrepancy must be confined to actual responding priority IPs.
        def included(arm):
            return measured.merge(measured.read_networks(stages[arm] / 'measured/ipv4.txt', 4)[4])
        b, t = map(included, ARMS)
        difference = measured.subtract(b, t) + measured.subtract(t, b)
        for lo, hi in difference:
            if any(a not in ORIGINAL or not (trial.get(a) or baseline.get(a))
                   for a in range(lo, hi+1)):
                raise ValueError('差异超出实际观测的重点地址')
        report['membership_differences'] = sum(hi-lo+1 for lo, hi in difference)
    aggregate(output / 'asn.tsv', ['arm', 'cohort', 'asn', 'asn_cc'], asns)
    aggregate(output / 'prefixes.tsv', ['arm', 'cohort', 'cidr'], prefixes)
    table(output / 'sites.tsv', ['arm', 'cohort', 'ip', 'origin_asn', 'signal', 'probes',
                                 'probe_asns', 'multisite', 'mainland', 'outside',
                                 'last_expiry_utc', 'reason'], sites)
    report['seconds'] = round(time.monotonic()-begin, 2)
    report['files'] = {p.name: digest(p) for p in output.iterdir()}
    save_json(output / 'report.json', report)
    return report


def run(day):
    today = datetime.now(TZ).date().isoformat()
    existing = [key for key in DAYS if (OUT / key).exists()]
    pending(day, existing, today)
    if (ROOT / f'experiment/requests/{day}.txt').read_text().strip() != day:
        raise ValueError('日期请求不匹配')
    history = []
    for key in existing:
        rec = read_json(OUT / key / 'report.json')
        if (rec['day'] != key or rec['priority_sha256'] != recheck.TARGET_SHA256 or
                any(digest(OUT / key / p) != v for p, v in rec['files'].items())):
            raise ValueError('既往试验摘要有误')
        history.append(rec)
    with tempfile.TemporaryDirectory(dir=ROOT, prefix='.passive-') as work:
        scratch = Path(work)
        previous = {}
        for arm in ARMS:
            ledger = scratch / ('previous-'+arm)
            ledger.mkdir()
            for p in LEDGER:
                src = OUT / existing[-1] / f'{arm}-{p}' if existing else ROOT / 'measured' / p
                shutil.copyfile(src, ledger / p)
            previous[arm] = ledger
        tmp, output = scratch / 'inputs', scratch / day
        tmp.mkdir()
        output.mkdir()
        history.append(compare(tmp, scratch, output, previous))
        text = summary(history, day)
        OUT.mkdir(exist_ok=True)
        output.rename(OUT / day)
        (OUT / 'summary.md').write_text(text, encoding='utf-8')
        print(text)


if __name__ == '__main__':
    run(sys.argv[1])
