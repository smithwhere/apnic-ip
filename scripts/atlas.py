"""Read existing RIPE Atlas public observations only. Never send traffic to candidates."""
from __future__ import annotations

import bz2
import csv
import hashlib
import ipaddress as ip
import json
import math
import subprocess
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from itertools import combinations
from pathlib import Path
from typing import NamedTuple

from .build_routing import download, guard_counts

API = 'https://atlas.ripe.net/api/v2/measurements/'
ARCHIVE = 'https://ftp.ripe.net/ripe/atlas/probes/archive/'
# Built-in multi-target IPv4 measurements. Both sample Internet topology every 15 min.
TOPOLOGY = (5051, 5151)
MAX_AGE = 72 * 3600
MAX_WINDOW_BYTES = 384 * 1024**2


class Site(NamedTuple):
    asn: int
    lat: float
    lon: float
    cc: str | None


class Sample(NamedTuple):
    site: Site
    probe: int
    msm: int
    ts: int
    ms: float


def probes(tmp: Path, now: int):
    date = datetime.fromtimestamp(now, timezone.utc).date()
    path = tmp / 'probes.bz2'
    for age in (1, 2):
        day = date - timedelta(days=age)
        url = ARCHIVE + day.strftime('%Y/%m/%Y%m%d.json.bz2')
        try:
            download(url, path)
            break
        except subprocess.CalledProcessError:
            if age == 2:
                raise
    places = {}
    with bz2.open(path, 'rt') as stream:
        for p in json.load(stream)['objects']:
            lat, lon = p.get('latitude'), p.get('longitude')
            if (not p.get('is_public') or p['status'] != 1 or not p.get('asn_v4')
                    or lat is None or lon is None or not (-90 <= lat <= 90 and -180 <= lon <= 180)
                    or (not lat and not lon) or 'system-auto-geoip' in p.get('tags', [])):
                continue
            places[p['id']] = Site(p['asn_v4'], lat, lon, p.get('country_code'))
    print('Atlas probe snapshot', day, len(places), flush=True)
    guard_counts('可定位的 Atlas 探针', len(places), 1000)
    return day.isoformat(), places


def fetch_window(path: Path, msm: int, start: int, stop: int):
    url = f'{API}{msm}/results/?start={start}&stop={stop}&format=json'
    subprocess.run(['curl', '--fail', '--silent', '--show-error', '--location', '--compressed',
                    '--proto', '=https', '--retry', '2', '--retry-max-time', '90', '--max-time', '140',
                    '--connect-timeout', '15', '--max-filesize', str(MAX_WINDOW_BYTES),
                    '--output', str(path), url], check=True)
    if path.stat().st_size > MAX_WINDOW_BYTES:
        raise ValueError('Atlas 时间窗口数据量异常')
    rows = json.loads(path.read_bytes())
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise ValueError('Atlas 时间窗口响应格式异常')
    return rows


def records(tmp: Path, msm: int, now: int):
    path = tmp / f'atlas-{msm}.json'
    start = now - 1800
    try:
        return fetch_window(path, msm, start, now)
    except subprocess.CalledProcessError as error:
        # Partial transfer, timeout, empty reply, receive or HTTP/2 stream failure.
        # Do not retry permanent HTTP errors or local write/size failures.
        if error.returncode not in (18, 28, 52, 56, 92):
            raise
    except (json.JSONDecodeError, UnicodeDecodeError):
        pass
    path.unlink(missing_ok=True)
    print(f'Atlas {msm} 下载中断，按 10 分钟分段重取同一窗口', flush=True)
    rows, total = [], 0
    for i, lo in enumerate(range(start, now, 600)):
        part = tmp / f'atlas-{msm}-part{i}.json'
        chunk = fetch_window(part, msm, lo, lo + 600)
        total += part.stat().st_size
        if total > MAX_WINDOW_BYTES:
            raise ValueError('Atlas 分段总数据量异常')
        # A server may include the stop instant in both adjacent responses.
        valid = [r for r in chunk if type(r.get('timestamp')) is int and lo <= r['timestamp'] < lo + 600
                 and r.get('msm_id') == msm and r.get('af') == 4 and r.get('type') == 'traceroute']
        if not valid:
            raise ValueError(f'Atlas {msm} 分段缺少有效记录')
        rows.extend(valid)
    path.write_bytes(json.dumps(rows, separators=(',', ':'), ensure_ascii=False).encode('utf-8'))
    return rows


def replies(row, places, now, msm, *, window_end=None):
    probe = row.get('prb_id')
    ts = row.get('timestamp', 0)
    end = now if window_end is None else window_end
    if type(ts) is not int or not end - 1800 <= ts < end:
        return
    if (probe not in places or row.get('af') != 4 or row.get('msm_id') != msm
            or row.get('type') != 'traceroute' or not 0 <= now - ts <= 86400):
        return
    for hop in row.get('result') or ():
        values = defaultdict(list)
        for reply in hop.get('result') or ():
            addr, ms = reply.get('from'), reply.get('rtt')
            if (not addr or 'err' in reply or 'late' in reply or 'dup' in reply
                    or type(ms) not in (float, int) or not 0 < ms < 1000):
                continue
            values[addr].append(ms)
        for addr, rtts in values.items():
            if len(rtts) >= 2:
                # Two independent replies from this exact hop. Never use a lone minimum.
                yield addr, Sample(places[probe], probe, msm, ts, sorted(rtts)[1])


def history_rows(folder):
    """Prefer the last release. A verified older ledger may fill missing probe IDs."""
    if not folder:
        return
    if (folder / 'stats.json').exists():
        yield from ledger(folder)
    recovery = folder / 'backfill'
    if recovery.is_dir():
        yield from ledger(recovery)


def ledger(folder):
    path = folder / 'observations.tsv'
    expected = json.loads((folder / 'stats.json').read_bytes())['sha256'][path.name]
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError('历史观测记录 SHA-256 校验失败')
    yield from csv.DictReader(data.decode('ascii').splitlines(), delimiter='\t')


def history(folder, places, now, seen):
    """Carry forward only recent, still verifiable samples, never earlier decisions."""
    retained = 0
    for row in history_rows(folder):
        probe, ts = int(row['probe']), int(row['unix_time'])
        site = places.get(probe)
        # Legacy ledgers wrote a missing country as the literal string "None".
        cc = '' if row['probe_cc'] == 'None' else row['probe_cc']
        if (not site or not 0 <= now - ts <= MAX_AGE or site.asn != int(row['asn'])
                or (site.cc or '') != cc):
            continue
        sample = Sample(site, probe, int(row['measurement']), ts, float(row['rtt_ms']))
        if (sample.msm not in TOPOLOGY or not 0 < sample.ms < 1000
                or side(sample) != row['constraint']):
            continue
        key = str(ip.IPv4Address(row['ip']))
        # Today's observation of the same address and probe supersedes the old one.
        if probe not in seen[key]:
            seen[key][probe] = sample
            retained += 1
    return retained


def collect(tmp: Path, now=None, previous=None, *, priority=(), probe_snapshot=None):
    now = now or int(time.time())
    date, places = probes(tmp, now) if probe_snapshot is None else probe_snapshot
    seen = defaultdict(dict)
    counts = {}
    used = set()
    end = (now // 900 - 1) * 900
    for msm in TOPOLOGY:
        rows = records(tmp, msm, end)
        total = 0
        for row in rows:
            for addr, sample in replies(row, places, now, msm, window_end=end):
                used.add(sample.probe)
                total += 1
                best = seen[addr].get(sample.probe)
                if not best or sample.ms < best.ms:
                    seen[addr][sample.probe] = sample
        print('Atlas', msm, 'traces', len(rows), 'repeated replies', total, flush=True)
        guard_counts('Atlas ' + str(msm), total, 5000)
        counts[str(msm)] = total
        del rows
    guard_counts('Atlas 有效探针', len(used), 500)
    # Extra non-overlapping window for the selected /32s only. A fresh result
    # always wins for the same address and probe. Repetition is not a new site.
    retained = history(previous, places, now, seen)
    extra = {}
    if priority:
        focus = {str(ip.IPv4Address(a)) for lo, hi in priority for a in range(lo, hi + 1)}
        earlier = tmp / 'earlier'
        earlier.mkdir()
        then = end - 6 * 3600
        additional = defaultdict(dict)
        for msm in TOPOLOGY:
            rows = records(earlier, msm, then)
            valid = 0
            for row in rows:
                for addr, sample in replies(row, places, now, msm, window_end=then):
                    valid += 1
                    if addr not in focus:
                        continue
                    present = seen[addr].get(sample.probe)
                    if not present or present.ts < sample.ts:
                        best = additional[addr].get(sample.probe)
                        if not best or sample.ms < best.ms:
                            additional[addr][sample.probe] = sample
            guard_counts('Atlas 重点窗口 ' + str(msm), valid, 5000)
            del rows
        extra = {'priority_window_utc': [then-1800, then],
                 'priority_supplemental_samples': sum(len(x) for x in additional.values())}
        for addr, values in additional.items():
            retained -= len(values.keys() & seen[addr].keys())
            seen[addr].update(values)
    if previous and (previous / 'backfill').is_dir():
        extra['backfill_sha256'] = hashlib.sha256((previous / 'backfill/observations.tsv').read_bytes()).hexdigest()
        print('Atlas checked recovery ledger', extra['backfill_sha256'], flush=True)
    public = {}
    for address, samples in seen.items():
        a = ip.IPv4Address(address)
        if a.is_global and not a.is_multicast:
            public[int(a)] = list(samples.values())
    return public, {'probe_archive': date, 'window_utc': [end-1800, end], 'probes': len(used), **extra,
                    'reused_samples': retained, 'public_ips': len(public),
                    'repeated_hops_by_measurement': counts}


def distance(a, b):
    """Great-circle distance in kilometres."""
    lat, lon = map(math.radians, a)
    lat2, lon2 = map(math.radians, b)
    x = math.sin((lat - lat2)/2)**2 + math.cos(lat)*math.cos(lat2)*math.sin((lon - lon2)/2)**2
    return 12742 * math.asin(min(1, math.sqrt(x)))


def radius(s: Sample):
    # Vacuum light speed, both directions, plus uncertainty in the probe location.
    return 150 * s.ms + 80


def position(sample):
    return sample.site.lat, sample.site.lon


def beyond_envelope(here, r):
    # Latitude bands padded beyond the mainland and Hainan. Test circles against
    # *every* rectangle, including bands on the other side of a boundary.
    lat, lon = here
    boxes = [(16, 28, 95, 123), (28, 39, 72, 124), (39, 44, 72, 133), (44, 55, 77, 137)]
    # Lower bounds on meridional and longitudinal arc distances.
    for south, north, west, east in boxes:
        dy = 110 * max(south - lat, lat - north, 0)
        dx = max(west - lon, lon - east, 0)
        if dx > 180:
            dx = 0  # abstain near the antimeridian
        zonal = 2 * 6350 * math.sin(math.radians(dx) / 2)
        zonal *= math.sqrt(math.cos(math.radians(lat)) * math.cos(math.radians(north)))
        if max(dy, zonal) <= r:
            return False
    return True


def side(sample, margin=0):
    here, r = position(sample), radius(sample) + margin
    # Deliberately conservative: a circle enclosing the mainland and small inland
    # circles. No inference near a border or from the country field alone.
    if sample.site.cc not in (None, '', 'CN'):
        # The rectangular envelope also excludes many distant Asian probes.
        if distance(here, (35, 104)) > 3700 + r or beyond_envelope(here, r):
            return 'outside'
    inland = ((33, 111, 650), (36, 106, 600), (29.5, 107, 500),
              (37.5, 114, 320), (32.5, 116, 300), (28, 114, 370))
    if sample.site.cc == 'CN' and any(distance(here, (x, y)) + r < limit for x, y, limit in inland):
        return 'mainland'
    return 'uncertain'


def verdict(samples):
    """An inference pertains to the responding /32 only, never adjacent addresses."""
    if len(samples) > 128:
        return 'crowded'
    if len(samples) < 2:
        return 'single' if samples else 'unseen'
    outcome = 'single'
    for x, y in combinations(samples, 2):
        d = distance(position(x), position(y))
        if d > radius(x) + radius(y):
            return 'conflict'  # incompatible measurements, e.g. a shared anycast IP
        if x.probe == y.probe or x.site.asn == y.site.asn or d < 25:
            continue
        if outcome == 'single':
            outcome = 'uncertain'
        label = side(x)
        if label != 'uncertain' and label == side(y):
            if outcome not in ('uncertain', label):
                return 'conflict'
            outcome = label
    return outcome


def separate(x, y):
    return (x.probe != y.probe and x.site.asn != y.site.asn
            and distance(position(x), position(y)) >= 25)


def independent(samples):
    return any(separate(x, y) for x, y in combinations(samples, 2))


def strong_outside(samples):
    # Called only after verdict has ruled out incompatible paths and crowded IPs.
    # Each of three distinct networks must exclude the mainland by another 500 km.
    far = [s for s in samples if side(s, margin=500) == 'outside']
    for i, x in enumerate(far):
        for j in range(i + 1, len(far)):
            y = far[j]
            if separate(x, y) and any(separate(x, z) and separate(y, z) for z in far[j+1:]):
                return True
    return False
