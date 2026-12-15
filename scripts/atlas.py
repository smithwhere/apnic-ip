"""Read existing RIPE Atlas public observations only. Never send traffic to candidates."""
from __future__ import annotations

import bz2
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
# Existing public measurements towards major networks serving mainland China.
NETWORKS = (9808, 4134, 4837, 58453, 4809, 9929, 45102, 4808)


class Site(NamedTuple):
    asn: int
    lat: float
    lon: float
    cc: str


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
            places[p['id']] = Site(p['asn_v4'], lat, lon, p['country_code'])
    print('Atlas probe snapshot', day, len(places), flush=True)
    guard_counts('可定位的 Atlas 探针', len(places), 1000)
    return day.isoformat(), places


def ongoing(tmp: Path):
    ids = set()
    for asn in NETWORKS:
        path = tmp / f'as{asn}.json'
        url = f'{API}?type=traceroute&af=4&status=2&target_asn={asn}&page_size=100'
        download(url, path)
        rows = json.loads(path.read_bytes())['results']
        by_size = sorted(rows, key=lambda m: m.get('probes_scheduled') or 0, reverse=True)
        selected = [int(m['id']) for m in by_size if m.get('is_public') and
                    m['af'] == 4 and m.get('target_asn') == asn][:3]
        print('Atlas ASN', asn, 'public measurements', len(rows), selected, flush=True)
        ids.update(selected)
    return sorted(ids.difference(TOPOLOGY))


def records(tmp: Path, msm: int, now: int):
    path = tmp / f'atlas-{msm}.json'
    if msm in TOPOLOGY:
        # Fixed window with a delay for late reporting. Request one bounded slice per protocol.
        end = (now // 900 - 1) * 900
        url = f'{API}{msm}/results/?start={end-1800}&stop={end}&format=json'
    else:
        url = f'{API}{msm}/latest/?lookback_days=1&public_only=true&versions=2'
    subprocess.run(['curl', '--fail', '--silent', '--show-error', '--location', '--compressed',
                    '--proto', '=https', '--retry', '2', '--max-time', '140',
                    '--connect-timeout', '15', '--max-filesize', str(384 * 1024**2),
                    '--output', str(path), url], check=True)
    raw = json.loads(path.read_bytes())
    rows = raw if isinstance(raw, list) else [x for group in raw.values() for x in group]
    return rows


def replies(row, places, now, msm):
    probe = row.get('prb_id')
    ts = row.get('timestamp', 0)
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


def collect(tmp: Path, now=None):
    now = now or int(time.time())
    date, places = probes(tmp, now)
    seen = defaultdict(dict)
    counts = {}
    used = set()
    for msm in [*TOPOLOGY, *ongoing(tmp)]:
        rows = records(tmp, msm, now)
        total = 0
        for row in rows:
            for addr, sample in replies(row, places, now, msm):
                used.add(sample.probe)
                total += 1
                best = seen[addr].get(sample.probe)
                if not best or sample.ms < best.ms:
                    seen[addr][sample.probe] = sample
        print('Atlas', msm, 'traces', len(rows), 'repeated replies', total, flush=True)
        if msm in TOPOLOGY:
            guard_counts('Atlas ' + str(msm), total, 5000)
        counts[str(msm)] = total
        del rows
    guard_counts('Atlas 有效探针', len(used), 500)
    public = {}
    for address, samples in seen.items():
        a = ip.IPv4Address(address)
        if a.is_global and not a.is_multicast:
            public[int(a)] = list(samples.values())
    return public, {'probe_archive': date, 'probes': len(used), 'public_ips': len(public),
                    'repeated_hops_by_measurement': counts}
