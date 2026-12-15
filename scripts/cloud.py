"""Supplement the reviewed cloud snapshot with direct vendor-published feeds."""
from __future__ import annotations

import csv
import ipaddress as ip
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from subprocess import CalledProcessError

from .build_precise import COUNTRIES
from .build_reviewed import feed_mainland
from .build_routing import download, guard_counts, merge

FEEDS = {
    'akamai.csv': ('https://ipgeo.akamai.com/akamai-geofeed.csv', 1000),
    'linode.csv': ('https://ipgeo.akamai.com/linode-geofeed.csv', 500),
    'do.csv': ('https://digitalocean.com/geo/google.csv', 100),
}
AZURE = ('https://download.microsoft.com/download/9/D/0/9D03B7E2-4B80-4BF3-9B91-DA8C7D3EE9F9/'
         'ServiceTags_China_{}.json')


def extra(tmp: Path):
    for name, (url, _) in FEEDS.items():
        download(url, tmp / name)
    today = datetime.now(timezone.utc).date()
    for i in range(3):
        monday = today - timedelta(days=today.weekday() + 7*i)
        try:
            download(AZURE.format(monday.strftime('%Y%m%d')), tmp / 'azure.json')
            return monday.isoformat()
        except CalledProcessError as exc:
            if i == 2 or exc.returncode != 22:
                raise


def geofeed(path: Path, minimum: int):
    count = 0
    with path.open(encoding='utf-8-sig', newline='') as stream:
        for row in csv.reader(stream, strict=True):
            if not row or not row[0].strip() or row[0].lstrip().startswith('#'):
                continue
            if row[0].lower().strip() in ('network', 'ip_prefix', 'prefix', 'ip_range'):
                continue
            prefix, cc, region = (s.strip().upper() for s in row[:3])
            n = ip.ip_network(prefix)
            if n.version != 4:
                continue
            if n.prefixlen < 8:
                raise ValueError('异常 Geofeed 网段')
            if cc == 'CN':
                code = 'CN' if feed_mainland(cc, region) else {
                    'CN-HK': 'HK', 'CN-MO': 'MO', 'CN-TW': 'TW'}.get(region, '?')
            else:
                code = cc if cc in COUNTRIES and not region.startswith('CN-') else '?'
            count += code != '?'
            yield n, code
    print(path.name, 'identified IPv4 rows', count, flush=True)
    guard_counts(path.name, count, minimum)


def azure(path: Path):
    doc = json.loads(path.read_bytes())
    if doc['cloud'].lower() != 'china':
        raise ValueError('Azure 云区域错误')
    found = set()
    for group in doc['values']:
        props = group['properties']
        region = props['region'].lower()
        if (group['name'].lower() == 'azurecloud.' + region
                and re.fullmatch('china(east|north)[123]?', region)):
            found.add(region)
            for item in props['addressPrefixes']:
                n = ip.ip_network(item)
                if n.version == 4:
                    yield n, 'CN'
    print('Azure China', sorted(found), flush=True)
    guard_counts('Azure China 地区', len(found), 2)
