"""Supplement the reviewed cloud snapshot with direct vendor-published feeds."""
from __future__ import annotations

from collections import defaultdict
import ipaddress as ip
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from subprocess import CalledProcessError

from .build_reviewed import geofeed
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
    if not {'chinaeast', 'chinanorth'}.issubset(found):
        raise ValueError('Azure 中国区域不完整')


def claims(tmp):
    """Keep overlapping claims separate. Conflict and unknowns veto a change."""
    pieces = defaultdict(list)
    feeds = {'aws.csv': 2000, 'hw.csv': 300, 'zen.csv': 500,
             **{name: limit for name, (_, limit) in FEEDS.items()}}
    for name, minimum in feeds.items():
        for net, country in geofeed(tmp / name, minimum):
            pieces[(name[:-4], country)].append((int(net[0]), int(net[-1])))
    for net, country in azure(tmp / 'azure.json'):
        pieces['azure', country].append((int(net[0]), int(net[-1])))
    cf = json.loads((tmp / 'cf.json').read_bytes())
    if cf['success'] is not True:
        raise ValueError('Cloudflare 数据错误')
    for net in map(ip.ip_network, cf['result']['jdcloud_cidrs']):
        if net.version == 4:
            pieces['jdcloud', 'CN'].append((int(net[0]), int(net[-1])))
    guard_counts('JD Cloud', len(pieces['jdcloud', 'CN']), 10)
    return {key: merge(ranges) for key, ranges in pieces.items()}
