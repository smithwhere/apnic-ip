"""One snapshot, eight builds in dependency order, a single validated release."""
from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path

from . import build_apnic as apnic, build_routing as routing, build_enhanced as enhanced
from . import build_precise as precise, build_verified as verified, build_triple as triple
from . import build_reviewed as reviewed, build_measured as measured
from . import cloud, atlas, recheck
from .build_routing import ROOT, download
from .check_release import verify_sets

EDITIONS = ('rules', 'enhanced', 'precise', 'verified', 'triple', 'reviewed', 'measured')
DATA = ('ipv4.txt', 'ipv6.txt', 'CN.list')
AUDIT = ('added.txt', 'removed.txt', 'audit.tsv')


def contents(name):
    if name in ('reviewed', 'measured'):
        return DATA + AUDIT + (('observations.tsv', 'recheck.tsv') if name == 'measured' else ())
    return DATA


def files():
    for region in ('ALL', 'CN'):
        for name in DATA[:2]:
            yield Path('apnic', region, name)
    for edition in EDITIONS:
        for name in (*contents(edition), 'stats.json'):
            yield Path(edition, name)


def snapshot(tmp: Path):
    month = reviewed.fetch(tmp, release_file=os.environ.get('IPINFO_RELEASE_FILE'))
    for name, url in {
        'delegated': apnic.URL, 'bgp.txt': routing.BGP,
        'chnroutes.txt': enhanced.MISAKA, 'cn6.txt': enhanced.ROUTEVIEWS6,
        'cn6.txt.sha256sum': enhanced.ROUTEVIEWS6 + '.sha256sum', 'asn.tsv.gz': enhanced.IPTOASN,
    }.items():
        download(url, tmp / name)
    # Existing standalone builders use different names for the exact same sources.
    (tmp / 'geo.csv.gz').hardlink_to(tmp / 'dbip.csv.gz')
    (tmp / 'china46.txt').hardlink_to(tmp / 'bgp.txt')
    week = cloud.extra(tmp)
    for path in sorted(tmp.iterdir()):
        print(path.name, 'SHA-256', triple.digest(path), flush=True)
    return month, week


def check(root: Path, previous: Path | None = None):
    for path in files():
        if not (root / path).is_file() or (path.name not in AUDIT[:2] and not (root / path).stat().st_size):
            raise ValueError(f'未生成 {path}')
    reports = {}
    for name in EDITIONS:
        folder = root / name
        stats = json.loads((folder / 'stats.json').read_bytes())
        reports[name] = stats
        if set(stats['sha256']) != set(contents(name)):
            raise ValueError(f'{name} 文件清单异常')
        for key in contents(name):
            if stats['sha256'][key] != triple.digest(folder / key):
                raise ValueError(f'{name}/{key} SHA-256 错误')
        want = []
        pairs = [('ipv4.txt', 'IP-CIDR'), ('ipv6.txt', 'IP-CIDR6')]
        for filename, prefix in pairs:
            values = (folder / filename).read_text('ascii').splitlines()
            want.extend(f'{prefix},{line}' for line in values)
        if stats['total_rules'] != len(want) or reviewed.encode(want) != (folder / 'CN.list').read_bytes():
            raise ValueError(f'{name} 订阅内容错误')
    for name in ('reviewed', 'measured'):
        if (root / name / 'ipv6.txt').read_bytes() != (root / 'triple/ipv6.txt').read_bytes():
            raise ValueError('IPv6 意外变化')
    verify_sets(root, reports, previous)


def generate(stage, tmp):
    import maxminddb

    month, week = snapshot(tmp)
    claims = cloud.claims(tmp)
    print('1/8 APNIC', apnic.build(stage, tmp / 'delegated'))
    for i, builder in enumerate((routing, enhanced, precise, verified), 2):
        print(f'{i}/8 {builder.__name__}', flush=True)
        builder.build(stage, tmp, month)
    with maxminddb.open_database(str(tmp / 'country.mmdb')) as geo, \
            maxminddb.open_database(str(tmp / 'ipinfo.mmdb')) as info:
        print('6/8 triple', flush=True)
        triple.build(stage, tmp, geo)
        print('7/8 reviewed', flush=True)
        reviewed.build(stage, tmp, info, geo)
        print('8/8 measured', flush=True)
        groups = recheck.targets()
        priority = recheck.scope(groups)
        extra, generated = recheck.feeds(tmp, priority)
        claims.update(extra)
        observations, meta = atlas.collect(tmp, previous=stage / 'measured', priority=priority)
        measured.build(stage, tmp, info, geo, observations, meta, week, claims=claims, priority=priority)
        recheck.finalize(stage / 'measured', tmp, groups, generated)


def install(stage, root):
    """Use same-filesystem replacements and restore the entire batch on write/check errors."""
    backup = Path(tempfile.mkdtemp(prefix='.previous-', dir=root))
    changed = []
    try:
        for path in files():
            target = root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            old = backup / path
            if target.exists():
                old.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(target, old)
            os.replace(stage / path, target)
            changed.append(path)
        check(root)
    except BaseException:
        failures = []
        for path in reversed(changed):
            try:
                if (backup / path).exists():
                    os.replace(backup / path, root / path)
                else:
                    (root / path).unlink(missing_ok=True)
            except OSError:
                failures.append(str(path))
        if failures:
            raise RuntimeError(f'恢复失败 {failures}，上次备份保留于 {backup}')
        shutil.rmtree(backup)
        raise
    shutil.rmtree(backup)


def release(root):
    with tempfile.TemporaryDirectory(dir=root, prefix='.build-') as t:
        tmp, stage = Path(t) / 'inputs', Path(t) / 'stage'
        tmp.mkdir()
        # The original safeguards compare with the last published rules and enhanced files.
        for name in ('rules', 'enhanced'):
            (stage / name).mkdir(parents=True)
            for filename in DATA[:2]:
                src = root / name / filename
                if src.exists():
                    shutil.copyfile(src, stage / name / filename)
        if (root / 'measured/stats.json').exists():
            (stage / 'measured').mkdir()
            for name in ('observations.tsv', 'stats.json'):
                shutil.copyfile(root / 'measured' / name, stage / 'measured' / name)
        recovery = root / 'measured/backfill'
        if recovery.is_dir():
            dest = stage / 'measured/backfill'
            dest.mkdir(parents=True)
            for name in ('observations.tsv', 'stats.json'):
                shutil.copyfile(recovery / name, dest / name)
        generate(stage, tmp)
        check(stage, previous=root)
        install(stage, root)


def summary(root):
    lines = ['### 八版分流更新', '', '| 版本 | IPv4 网段 | IPv6 网段 |',
             '| --- | ---: | ---: |']
    for name in ('apnic/ALL', 'apnic/CN', *EDITIONS):
        a, b = [(root / name / f'ipv{v}.txt').read_bytes().count(b'\n') for v in (4, 6)]
        lines.append(f'| {name} | {a:,} | {b:,} |')
    stats = json.loads((root / 'measured/stats.json').read_bytes())
    v = stats['ipv4']
    lines += ['', f"第八版对比五库复核版，剔除 {v['removed']:,} 个 IPv4，补入 {v['added']:,} 个。"
              f"多地观测覆盖 {v['multisite']:,} 个候选地址。IPv6 保持不变。",
              f"五库保留或暂缓的 {v['from_reviewed_pending']:,} 个地址中，"
              f"{v['pending_observed']:,} 个有回包记录，{v['pending_multisite']:,} 个有独立多地记录。",
              '', '[判定与来源](https://github.com/smithwhere/apnic-ip/blob/main/measured/NOTICE.md)']
    for tag, label in [('suspect', '原疑似误收'), ('gap', '原疑似漏收'), ('hop', '原实测异常')]:
        c = stats['priority']['cohorts'][tag]
        lines.append(f"- {label} {c['total']:,} 个，现收录 {c['included']:,} 个，"
                     f"未收录 {c['excluded']:,} 个，观测覆盖 {c['observed']:,} 个。")
    print(json.dumps(stats, indent=2))
    if path := os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(path, 'a', encoding='utf-8') as out:
            print('\n'.join(lines), file=out)


if __name__ == '__main__':
    release(ROOT)
    summary(ROOT)
