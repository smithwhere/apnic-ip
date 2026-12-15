# apnic-ip

[![APNIC](https://github.com/smithwhere/apnic-ip/actions/workflows/update-apnic.yml/badge.svg)](https://github.com/smithwhere/apnic-ip/actions/workflows/update-apnic.yml)
[![国内分流](https://github.com/smithwhere/apnic-ip/actions/workflows/update-routing.yml/badge.svg)](https://github.com/smithwhere/apnic-ip/actions/workflows/update-routing.yml)
[![增强版纯 IP 分流](https://github.com/smithwhere/apnic-ip/actions/workflows/update-enhanced.yml/badge.svg)](https://github.com/smithwhere/apnic-ip/actions/workflows/update-enhanced.yml)
[![精准版纯 IP 分流](https://github.com/smithwhere/apnic-ip/actions/workflows/update-precise.yml/badge.svg)](https://github.com/smithwhere/apnic-ip/actions/workflows/update-precise.yml)
[![全量核验版纯 IP 分流](https://github.com/smithwhere/apnic-ip/actions/workflows/update-verified.yml/badge.svg)](https://github.com/smithwhere/apnic-ip/actions/workflows/update-verified.yml)
[![三库核验版纯 IP 分流](https://github.com/smithwhere/apnic-ip/actions/workflows/update-triple.yml/badge.svg)](https://github.com/smithwhere/apnic-ip/actions/workflows/update-triple.yml)
[![复核版纯 IP 分流](https://github.com/smithwhere/apnic-ip/actions/workflows/update-reviewed.yml/badge.svg)](https://github.com/smithwhere/apnic-ip/actions/workflows/update-reviewed.yml)

## 复核版 · 仅 IPv4 与 IPv6

**[订阅纯 IP 规则集](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/reviewed/CN.list)**　|　[IPv4 文本](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/reviewed/ipv4.txt)　|　[IPv6 文本](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/reviewed/ipv6.txt)　|　[统计与校验值](reviewed/stats.json)

复核版每天从最新提交的三库版重新计算。只调整符合下表条件的 IPv4 子网，IPv6 与三库版保持一致。原六版可以照常订阅。在 Shadowrocket 的 `[Rule]` 中，用下面一行替换旧的国内直连订阅，放在自定义例外之后、`FINAL` 之前。若同时使用旧版，剔除的地址仍可能被旧规则匹配。

```ini
RULE-SET,https://raw.githubusercontent.com/smithwhere/apnic-ip/main/reviewed/CN.list,DIRECT
```

| 复核范围 | 调整条件 | 不满足条件时 |
| --- | --- | --- |
| 名单内，IPinfo Lite 和 ip2region 都标为非大陆 | 两库指向同一个非大陆国家或地区，且 DB-IP、IPLocate、MaxMind 中至少一家也指向该地，厂商无大陆标注，才剔除 | 保留 |
| 名单外，厂商明确标为大陆，厂商数据无冲突，且 RIPE RIS 可见非默认路由 | 五库至少三家标为大陆，其中至少一家是 IPinfo Lite 或 ip2region，才补入 | 暂不补入 |

港澳台按非大陆处理。未知结果不投票。补漏范围限于 AWS、华为云、Zenlayer 的地区数据和 Cloudflare 公布的京东云回源地址。BGP 路由只用来确认样本可见性。多个定位库可能共用数据，跨境网络和任播地址仍可能误判。每次重新筛选候选地址，证据变化时可自动撤销先前的增删。

[剔除子网](reviewed/removed.txt) · [补入子网](reviewed/added.txt) · [逐段复核明细](reviewed/audit.tsv) · [判定说明与来源](reviewed/NOTICE.md) · [运行记录](https://github.com/smithwhere/apnic-ip/actions/workflows/update-reviewed.yml)

IP address data powered by [IPinfo](https://ipinfo.io/) and [IPLocate.io](https://www.iplocate.io/) · [ip2region](https://github.com/lionsoul2014/ip2region) · [IP Geolocation by DB-IP](https://db-ip.com/) · GeoLite Data by [MaxMind](https://www.maxmind.com/)

## 三库核验版 · 仅 IPv4 与 IPv6

**[订阅纯 IP 规则集](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/triple/CN.list)**　|　[IPv4 文本](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/triple/ipv4.txt)　|　[IPv6 文本](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/triple/ipv6.txt)　|　[统计与校验值](triple/stats.json)

三库核验版从全量核验版中进一步剔除两票判定为境外的地址。规则集只含 `IP-CIDR` 和 `IP-CIDR6`。在 Shadowrocket 的 `[Rule]` 中，用下面一行替换原有的国内直连订阅，放在自定义例外之后、`FINAL` 之前。若同时启用旧版，已剔除的 IP 仍可能匹配旧规则。

```ini
RULE-SET,https://raw.githubusercontent.com/smithwhere/apnic-ip/main/triple/CN.list,DIRECT
```

| DB-IP 与 IPLocate | MaxMind GeoLite2 Country | 处理 |
| --- | --- | --- |
| 两库均明确标为非 CN | 无需查询 | 全量核验版已经剔除 |
| 一库标为 CN，另一库明确标为非 CN | 明确标为非 CN | 剔除，即使两票指向不同地区 |
| 一库标为 CN，另一库明确标为非 CN | CN、未知或缺少定位 | 保留 |
| 两库均为 CN，或至少一库未知 | 无需查询 | 保留 |

每天校验 `verified/` 的两份 IP 文件，按全量核验版使用的 DB-IP 月份和最新 IPLocate 数据重建分歧范围。分歧、两库均为 CN 或未知的地址数与发布统计不符，或发现两库均判为非 CN 的地址时，暂停本次发布。每次从全量核验版重算，定位变化后可重新纳入地址。

只读取 MaxMind 的实际定位字段 `country.iso_code`，不使用注册地填补空值。沿用大陆分流口径，`HK`、`MO`、`TW` 均计入非 CN。按数据库的前缀边界逐段核验后重新聚合，剔除子网可能使输出网段数增加。统计中的 `retained_cn` 和 `retained_unknown` 只统计分歧范围内保留的地址。GeoIP 可能存在共同误判。

[IP Geolocation by DB-IP](https://db-ip.com/) · IP address data powered by [IPLocate.io](https://www.iplocate.io/) · GeoLite Data by [MaxMind](https://www.maxmind.com/) · [来源与许可](triple/NOTICE.md) · [运行记录](https://github.com/smithwhere/apnic-ip/actions/workflows/update-triple.yml)

## 全量核验版 · 仅 IPv4 与 IPv6

**[订阅纯 IP 规则集](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/verified/CN.list)**　|　[IPv4 文本](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/verified/ipv4.txt)　|　[IPv6 文本](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/verified/ipv6.txt)　|　[统计与校验值](verified/stats.json)

每天从精准版已发布的完整 IPv4 和 IPv6 列表重新计算，包含原综合版覆盖的地址。只输出 `IP-CIDR` 和 `IP-CIDR6`，不读取域名规则。

在 Shadowrocket 的 `[Rule]` 中使用下面一行替换旧版国内直连订阅，放在自定义例外之后、`FINAL` 之前。若同时启用旧版，已剔除的 IP 仍可能被旧规则匹配。

```ini
RULE-SET,https://raw.githubusercontent.com/smithwhere/apnic-ip/main/verified/CN.list,DIRECT
```

### 全量核验如何判断

| DB-IP Country Lite 与 IPLocate IP to Country 的标注 | 处理 | 统计字段 |
| --- | --- | --- |
| 两库均明确标为非 `CN`，即使具体境外地区不同 | 剔除 | `excluded_addresses` |
| 一库标为 `CN`，另一库明确标为非 `CN` | 保留 | `retained_disputed` |
| 两库均标为 `CN` | 保留 | `retained_both_cn` |
| 至少一库未知或无记录 | 保留 | `retained_uncertain` |

沿用中国大陆分流口径，`HK`、`MO`、`TW` 均按非 `CN` 处理。两库只对部分地址达成一致时，精确切分相应网段。剔除子网后，剩余范围可能需要更多 CIDR 表示。IPv6 地址数量使用十进制字符串以免丢失精度。GeoIP 定位可能有误，实际路由因网络而异。

[IP Geolocation by DB-IP](https://db-ip.com/) · IP address data powered by [IPLocate.io](https://www.iplocate.io/) · [来源与许可](verified/NOTICE.md) · [运行记录](https://github.com/smithwhere/apnic-ip/actions/workflows/update-verified.yml)

## 精准版 · 仅 IPv4 与 IPv6

**[订阅纯 IP 规则集](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/precise/CN.list)**　|　[IPv4 文本](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/precise/ipv4.txt)　|　[IPv6 文本](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/precise/ipv6.txt)　|　[覆盖统计与校验值](precise/stats.json)

精准版保留综合版全部 IP，只筛选增强版额外覆盖的地址。规则集只含 `IP-CIDR` 和 `IP-CIDR6`。在 Shadowrocket 的 `[Rule]` 中，用下面一行替换原有的国内直连订阅，放在自定义例外之后、`FINAL` 之前。若同时启用增强版，筛掉的地址仍可能通过增强版匹配直连。

```ini
RULE-SET,https://raw.githubusercontent.com/smithwhere/apnic-ip/main/precise/CN.list,DIRECT
```

### 如何筛选新增 IP

1. 分别读取 `rules/` 和 `enhanced/` 下的 `ipv4.txt`、`ipv6.txt`，核对发布记录中的 SHA-256。按实际地址范围计算增强版减去综合版的差集。两版中相同地址即使 CIDR 写法不同，也会完整保留。
2. 用 [DB-IP Country Lite](https://db-ip.com/db/download/ip-to-country-lite) 和 [IPLocate IP to Country](https://github.com/iplocate/ip-address-databases) 分别核对差集。仅当两库都给出明确的非 `CN` 国家或地区代码时才剔除。按中国大陆口径，`HK`、`MO`、`TW` 均计入非 `CN`。两库的具体地点可以不同，只要都明确在大陆以外。
3. 任一库标为 `CN`、给出未知代码或没有记录时，保留相应地址。若两库只有部分范围满足排除条件，只剔除该部分。重新聚合后检查综合版 ⊆ 精准版 ⊆ 增强版。不读取任何域名规则。

[统计文件](precise/stats.json) 中，`candidate_addresses` 是增强版新增地址数，`excluded_addresses` 是剔除数，`retained_extra_addresses` 是保留的新增数。其中 `retained_with_cn` 有至少一家标为 CN，`retained_uncertain` 为其余保留地址。IPv6 地址数量使用十进制字符串以保持精度。切分网段可能使 CIDR 条数增加。两库仍可能同时误判，综合版原有的误判也会保留。

[IP Geolocation by DB-IP](https://db-ip.com/) · IP address data powered by [IPLocate.io](https://www.iplocate.io/) · [来源与许可](precise/NOTICE.md) · [运行记录](https://github.com/smithwhere/apnic-ip/actions/workflows/update-precise.yml)

## 增强版 · 仅 IPv4 与 IPv6

**[订阅纯 IP 规则集](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/enhanced/CN.list)**　|　[IPv4 文本](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/enhanced/ipv4.txt)　|　[IPv6 文本](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/enhanced/ipv6.txt)　|　[覆盖统计与校验值](enhanced/stats.json)

增强版只含 `IP-CIDR` 和 `IP-CIDR6`。在 Shadowrocket 已有的 `[Rule]` 中加入下面这一行，放在自定义例外之后、`FINAL` 之前。只需要 IP 规则时，请用它替换原综合版的订阅行，避免旧订阅继续匹配域名。

```ini
RULE-SET,https://raw.githubusercontent.com/smithwhere/apnic-ip/main/enhanced/CN.list,DIRECT
```

两份纯文本文件均为每行一个 CIDR。Mihomo 可使用下方原版示例的 `classical` 和 `text` 格式，将订阅地址改为增强版地址，同时使用独立的缓存路径。

### 如何补充网段

1. 读取原综合版已发布的 IPv4 和 IPv6 文件，保留其中的每个地址。增强版不读取域名列表。
2. 加入 [Misaka chnroutes2](https://github.com/misakaio/chnroutes2) 的 IPv4、[ChanthMiao China-IPv6-List](https://github.com/ChanthMiao/China-IPv6-List) 的 IPv6，以及 [gaoyifan 中国大陆 BGP 列表](https://github.com/gaoyifan/china-operator-ip/tree/ip-lists) 的双栈网段。
3. 补充 [IPtoASN](https://iptoasn.com/) 标为 CN 且 ASN 非零的区间。仅纳入其中与 APNIC CN 或 [DB-IP Country Lite](https://db-ip.com/db/download/ip-to-country-lite) 的 CN 范围重叠的地址。
4. IPv4 和 IPv6 分别精确合并，保留区间之间的空隙。发布前核对覆盖关系，确认当次使用的原版 IP 全部保留。统计中的 IPv4 新增地址按上述加入顺序去重，多个来源共同收录时只计入第一个来源。

增强版优先减少漏匹配。某些跨境运营商、海外机房或任播节点也可能被划入直连。地址覆盖量比网段条数更适合比较不同版本，但不能代表实际地理定位准确率。

[IP Geolocation by DB-IP](https://db-ip.com/) · [增强版数据来源和许可](enhanced/NOTICE.md) · [增强版运行记录](https://github.com/smithwhere/apnic-ip/actions/workflows/update-enhanced.yml)

## 原综合版 · 域名与 IP

**[国内直连规则集 CN.list](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/rules/CN.list)** 同时包含域名后缀、IPv4 和 IPv6 网段。匹配后使用的策略由客户端指定。未匹配的请求继续执行客户端的其他规则。

### 使用原综合版

在支持远程规则集的 Shadowrocket 配置中，将下列一行加入已有的 `[Rule]` 段，放在需要优先保留的例外规则之后、`FINAL` 之前。

```ini
RULE-SET,https://raw.githubusercontent.com/smithwhere/apnic-ip/main/rules/CN.list,DIRECT
```

Mihomo 可将下列配置合并到现有的 `rule-providers` 和 `rules` 中。保留自己的其他规则，并把本规则放在 `MATCH` 之前。

```yaml
rule-providers:
  cn-direct:
    type: http
    behavior: classical
    format: text
    url: https://raw.githubusercontent.com/smithwhere/apnic-ip/main/rules/CN.list
    path: ./rule-providers/cn-direct.list
    interval: 86400
rules:
  - RULE-SET,cn-direct,DIRECT
```

### 单独下载

| 内容 | 文件 | 格式 |
| --- | --- | --- |
| 国内直连规则集 | [CN.list](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/rules/CN.list) | 每行一条规则，不含策略或兜底规则 |
| 域名后缀 | [domains.txt](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/rules/domains.txt) | 每行一个后缀，匹配域名自身及其子域名 |
| IPv4 网段 | [ipv4.txt](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/rules/ipv4.txt) | 每行一个 CIDR |
| IPv6 网段 | [ipv6.txt](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/rules/ipv6.txt) | 每行一个 CIDR |
| 规则统计 | [stats.json](rules/stats.json) | 各类数量、DB-IP 版本及四份文件的 SHA-256 |

### 原综合版分流依据

1. **域名优先。** 读取 [dnsmasq-china-list](https://github.com/felixonmars/dnsmasq-china-list) 的 `accelerated-domains.china.conf`。仅保留有效条目，去掉重复和被上级后缀覆盖的子域名。只接受 `.cn`、`.中国` 和 `.中國` 作为整顶级域名规则，避免把所有 `.top`、`.wang` 站点划入直连。域名独立匹配，不把共享 CDN 的解析地址批量加入 IP 列表。
2. **IP 按地址范围交叉核对。** 先以 [china-operator-ip 的中国大陆 BGP 前缀](https://github.com/gaoyifan/china-operator-ip/tree/ip-lists) 为范围，再保留已在本仓库 APNIC CN 文件中登记、或被 [DB-IP Country Lite](https://db-ip.com/db/download/ip-to-country-lite) 定位为 CN 的地址。分别计算 IPv4 和 IPv6 的精确交集，合并相邻范围后转为 CIDR。仅部分相交时不会扩大到整个网段。
3. **按实际网络调整。** BGP 反映观测到的路由，登记地区和地理定位也可能有误差。跨境网络、任播或共享 CDN 可能导致误判。对有特殊需求的域名，可在客户端添加优先级更高的规则。

[IP Geolocation by DB-IP](https://db-ip.com/) · [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) · [数据来源与许可](rules/NOTICE.md)

## APNIC 原始分配列表

以下文件只按 APNIC 分配表中的登记代码筛选，独立于上面的分流规则。

| 范围 | IPv4 | IPv6 |
| --- | --- | --- |
| APNIC 全部登记地区 | [ALL/ipv4.txt](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/apnic/ALL/ipv4.txt) | [ALL/ipv6.txt](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/apnic/ALL/ipv6.txt) |
| 登记代码 CN | [CN/ipv4.txt](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/apnic/CN/ipv4.txt) | [CN/ipv6.txt](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/apnic/CN/ipv6.txt) |

## 每日更新

- 北京时间 12:15，原有 [APNIC 任务](https://github.com/smithwhere/apnic-ip/actions/workflows/update-apnic.yml) 更新 `apnic/`。
- 北京时间 13:15，[分流任务](https://github.com/smithwhere/apnic-ip/actions/workflows/update-routing.yml) 读取最新已提交的 APNIC 文件，另行下载 BGP、DB-IP 和域名数据。即使 APNIC 文件没有变动，也会重新计算分流规则。DB-IP 免费库按月发布，本月版本尚不可用时尝试上月版本。
- 北京时间 14:15，[增强版任务](https://github.com/smithwhere/apnic-ip/actions/workflows/update-enhanced.yml) 更新 `enhanced/` 下的纯 IP 规则。若增强版地址总量超过原版的 120%，或较上一个增强版下降超过 10%，则停止当次发布，保留上一版。IPv4 和 IPv6 分开检查。
- 北京时间 15:15，[精准版任务](https://github.com/smithwhere/apnic-ip/actions/workflows/update-precise.yml) 读取已发布的两份双栈列表，每日重新下载两库并核对，只更新 `precise/`。如果增强版未覆盖当前综合版，或任一库下载、校验失败，保留上次结果。
- 北京时间 16:15，[全量核验任务](https://github.com/smithwhere/apnic-ip/actions/workflows/update-verified.yml) 校验精准版 IP 文件，下载两库，对全部地址重新核验，只更新 `verified/`。任一库下载或校验失败时保留上次发布的列表。
- 北京时间 17:15，[三库核验任务](https://github.com/smithwhere/apnic-ip/actions/workflows/update-triple.yml) 读取全量核验版，用 GeoLite2 Country 复核两库分歧。只更新 `triple/`。压缩包校验失败、数据库超过有效期或输入不一致时，保留上次发布的列表。
- 北京时间 18:15，[复核版任务](https://github.com/smithwhere/apnic-ip/actions/workflows/update-reviewed.yml) 从三库版重新筛查 IPv4，下载定位、厂商及路由数据，更新 `reviewed/` 下的规则、增删清单、复核明细和统计。
- 七项任务均可手动运行。GitHub 调度可能有延迟，客户端也需要定期刷新订阅。计算脚本或分流工作流变更时会自动测试并生成一遍。
- 下载或校验失败时保留仓库中的上一版。原综合版若任一分类的输出条数比上一版下降超过 30%，任务会暂停本次发布，等待核查。文件无变化时跳过提交。

本地复现需要 Python 3.10+、curl 和仓库里的 `apnic/CN/`。生成增强版还需要 `rules/ipv4.txt` 和 `rules/ipv6.txt`。精准版只需要 `rules/` 和 `enhanced/` 里的 IPv4、IPv6 文本和各自的 `stats.json`。全量核验版读取 `precise/ipv4.txt`、`precise/ipv6.txt` 和 `precise/stats.json`。在仓库根目录运行测试，再按需选择生成命令。

```sh
python3 -m unittest discover -s tests -v
python3 -I scripts/build_routing.py  # 原综合版
python3 -m scripts.build_enhanced    # 增强版，仅读取 IP 数据
python3 -m scripts.build_precise     # 精准版，核对增强版新增 IP
python3 -m scripts.build_verified    # 全量核验版，核对精准版全部 IP
```

三库核验版只需 `verified/ipv4.txt`、`verified/ipv6.txt` 和 `verified/stats.json` 作为本地输入。脚本下载 DB-IP、IPLocate 以及 [GeoLite2 Country 镜像](https://github.com/GitSquared/node-geolite2-redist/tree/master/redist)，核对镜像提供的 SHA-256，并要求双栈 Country 库的构建时间距今不足 30 天。原始数据库仅存放在临时目录。

```sh
python3 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: --no-deps 'maxminddb==3.3.0'
.venv/bin/python -m scripts.build_triple
```

复核版读取 `triple/ipv4.txt`、`triple/ipv6.txt` 和 `triple/stats.json`。使用上面的虚拟环境，在仓库根目录运行 `.venv/bin/python -m scripts.build_reviewed`。构建时会下载[复核所需的公开数据](reviewed/NOTICE.md)，各文件的 SHA-256 可在运行日志中查看。
