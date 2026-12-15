# apnic-ip

[![八版每日更新](https://github.com/smithwhere/apnic-ip/actions/workflows/update-all.yml/badge.svg)](https://github.com/smithwhere/apnic-ip/actions/workflows/update-all.yml)

八个版本每天按北京时间 12:15 的计划统一更新。大陆直连口径排除港澳台。请按用途选择一个订阅，旧规则可能把新版剔除的地址重新匹配为直连。

| 版本 | 用途 | 订阅或数据 |
| --- | --- | --- |
| 8 · 多地实测版 | 在五库复核版上用厂商数据和公开网络实测核对争议 IPv4 | [纯 IP](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/measured/CN.list) |
| 7 · 五库复核版 | 五个定位库、厂商地区及路由复核 | [纯 IP](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/reviewed/CN.list) |
| 6 · 三库核验版 | 对两库的分歧引入第三方定位 | [纯 IP](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/triple/CN.list) |
| 5 · 全量核验版 | 核对精准版的全部 IP | [纯 IP](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/verified/CN.list) |
| 4 · 精准版 | 仅核对增强版新增的地址 | [纯 IP](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/precise/CN.list) |
| 3 · 增强版 | 多个路由来源合并，优先覆盖 | [纯 IP](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/enhanced/CN.list) |
| 2 · 综合版 | 同时匹配域名与双栈 IP | [域名与 IP](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/rules/CN.list) |
| 1 · APNIC 原始分配版 | 按登记地区查阅资源分配 | [CN](apnic/CN/) · [ALL](apnic/ALL/) |

## 多地实测版 · 仅 IPv4 与 IPv6

**[订阅纯 IP 规则集](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/measured/CN.list)**　|　[IPv4 文本](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/measured/ipv4.txt)　|　[IPv6 文本](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/measured/ipv6.txt)　|　[统计与校验值](measured/stats.json)

在 Shadowrocket 的 `[Rule]` 中用下面一行替换已有的大陆直连订阅，放在自定义例外之后、`FINAL` 之前。

```ini
RULE-SET,https://raw.githubusercontent.com/smithwhere/apnic-ip/main/measured/CN.list,DIRECT
```

每次从同批生成的五库复核版重新计算。复核名单内仍有争议的 IPv4、暂缓补入的地址以及厂商和实测新发现的差异。另查 APNIC 登记为 CN 但遗漏的网段，要求五库全票判为大陆、至少 100 个 RIPE RIS 对等节点可见，且没有相反证据。使用云厂商官方 Geofeed、区域地址清单、RIPE RIS 非默认路由和 RIPE Atlas 公开实测。测量结论只用于实际回包的单个 IP，观测记录最长使用 72 小时。厂商或测量证据冲突时保留原判。任播、跨境出口和短期路由变化仍可能造成误差。IPv6 与五库复核版逐字节一致。

[重点复核结果](measured/recheck.tsv)覆盖 2026 年 12 月 15 日标记的 47,232 个争议地址。每日追加检查运营商 Geofeed 和相隔 6 小时的第二批公开测量。候选记录只指定复核范围，最终是否直连以当天证据为准。

[剔除](measured/removed.txt) · [补入](measured/added.txt) · [逐段判定](measured/audit.tsv) · [实测明细](measured/observations.tsv) · [数据来源与判定条件](measured/NOTICE.md) · [运行记录](https://github.com/smithwhere/apnic-ip/actions/workflows/update-all.yml)

IP address data powered by [IPinfo](https://ipinfo.io/) and [IPLocate.io](https://www.iplocate.io/) · [ip2region](https://github.com/lionsoul2014/ip2region) · [IP Geolocation by DB-IP](https://db-ip.com/) · GeoLite Data by [MaxMind](https://www.maxmind.com/) · [RIPE Atlas](https://atlas.ripe.net/)

## 复核版 · 仅 IPv4 与 IPv6

**[订阅纯 IP 规则集](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/reviewed/CN.list)**　|　[IPv4 文本](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/reviewed/ipv4.txt)　|　[IPv6 文本](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/reviewed/ipv6.txt)　|　[统计与校验值](reviewed/stats.json)

复核版每天从同批生成的三库版重新计算。只调整符合下表条件的 IPv4 子网，IPv6 与三库版保持一致。原六版可以照常订阅。在 Shadowrocket 的 `[Rule]` 中，用下面一行替换旧的国内直连订阅，放在自定义例外之后、`FINAL` 之前。若同时使用旧版，剔除的地址仍可能被旧规则匹配。

```ini
RULE-SET,https://raw.githubusercontent.com/smithwhere/apnic-ip/main/reviewed/CN.list,DIRECT
```

| 复核范围 | 调整条件 | 不满足条件时 |
| --- | --- | --- |
| 名单内，IPinfo Lite 和 ip2region 都标为非大陆 | 两库指向同一个非大陆国家或地区，且 DB-IP、IPLocate、MaxMind 中至少一家也指向该地，厂商无大陆标注，才剔除 | 保留 |
| 名单外，厂商明确标为大陆，厂商数据无冲突，且 RIPE RIS 可见非默认路由 | 五库至少三家标为大陆，其中至少一家是 IPinfo Lite 或 ip2region，才补入 | 暂不补入 |

港澳台按非大陆处理。未知结果不投票。补漏范围限于 AWS、华为云、Zenlayer 的地区数据和 Cloudflare 公布的京东云回源地址。BGP 路由只用来确认样本可见性。多个定位库可能共用数据，跨境网络和任播地址仍可能误判。每次重新筛选候选地址，证据变化时可自动撤销先前的增删。

[剔除子网](reviewed/removed.txt) · [补入子网](reviewed/added.txt) · [逐段复核明细](reviewed/audit.tsv) · [判定说明与来源](reviewed/NOTICE.md) · [运行记录](https://github.com/smithwhere/apnic-ip/actions/workflows/update-all.yml)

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

每天校验 `verified/` 的两份 IP 文件，使用同一批 DB-IP 与 IPLocate 文件重建分歧范围。任何数据库摘要、地址分类计数或分歧区间摘要不符，或发现两库均判为非 CN 的地址时，停止发布。每次从全量核验版重算，定位变化后可重新纳入地址。

只读取 MaxMind 的实际定位字段 `country.iso_code`，不使用注册地填补空值。沿用大陆分流口径，`HK`、`MO`、`TW` 均计入非 CN。按数据库的前缀边界逐段核验后重新聚合，剔除子网可能使输出网段数增加。统计中的 `retained_cn` 和 `retained_unknown` 只统计分歧范围内保留的地址。GeoIP 可能存在共同误判。

[IP Geolocation by DB-IP](https://db-ip.com/) · IP address data powered by [IPLocate.io](https://www.iplocate.io/) · GeoLite Data by [MaxMind](https://www.maxmind.com/) · [来源与许可](triple/NOTICE.md) · [运行记录](https://github.com/smithwhere/apnic-ip/actions/workflows/update-all.yml)

## 全量核验版 · 仅 IPv4 与 IPv6

**[订阅纯 IP 规则集](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/verified/CN.list)**　|　[IPv4 文本](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/verified/ipv4.txt)　|　[IPv6 文本](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/verified/ipv6.txt)　|　[统计与校验值](verified/stats.json)

每天从同批精准版的完整 IPv4 和 IPv6 列表重新计算，包含原综合版覆盖的地址。只输出 `IP-CIDR` 和 `IP-CIDR6`，不读取域名规则。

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

[IP Geolocation by DB-IP](https://db-ip.com/) · IP address data powered by [IPLocate.io](https://www.iplocate.io/) · [来源与许可](verified/NOTICE.md) · [运行记录](https://github.com/smithwhere/apnic-ip/actions/workflows/update-all.yml)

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

[IP Geolocation by DB-IP](https://db-ip.com/) · IP address data powered by [IPLocate.io](https://www.iplocate.io/) · [来源与许可](precise/NOTICE.md) · [运行记录](https://github.com/smithwhere/apnic-ip/actions/workflows/update-all.yml)

## 增强版 · 仅 IPv4 与 IPv6

**[订阅纯 IP 规则集](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/enhanced/CN.list)**　|　[IPv4 文本](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/enhanced/ipv4.txt)　|　[IPv6 文本](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/enhanced/ipv6.txt)　|　[覆盖统计与校验值](enhanced/stats.json)

增强版只含 `IP-CIDR` 和 `IP-CIDR6`。在 Shadowrocket 已有的 `[Rule]` 中加入下面这一行，放在自定义例外之后、`FINAL` 之前。只需要 IP 规则时，请用它替换原综合版的订阅行，避免旧订阅继续匹配域名。

```ini
RULE-SET,https://raw.githubusercontent.com/smithwhere/apnic-ip/main/enhanced/CN.list,DIRECT
```

两份纯文本文件均为每行一个 CIDR。Mihomo 可使用下方原版示例的 `classical` 和 `text` 格式，将订阅地址改为增强版地址，同时使用独立的缓存路径。

### 如何补充网段

1. 读取同批原综合版的 IPv4 和 IPv6 文件，保留其中的每个地址。增强版不读取域名列表。
2. 加入 [Misaka chnroutes2](https://github.com/misakaio/chnroutes2) 的 IPv4、[ChanthMiao China-IPv6-List](https://github.com/ChanthMiao/China-IPv6-List) 的 IPv6，以及 [gaoyifan 中国大陆 BGP 列表](https://github.com/gaoyifan/china-operator-ip/tree/ip-lists) 的双栈网段。
3. 补充 [IPtoASN](https://iptoasn.com/) 标为 CN 且 ASN 非零的区间。仅纳入其中与 APNIC CN 或 [DB-IP Country Lite](https://db-ip.com/db/download/ip-to-country-lite) 的 CN 范围重叠的地址。
4. IPv4 和 IPv6 分别精确合并，保留区间之间的空隙。发布前核对覆盖关系，确认当次使用的原版 IP 全部保留。统计中的 IPv4 新增地址按上述加入顺序去重，多个来源共同收录时只计入第一个来源。

增强版优先减少漏匹配。某些跨境运营商、海外机房或任播节点也可能被划入直连。地址覆盖量比网段条数更适合比较不同版本，但不能代表实际地理定位准确率。

[IP Geolocation by DB-IP](https://db-ip.com/) · [增强版数据来源和许可](enhanced/NOTICE.md) · [运行记录](https://github.com/smithwhere/apnic-ip/actions/workflows/update-all.yml)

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

[统一工作流](https://github.com/smithwhere/apnic-ip/actions/workflows/update-all.yml) 每天计划于北京时间 12:15 运行，也可手动运行。修改生成脚本、测试或该工作流并推送到主分支时会自动运行一次。GitHub 调度可能延迟，客户端也需要刷新订阅。

1. 下载一批公开数据。DB-IP 月度文件尚未发布时尝试上月版本。所有处理阶段共用相同的 BGP、DB-IP、IPLocate、GeoLite2 文件以及各自需要的其他数据。
2. 依次生成 APNIC、综合版、增强版、精准版、全量核验版、三库核验版、五库复核版和多地实测版。全量核验与三库核验还会比对数据库 SHA-256 和精确分歧区间摘要。
3. 在临时目录内完成八版构建，核对文件摘要、规则格式、IPv6 一致性与增删差集。保留原有数量保护，例如综合版任一分类下降超过 30% 或增强版覆盖量相较上一版下降超过 10% 时停止更新。
4. 仅暂存指定输出，统一提交并推送。任一来源下载或校验失败均保留上一次成功发布的整批数据。公开仓库使用标准 GitHub 托管运行器和内置凭据，无需另购服务或配置付费密钥。

### 本地生成

在仓库根目录运行以下命令即可测试和重建八版。要求 Python 3.10+ 和 curl。命令会覆盖本地生成文件，推送由 GitHub Actions 单独执行。

```sh
python3 -m unittest discover -s tests -v
python3 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: --no-deps 'maxminddb==3.3.0'
.venv/bin/python -m scripts.build_all
```

原有综合版至五库复核版的独立脚本入口继续保留。单独运行时需自行备齐所依赖的上游文件。统一运行可避免各阶段在不同时间重复下载同一数据库。
