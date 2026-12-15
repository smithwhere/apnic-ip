# 多地实测版的判定与数据来源

[订阅 CN.list](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/measured/CN.list) 只包含 IPv4 和 IPv6 的 CIDR 规则。每次取同一轮的[五库复核版](../reviewed/NOTICE.md)为基准。只重新判断 IPv4，IPv6 原样沿用。香港、澳门、台湾不计入大陆直连。增删针对地址范围计算，聚合后的 CIDR 条数可能增加或减少。

## 看懂本次结果

- [统计](stats.json)中的 `from_reviewed_pending` 为上游的 `keep` 和 `defer` 两类地址数之和。`candidates` 还包括云厂商标注与名单不符的部分、APNIC 登记为 CN 且至少 100 个 RIS 对等节点可见的表外地址，以及实测另行发现的差异，按地址去重。
- [判定明细](audit.tsv)逐段列出五库大陆票与非大陆票、厂商地区、实测结论和路由是否可见。缺少定位的库弃票。`keep` 表示维持直连，`defer` 表示暂不补入。
- [实际剔除](removed.txt)与[实际补入](added.txt)是本版相对五库复核版的精确差集。无变化时对应文件为空。增删明细不作为独立订阅。
- [实测明细](observations.tsv)按回包地址和公开探针编号记录测量编号、来源网络、时间、往返延迟及判定依据。探针所在地区表示观测点的位置。没有回包不会获得地理位置票。
- `observed` 计入至少有一次有效观测的候选地址。`multisite` 只计入至少两个独立地点实测的地址，包括结果不一致或不能定位的情况。两者都不能当作准确率。只看五库待决范围时，可用 `pending_observed` 和 `pending_multisite`。

## 判定条件

新增、剔除均要求 [RIPE RIS](https://ris.ripe.net/docs/ris-whois/) 能观察到覆盖该地址的非默认 IPv4 路由。登记国家和 BGP 路由本身均不能证明物理位置。所有候选都按厂商、定位库、路由与实测地址的实际边界切分。厂商归属不明、互相冲突、可能存在任播或实测与拟调整方向矛盾时维持原判。

| 处理 | 需要同时满足的证据 |
| --- | --- |
| 剔除 `provider_outside` | 厂商明确标注为非大陆。至少三库认为在大陆外，至少两库与厂商地区相同，其中包括 IPinfo Lite 或 ip2region |
| 剔除 `measured_outside` | 两地实测均排除大陆，至少两库标为非大陆，且无厂商大陆标注 |
| 剔除 `three_distant_sites` | 三处不同网络、两两间距至少 25 公里的探针均能在额外留出 500 公里余量后排除大陆，至少一库也标为非大陆，且无厂商大陆标注 |
| 补入 `unanimous_registered_routed` | 五库全票判为大陆，APNIC 登记为 CN，覆盖路由至少有 100 个 RIS 对等节点可见，且无反向证据。这项判定不要求每个 IP 有回包 |
| 补入 `provider_mainland` | 厂商明确标注为大陆。至少三库投大陆票，其中包括 IPinfo Lite 或 ip2region |
| 补入 `measured_mainland` | 两地实测均支持大陆，至少三库投大陆票，其中包括 IPinfo Lite 或 ip2region |
| 补入 `registered_five_and_observed` | APNIC 登记为 CN，五库一致判为大陆，多个独立地点有相容回包，至少一个大陆探针往返时间低于 10 毫秒，且无相反证据 |

缺少实测的地址仅可通过厂商和定位库联合确认，或满足上表的五库全票、登记与路由联合补入条件。100 个对等节点是本项目对路由可见度的要求，并不代表 100 次定位测量。基于实测的调整仅作用于确切回包的单个 IPv4。实测只覆盖公开观测样本，无法保证每个候选地址都有回包。

## 多地网络实测

使用 [RIPE Atlas 内置测量](https://atlas.ripe.net/docs/getting-started/built-in-measurements/) 的 IPv4 拓扑测量 [5051](https://atlas.ripe.net/measurements/5051/) 和 [5151](https://atlas.ripe.net/measurements/5151/)。读取 [公开结果](https://atlas.ripe.net/docs/apis/rest-api-manual/measurements/results-and-latest/) 与[探针档案](https://ftp.ripe.net/ripe/atlas/probes/archive/)。只读取已有记录，不对候选网段发起扫描或向 Atlas 创建测量任务。

1. 每轮提取两个测量各 30 分钟的结果。采样窗口按 UTC 每 15 分钟对齐，留出至少 15 分钟等待上报。每个跳点须有同一个 IPv4 的两次有效回包，取第二小 RTT，再按探针保留最小值。排除无效、迟到和重复回包。每天校验上轮观测文件的 SHA-256，仅复用 72 小时内仍能核对探针网络、地区和判定方向的记录。同一探针对同一地址有新数据时以新数据为准。若当天新数据下载或规模校验失败，旧样本不能代替新数据通过校验。
2. 两个地点必须使用不同探针、不同 ASN，并相距至少 25 公里。每个探针的估计距离上限取 RTT 毫秒数乘 150 公里，再加 80 公里余量。两个可达区域互不相交时对该 IP 停止判断。超过 128 个探针的地址也暂缓调整。
3. 只有距离上限能排除大陆外围包络，才支持非大陆判断。大陆方向只采用位于保守内陆区域内的距离范围。近边境和大延迟通常不能区分地区。参数见 [atlas.py](../scripts/atlas.py)，均属项目采用的保守估计，设备位置、隧道和任播都可能产生误差。
4. `outside`、`mainland` 表示两地支持。`outside_3` 表示三地都满足更严格的境外距离条件。`near_outside`、`near_cn` 表示仅部分观测提供方向信息，用于阻止反向调整。`single`、`uncertain`、`unseen` 分别表示缺乏独立地点、不能定位、没有有效观测。`conflict`、`crowded` 表示测量矛盾或探针过多。`compatible` 仅表示多地回包相容且存在大陆低延迟观测。

## 数据来源与署名

- 使用 [AWS](https://ip-ranges.amazonaws.com/geo-ip-feed.csv)、[华为云](https://res-static.hc-cdn.cn/cloudbu-site/china/zh-cn/IP-location/google-geo-feed.csv)、[Zenlayer](https://geofeed.zenlayer.net/geofeed.csv)、[Akamai](https://ipgeo.akamai.com/akamai-geofeed.csv)、[Linode](https://ipgeo.akamai.com/linode-geofeed.csv) 和 [DigitalOcean](https://digitalocean.com/geo/google.csv) 发布的地理位置表。CN 还须有明确的大陆省区标记。港澳台单列。
- [Azure 中国](https://www.microsoft.com/en-us/download/details.aspx?id=57062) 仅采用 AzureCloud 的中国东部和北部区域条目。[Cloudflare 中国网络](https://developers.cloudflare.com/china-network/reference/infrastructure/) 仅采用京东云回源地址。两项都是区域清单。
- IP address data powered by [IPinfo](https://ipinfo.io/) and [IPLocate.io](https://www.iplocate.io/)。[ip2region](https://github.com/lionsoul2014/ip2region) · [IP Geolocation by DB-IP](https://db-ip.com/)。This product includes GeoLite Data created by MaxMind, available from [https://www.maxmind.com](https://www.maxmind.com/). Database and Contents Copyright © 2026 MaxMind, Inc.
- 延续[五库复核版的上游来源与许可](../reviewed/NOTICE.md)。衍生地址列表按 [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) 共享，请保留署名、许可和变更说明。RIPE Atlas 观测数据来自 RIPE NCC，适用 [RIPE Atlas 服务条款](https://www.ripe.net/about-us/legal/ripe-atlas-service-terms-and-conditions/)。本项目用于非商业网络测量和路由研究。

任一输入、摘要、分区或差集校验失败时，整批保留上一次发布。候选超过五库复核版 IPv4 地址数的 1%，或增删地址数之和超过其 0.1% 时，也暂停本轮发布。
