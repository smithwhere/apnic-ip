# 复核版的判定与数据来源

本目录从[三库核验版](../triple/NOTICE.md)生成。保留其上游数据的署名与许可。订阅只需 [CN.list](CN.list)，不应把剔除清单当成直连规则。

## 如何阅读复核结果

[逐段明细](audit.tsv) 只包含本次两批候选 IPv4。每行列出 CIDR、地址数、处理结果、原因、大陆票数和非大陆票数。五库中未投票的数量等于 5 减去两列票数。计数包含子网的起止地址。相邻且判定相同的区间会重新合并，所以子网条数和地址数的增减方向可能不同。

| 结果 | 原因 | 含义 |
| --- | --- | --- |
| `remove` | `same_non_cn_region` | IPinfo、ip2region 和原三库中至少一家指向同一非大陆地区，且没有厂商大陆标注 |
| `keep` | `external_disagreement` | 两家外部库均指向非大陆，但地区不同 |
| `keep` | `no_third_match` | 两家外部库指向同一非大陆地区，原三库没有给出相同地区 |
| `keep` | `operator_cn` | 厂商明确标为大陆，优先保留 |
| `add` | `operator_and_cn_majority` | 厂商明确标为大陆、厂商数据无冲突、路由可见，至少三库标为大陆且包含一家外部库 |
| `defer` | `insufficient_cn` | 厂商和路由符合要求，但大陆定位证据不足 |

[剔除](removed.txt)与[补入](added.txt)清单记录相对同次输入三库版的精确差集。[统计](stats.json)中的 `candidate_sha256` 是把每批候选分别去重、合并、按地址升序转成最少 CIDR 后，按每行一个 CIDR、LF 结尾计算的 SHA-256。每日基于三库版重新筛选，增删结果只对当次输入有效。

首次复核的输入为 [7a26fa2 的三库版](https://github.com/smithwhere/apnic-ip/tree/7a26fa20e07aa58bf3c831386b283273ea914615/triple)。两批候选与 2026 年 12 月 15 日的核验报告按地址集合完全一致。原表内 30,128 个候选剔除 5,124 个，保留 25,004 个。原表外 1,630 个候选补入 1,614 个，暂缓 16 个。当前结果请查看实时统计。

## 数据与口径

- IP address data powered by [IPinfo](https://ipinfo.io/)。使用 [IPinfo Lite](https://ipinfo.io/lite) 的国家或地区字段，经 [NetworkCats 镜像](https://github.com/NetworkCats/IPinfoLite-Download/releases) 下载并核对发布文件摘要。数据按 [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) 发布。
- 使用 [ip2region](https://github.com/lionsoul2014/ip2region) 的 [IPv4 源数据](https://github.com/lionsoul2014/ip2region/blob/master/data/ipv4_source.txt)。省份标为香港、澳门、台湾时分别按 HK、MO、TW 处理。国家标为 CN 但省份无法确认时弃票。参见[上游许可](https://github.com/lionsoul2014/ip2region/blob/master/LICENSE.md)。
- [IP Geolocation by DB-IP](https://db-ip.com/) · IP address data powered by [IPLocate.io](https://www.iplocate.io/)。This product includes GeoLite Data created by MaxMind, available from [https://www.maxmind.com](https://www.maxmind.com/). Database and Contents Copyright © 2026 MaxMind, Inc. 完整署名、下载来源及适用条款见[三库核验版声明](../triple/NOTICE.md)。DB-IP 月份与三库版相同。只使用 MaxMind 的定位字段，注册地、WHOIS 和 ASN 注册国家不投票。
- 厂商地区数据来自 [AWS](https://ip-ranges.amazonaws.com/geo-ip-feed.csv)、[华为云](https://res-static.hc-cdn.cn/cloudbu-site/china/zh-cn/IP-location/google-geo-feed.csv)、[Zenlayer](https://geofeed.zenlayer.net/geofeed.csv)。须有明确的中国大陆省级地区代码。另取 [Cloudflare 中国网络](https://developers.cloudflare.com/china-network/reference/infrastructure/) 公布的[京东云回源子网](https://api.cloudflare.com/client/v4/ips?networks=jdcloud)，仅使用 `jdcloud_cidrs` 中的 IPv4。
- 使用 [RIPE NCC Routing Information Service](https://ris.ripe.net/docs/ris-whois/) 的 [IPv4 路由快照](https://www.ris.ripe.net/dumps/riswhoisdump.IPv4.gz)。至少一个 RIS 对等节点观察到覆盖该地址的非默认路由，才纳入补漏候选。路由可见性无法证明设备实际物理位置。

校验输入摘要、数据库类型、数据规模、子网边界和输出差集。若候选总量异常超过三库版 IPv4 的 1%，自动暂停当次发布，等候检查。数据库仅在构建过程中临时使用。仓库只发布衍生分流结果、复核结论和统计。定位库可能有共同误差，名单不适用于识别个人或精确住址。衍生列表按 [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) 共享，请保留署名、许可链接及修改说明，并遵守各上游条款。
