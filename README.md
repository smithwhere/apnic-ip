# apnic-ip

[![APNIC](https://github.com/smithwhere/apnic-ip/actions/workflows/update-apnic.yml/badge.svg)](https://github.com/smithwhere/apnic-ip/actions/workflows/update-apnic.yml)
[![国内分流](https://github.com/smithwhere/apnic-ip/actions/workflows/update-routing.yml/badge.svg)](https://github.com/smithwhere/apnic-ip/actions/workflows/update-routing.yml)

**[国内直连规则集 CN.list](https://raw.githubusercontent.com/smithwhere/apnic-ip/main/rules/CN.list)** 同时包含域名后缀、IPv4 和 IPv6 网段。匹配后使用的策略由客户端指定。未匹配的请求继续执行客户端的其他规则。

## 使用分流规则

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

## 分流依据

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
- 两项任务均可手动运行。GitHub 调度可能有延迟，客户端也需要定期刷新订阅。计算脚本或分流工作流变更时会自动测试并生成一遍。
- 下载或校验失败时保留仓库中的上一版。若任一分类的输出条数比上一版下降超过 30%，任务会暂停本次发布，等待核查。文件无变化时跳过提交。

本地复现需要 Python 3.10+、curl 和仓库里的 `apnic/CN/`。在仓库根目录执行下面两条命令。

```sh
python3 -m unittest discover -s tests -v
python3 -I scripts/build_routing.py
```
