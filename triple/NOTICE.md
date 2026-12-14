# 三库核验版 IP 数据来源与许可

本目录以[全量核验版](../verified/NOTICE.md)的 IPv4 和 IPv6 列表为基础。保留[精准版](../precise/NOTICE.md)、[增强版](../enhanced/NOTICE.md)和[综合版](../rules/NOTICE.md)的上游署名与许可声明。

- [IP Geolocation by DB-IP](https://db-ip.com/)。[IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite) 按 [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) 发布。
- IP address data powered by [IPLocate.io](https://www.iplocate.io/)。[IP to Country](https://github.com/iplocate/ip-address-databases/tree/main/ip-to-country) 按 [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) 发布。
- This product includes GeoLite Data created by MaxMind, available from [https://www.maxmind.com](https://www.maxmind.com/). Database and Contents Copyright © 2026 MaxMind, Inc. 使用 [GeoLite2 Country](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/) 的实际定位字段，通过 [GitSquared/node-geolite2-redist](https://github.com/GitSquared/node-geolite2-redist/tree/master/redist) 获取压缩包与校验值。适用 [MaxMind GeoLite 最终用户许可协议](https://www.maxmind.com/en/geolite/eula)。该库包含 [GeoNames](https://www.geonames.org/) 提供的地理数据，按 [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) 发布。

三库核验版只对前两库一票 CN、一票非 CN 的范围应用第三票。仅剔除其中 GeoLite2 也明确标注为非 CN 的子区间，再合并相邻区间并输出 CIDR。仓库只发布衍生分流规则和统计，不包含 GeoLite2 数据库。使用最新版本，及时删除过期数据。定位存在误差，请勿用于识别个人、家庭或具体街道地址。

衍生地址列表按 [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) 共享。请保留上述署名、许可链接和修改说明，并遵守上游适用条款。
