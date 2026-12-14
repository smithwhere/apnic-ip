# 分流数据的来源和许可

- [APNIC 每日分配统计](https://ftp.apnic.net/stats/apnic/README.TXT) 提供登记为 CN 的分配和指派范围。APNIC 对报告的准确性不作保证，也不承担因使用报告所导致的损失或损害。
- [IP Geolocation by DB-IP](https://db-ip.com/)。[DB-IP IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite) 采用 [Creative Commons Attribution 4.0 International](https://creativecommons.org/licenses/by/4.0/) 许可。此处提取 CN 地址区间，与 APNIC 和 BGP 范围进行集合运算后重新编码为 CIDR。转载这些数据时请保留来源、许可链接和修改说明。
- [gaoyifan/china-operator-ip](https://github.com/gaoyifan/china-operator-ip/tree/ip-lists) 的 `china46.txt` 提供 BGP 分类结果。本项目筛选并合并了这些前缀。MIT 许可原文见下方。
- [felixonmars/dnsmasq-china-list](https://github.com/felixonmars/dnsmasq-china-list) 提供国内域名规则。本项目转换格式，筛选顶级域名，删除冗余后缀。原项目使用 [WTFPL v2](https://github.com/felixonmars/dnsmasq-china-list/blob/master/LICENSE)，Copyright © 2013 Felix Yan。

## china-operator-ip

```text
MIT License

Copyright (c) 2017 Yifan Gao

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

```
