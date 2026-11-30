# <h1 align="center">Adblock Rule Collection</h1>

<p align="center">
  多源广告过滤规则集合，自动整合、去重与转换规则。
</p>

<p align="center">
  <img src="https://img.shields.io/github/stars/REIJI007/Adblock-Rule-Collection?style=flat-square" alt="Stars">
  <img src="https://img.shields.io/github/forks/REIJI007/Adblock-Rule-Collection?style=flat-square" alt="Forks">
  <img src="https://img.shields.io/github/issues/REIJI007/Adblock-Rule-Collection?style=flat-square" alt="Issues">
</p>

## 订阅地址

| 类型 | 完整版 | 精简版 |
|---|---|---|
| ADBLOCK | [订阅](https://raw.githubusercontent.com/REIJI007/Adblock-Rule-Collection/main/ADBLOCK_RULE_COLLECTION.txt) | [订阅](https://raw.githubusercontent.com/REIJI007/Adblock-Rule-Collection/main/ADBLOCK_RULE_COLLECTION_Lite.txt) |
| DNS | [订阅](https://raw.githubusercontent.com/REIJI007/Adblock-Rule-Collection/main/ADBLOCK_RULE_COLLECTION_DNS.txt) | [订阅](https://raw.githubusercontent.com/REIJI007/Adblock-Rule-Collection/main/ADBLOCK_RULE_COLLECTION_DNS_Lite.txt) |
| Hosts | [订阅](https://raw.githubusercontent.com/REIJI007/Adblock-Rule-Collection/main/ADBLOCK_RULE_COLLECTION_HOST.txt) | [订阅](https://raw.githubusercontent.com/REIJI007/Adblock-Rule-Collection/main/ADBLOCK_RULE_COLLECTION_HOST_Lite.txt) |
| Hosts IPv6 | [订阅](https://raw.githubusercontent.com/REIJI007/Adblock-Rule-Collection/main/ADBLOCK_RULE_COLLECTION_HOST_IPV6.txt) | [订阅](https://raw.githubusercontent.com/REIJI007/Adblock-Rule-Collection/main/ADBLOCK_RULE_COLLECTION_HOST_IPV6_Lite.txt) |
| DOMAIN | [订阅](https://raw.githubusercontent.com/REIJI007/Adblock-Rule-Collection/main/ADBLOCK_RULE_COLLECTION_DOMAIN.txt) | [订阅](https://raw.githubusercontent.com/REIJI007/Adblock-Rule-Collection/main/ADBLOCK_RULE_COLLECTION_DOMAIN_Lite.txt) |


## 项目结构

```text
scripts/
├── config/           # 上游订阅源配置
│   └── upstream_sources.json
├── generators/       # Main / Lite 规则生成器
├── core/             # 共享编译、来源识别与来源配置读取模块
└── projections/      # Hosts / DOMAIN 等格式投影模块
```

生成的订阅规则文件继续保留在仓库根目录，订阅 URL 无需改变。

## DNS 规则的语义范围

DNS 规则由 **Main / Lite 聚合 ABP 规则文件**投影生成，输入分别为 `ADBLOCK_RULE_COLLECTION.txt` 和 `ADBLOCK_RULE_COLLECTION_Lite.txt`，不会另行替换为 DNS 上游来源。该过程是有损、保守的语义投影：只输出能够可靠表达为主机名过滤的规则，不追求与浏览器网络过滤规则逐条等价。

DNS 订阅采用 **AdGuard DNS filtering syntax**，不是通用 DNS 协议或任意 DNS 客户端都能直接使用的格式。请用于 AdGuard DNS、AdGuard Home、AdGuard 应用或明确兼容该语法的过滤引擎。

转换边界：
- `||example.com^` 映射为域名及其子域名规则；`@@||example.com^` 映射为对应的 DNS 例外规则。
- Hosts 映射和本项目生成的严格 exact-host URL-authority 正则可投影为仅匹配该主机名的 DNS 规则。
- 未锚定 ABP 文本、ABP 单竖线锚点、任意正则、路径级过滤、元素隐藏规则，以及依赖请求类型或页面上下文的修饰符，不会被猜测性地转换为 DNS 规则。
- 每次生成都会附带转换审计报告：完整版 [audit JSON](https://raw.githubusercontent.com/REIJI007/Adblock-Rule-Collection/main/ADBLOCK_RULE_COLLECTION_DNS.audit.json)，精简版 [Lite audit JSON](https://raw.githubusercontent.com/REIJI007/Adblock-Rule-Collection/main/ADBLOCK_RULE_COLLECTION_DNS_Lite.audit.json)。报告记录输入规模、输出规则数、去重数、拒绝率、拒绝原因和有限样本。CI 使用官方 [AdGuard Filters Compiler](https://github.com/AdguardTeam/FiltersCompiler) 校验 Main / Lite 聚合 ABP 规则，并使用官方 [AdGuard Hostlist Compiler](https://github.com/AdguardTeam/HostlistCompiler) 的 `Validate` 转换校验 DNS 输出；若 DNS 校验会删除或改写任何活动规则，CI 即失败。该工作流不执行 DNS 查询或主机名匹配模拟。

可在仓库 **Actions → Variables** 中设置 `DNS_MAX_REJECTION_RATIO`（0 到 1 之间的小数）作为拒绝率上限；未设置时只生成并记录审计数据，仍会阻止生成空规则列表。

## 规则来源

[AdAway](https://github.com/AdAway/AdAway) · [AdBlocker](https://adblockultimate.net/filters) · [AdGuard](https://github.com/AdguardTeam/AdGuardFilters) · [EasyList](https://github.com/easylist/easylist) · [uBlock Origin](https://github.com/uBlockOrigin/uAssets) · [malware-filter](https://gitlab.com/malware-filter)

## 注意事项

规则可能导致误拦截或网站功能异常。完整版覆盖范围更广，精简版更注重兼容性。

## License

[GPL-3.0](https://github.com/REIJI007/Adblock-Rule-Collection/blob/main/LICENSE-GPL%203.0) · [CC BY-NC-SA 4.0](https://github.com/REIJI007/Adblock-Rule-Collection/blob/main/LICENSE-CC-BY-NC-SA%204.0)
