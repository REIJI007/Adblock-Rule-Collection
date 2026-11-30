# <h1 align="center">Adblock Rule Collection</h1>

<p align="center">
  多源广告过滤规则集合，自动整合、去重与转换规则。
</p>

<p align="center">
  <img src="https://img.shields.io/github/stars/REIJI007/Adblock-Rule-Collection?style=flat-square" alt="Stars">
  <img src="https://img.shields.io/github/forks/REIJI007/Adblock-Rule-Collection?style=flat-square" alt="Forks">
  <img src="https://img.shields.io/github/issues/REIJI007/Adblock-Rule-Collection?style=flat-square" alt="Issues">
</p>

## 编译器运行时

项目使用官方 AdGuard Filters Compiler 和 AdGuard Hostlist Compiler 执行 ABP 与 DNS 规则语义校验。每次工作流调用都会检查 npm 的 `latest` dist-tag，优先使用通过 API 检查的最新版本；当 npm registry 或包下载不可用时，则验证并使用仓库内置的完整运行时快照（包含生产依赖）。

内置快照及第三方许可证位于 `vendor/adguard-compilers/`。GitHub Actions 每周检查并通过 PR 提议更新快照。上游仓库或 npm registry 暂时不可用时，已内置的版本仍可离线执行；但离线期间无法获知或取得尚未内置的新版本。

## 订阅地址

| 类型 | 完整版 | 精简版 |
|---|---|---|
| ADBLOCK | [订阅](https://raw.githubusercontent.com/REIJI007/Adblock-Rule-Collection/main/ADBLOCK_RULE_COLLECTION.txt) | [订阅](https://raw.githubusercontent.com/REIJI007/Adblock-Rule-Collection/main/ADBLOCK_RULE_COLLECTION_Lite.txt) |
| DNS | [订阅](https://raw.githubusercontent.com/REIJI007/Adblock-Rule-Collection/main/ADBLOCK_RULE_COLLECTION_DNS.txt) | [订阅](https://raw.githubusercontent.com/REIJI007/Adblock-Rule-Collection/main/ADBLOCK_RULE_COLLECTION_DNS_Lite.txt) |
| Hosts | [订阅](https://raw.githubusercontent.com/REIJI007/Adblock-Rule-Collection/main/ADBLOCK_RULE_COLLECTION_HOST.txt) | [订阅](https://raw.githubusercontent.com/REIJI007/Adblock-Rule-Collection/main/ADBLOCK_RULE_COLLECTION_HOST_Lite.txt) |
| Hosts IPv6 | [订阅](https://raw.githubusercontent.com/REIJI007/Adblock-Rule-Collection/main/ADBLOCK_RULE_COLLECTION_HOST_IPV6.txt) | [订阅](https://raw.githubusercontent.com/REIJI007/Adblock-Rule-Collection/main/ADBLOCK_RULE_COLLECTION_HOST_IPV6_Lite.txt) |
| DOMAIN | [订阅](https://raw.githubusercontent.com/REIJI007/Adblock-Rule-Collection/main/ADBLOCK_RULE_COLLECTION_DOMAIN.txt) | [订阅](https://raw.githubusercontent.com/REIJI007/Adblock-Rule-Collection/main/ADBLOCK_RULE_COLLECTION_DOMAIN_Lite.txt) |


## 规则来源

[AdAway](https://github.com/AdAway/AdAway) · [AdBlocker](https://adblockultimate.net/filters) · [AdGuard](https://github.com/AdguardTeam/AdGuardFilters) · [EasyList](https://github.com/easylist/easylist) · [uBlock Origin](https://github.com/uBlockOrigin/uAssets) · [malware-filter](https://gitlab.com/malware-filter)

## 注意事项

规则可能导致误拦截或网站功能异常。完整版覆盖范围更广，精简版更注重兼容性。

## License

[GPL-3.0](https://github.com/REIJI007/Adblock-Rule-Collection/blob/main/LICENSE-GPL%203.0) · [CC BY-NC-SA 4.0](https://github.com/REIJI007/Adblock-Rule-Collection/blob/main/LICENSE-CC-BY-NC-SA%204.0)
