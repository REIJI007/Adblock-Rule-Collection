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

## 规则来源

[AdAway](https://github.com/AdAway/AdAway) · [AdBlocker](https://adblockultimate.net/filters) · [AdGuard](https://github.com/AdguardTeam/AdGuardFilters) · [EasyList](https://github.com/easylist/easylist) · [uBlock Origin](https://github.com/uBlockOrigin/uAssets) · [malware-filter](https://gitlab.com/malware-filter)

## 注意事项

规则可能导致误拦截或网站功能异常。完整版覆盖范围更广，精简版更注重兼容性。

## License

[GPL-3.0](https://github.com/REIJI007/Adblock-Rule-Collection/blob/main/LICENSE-GPL%203.0) · [CC BY-NC-SA 4.0](https://github.com/REIJI007/Adblock-Rule-Collection/blob/main/LICENSE-CC-BY-NC-SA%204.0)
