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


## 项目架构

```mermaid
flowchart LR
    SRC["上游订阅源<br/>scripts/config/upstream_sources.json"]

    subgraph GEN["规则生成（每 20 分钟）"]
        CORE["scripts/core<br/>来源读取 · 格式识别 · 兼容契约"]
        G["Adblock_Rule_Generator.py<br/>Adblock_Rule_Generator_Lite.py"]
        CORE --> G
    end

    SRC --> CORE
    G --> ABP["ADBLOCK 聚合规则<br/>Main / Lite"]

    subgraph PROJ["格式投影"]
        DNS["DNS 转换<br/>（工作流内置）"]
        DP["domain_projection.py"]
    end

    ABP --> DNS --> O1["DNS<br/>AdGuard DNS 语法"]
    ABP --> DP
    DP --> O2["Hosts / Hosts IPv6"]
    DP --> O3["DOMAIN"]

    ABP -. 校验 .-> V1["AdGuard Filters Compiler"]
    O1 -. 校验 .-> V2["AdGuard Hostlist Compiler"]

    ABP & O1 & O2 & O3 --> REL["仓库根目录订阅文件 · Release"]
```

```text
scripts/
├── config/
│   └── upstream_sources.json          # 上游订阅源配置
├── core/
│   ├── upstream_sources.py            # 读取来源配置
│   ├── upstream_source_classifier.py  # 识别上游内容格式
│   └── universal_compat.py            # 跨引擎（AdGuard / uBlock Origin）共享语法兼容契约
├── generators/
│   ├── Adblock_Rule_Generator.py      # Main 规则生成器
│   └── Adblock_Rule_Generator_Lite.py # Lite 规则生成器
└── projections/
    ├── domain_projection.py           # ABP → Hosts / DOMAIN 投影
    ├── validate_adguard_filters.mjs   # 聚合 ABP 规则校验（AdGuard Filters Compiler）
    └── validate_adguard_dns.mjs       # DNS 规则校验（AdGuard Hostlist Compiler）
```

所有订阅文件均由 GitHub Actions 定时生成并保存在仓库根目录，订阅 URL 保持不变。修改生成器或投影模块的 PR 会自动运行语义回归测试。

## 规则来源

[AdAway](https://github.com/AdAway/AdAway) · [AdBlocker](https://adblockultimate.net/filters) · [AdGuard](https://github.com/AdguardTeam/AdGuardFilters) · [EasyList](https://github.com/easylist/easylist) · [uBlock Origin](https://github.com/uBlockOrigin/uAssets) · [malware-filter](https://gitlab.com/malware-filter)

## 注意事项

规则可能导致误拦截或网站功能异常。完整版覆盖范围更广，精简版更注重兼容性。

## License

[GPL-3.0](https://github.com/REIJI007/Adblock-Rule-Collection/blob/main/LICENSE-GPL%203.0) · [CC BY-NC-SA 4.0](https://github.com/REIJI007/Adblock-Rule-Collection/blob/main/LICENSE-CC-BY-NC-SA%204.0)
