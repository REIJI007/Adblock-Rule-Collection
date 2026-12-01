# 审计报告

本目录保存 Main / Lite 两条规则链路的机器可读审计报告。ABP 报告采用 gzip 压缩存储，解压后为完整 JSON；DNS 报告继续使用普通 JSON。

## 报告清单

| 文件 | 审计阶段 | 输入 → 输出 |
|---|---|---|
| [ADBLOCK_RULE_COLLECTION_ABP.audit.json.gz](./ADBLOCK_RULE_COLLECTION_ABP.audit.json.gz) | ABP Main 编译审计 | 上游来源 → `ADBLOCK_RULE_COLLECTION.txt` |
| [ADBLOCK_RULE_COLLECTION_ABP_Lite.audit.json.gz](./ADBLOCK_RULE_COLLECTION_ABP_Lite.audit.json.gz) | ABP Lite 编译审计 | Lite 上游来源 → `ADBLOCK_RULE_COLLECTION_Lite.txt` |
| [ADBLOCK_RULE_COLLECTION_DNS.audit.json](./ADBLOCK_RULE_COLLECTION_DNS.audit.json) | DNS Main 投影审计 | `ADBLOCK_RULE_COLLECTION.txt` → `ADBLOCK_RULE_COLLECTION_DNS.txt` |
| [ADBLOCK_RULE_COLLECTION_DNS_Lite.audit.json](./ADBLOCK_RULE_COLLECTION_DNS_Lite.audit.json) | DNS Lite 投影审计 | `ADBLOCK_RULE_COLLECTION_Lite.txt` → `ADBLOCK_RULE_COLLECTION_DNS_Lite.txt` |

## ABP 编译审计的范围

ABP 报告由对应的 Python 生成器直接产生，记录：

- 来源格式、来源状态、输入行数及来源下载失败；
- 每个来源输出的唯一规则数、重复规则数；
- 按目标配置排除的规则、来源、行号和原因；
- 无法安全转换的规则、来源、行号和错误原因；
- 上游排除元数据的应用情况；
- 最终唯一规则总数及 Universal 目标配置。

报告可能包含数百万条逐规则排除诊断，因此原始 JSON 体积很大。工作流会先生成完整 JSON，再使用 gzip 压缩后提交到 Git，避免超过 GitHub 单文件 100 MB 限制。解压方式：

```bash
# 解压 Main ABP 审计报告
gzip -dk audit/ADBLOCK_RULE_COLLECTION_ABP.audit.json.gz

# 解压 Lite ABP 审计报告
gzip -dk audit/ADBLOCK_RULE_COLLECTION_ABP_Lite.audit.json.gz
```

默认严格模式下，来源失败、必需的上游排除元数据缺失或存在未知语义转换错误，都会阻止成品发布。已知的目标不兼容规则会被显式记录为目标排除项，不应与无效 ABP 规则混为一谈。

## DNS 投影审计的范围

DNS 报告记录 ABP 到 AdGuard DNS 语法的投影结果，包括候选行数、拒绝数及比例、转换数量、拒绝原因、重复规则、`$badfilter` 处理数量和拒绝样例。

**DNS 报告中的 rejected 不等于 ABP 编译失败或 ABP 成品丢失规则。** 它表示对应 ABP 条目不能在有语义保证的前提下表达为 DNS 规则。例如 URL 路径过滤、请求类型修饰符和非主机名匹配模式，本来就不属于 DNS 规则的表达范围。

## CI 校验与触发策略

生成工作流还会调用 AdGuard 官方 Filters Compiler 校验 ABP 成品；DNS 工作流会调用 AdGuard Hostlist Compiler 校验 DNS 成品。校验失败会阻止工作流发布。

ABP 工作流忽略仅涉及生成结果与审计目录的 push 事件，避免“生成报告 → 提交 → 再次生成”的递归触发。对生成脚本、来源配置和工作流本身的变更仍会触发构建。
