#!/usr/bin/env node
/**
 * 使用官方 AdGuard Hostlist Compiler 校验 AdGuard DNS 过滤语法。
 *
 * 编译器的 Validate 转换会移除不兼容的条目。本适配器把任何被移除或被改写的
 * 有效输入规则都视为 CI 硬性失败；它不会执行 DNS 查询，也不模拟主机名匹配。
 */
import { readFile } from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";

async function loadHostlistCompiler() {
    const modulePath = process.env.ADGUARD_HOSTLIST_COMPILER_MODULE;
    const loaded = modulePath
        ? await import(pathToFileURL(modulePath).href)
        : await import("@adguard/hostlist-compiler");
    const compiler = loaded.default || loaded.HostlistCompiler;
    if (typeof compiler !== "function") {
        throw new Error("AdGuard Hostlist Compiler does not expose its expected API.");
    }
    return compiler;
}

function activeRules(text) {
    return text
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => line && !line.startsWith("!") && !line.startsWith("#"));
}

async function validateFile(inputPath, HostlistCompiler) {
    const absoluteInput = path.resolve(inputPath);
    const input = await readFile(absoluteInput, "utf8");
    const before = activeRules(input);
    if (before.length === 0) {
        throw new Error(`${inputPath}: no active DNS rules found.`);
    }

    const compiled = await HostlistCompiler({
        name: "AdBlock Rule Collection DNS validation",
        sources: [{
            name: path.basename(inputPath),
            source: absoluteInput,
            type: "adblock",
            transformations: ["Validate"],
        }],
    });
    const after = activeRules(compiled.join("\n"));
    const afterSet = new Set(after);
    const beforeSet = new Set(before);
    const rejected = before.filter((rule) => !afterSet.has(rule));
    const unexpected = after.filter((rule) => !beforeSet.has(rule));

    if (rejected.length > 0 || unexpected.length > 0) {
        const lines = [
            `${inputPath}: Hostlist Compiler validation changed the active rule set.`,
            `Input rules: ${before.length}; validated rules: ${after.length}; `
                + `rejected: ${rejected.length}; unexpected: ${unexpected.length}.`,
        ];
        if (rejected.length > 0) {
            lines.push("Rejected rule samples:", ...rejected.slice(0, 20).map((rule) => `  - ${rule}`));
        }
        if (unexpected.length > 0) {
            lines.push("Unexpected rule samples:", ...unexpected.slice(0, 20).map((rule) => `  - ${rule}`));
        }
        throw new Error(lines.join("\n"));
    }

    console.log(
        `${inputPath}: AdGuard Hostlist Compiler Validate accepted all ${before.length} active rules.`,
    );
}

async function main() {
    const HostlistCompiler = await loadHostlistCompiler();
    const files = process.argv.slice(2);
    if (files.length === 0) {
        throw new Error(
            "Usage: validate_adguard_dns.mjs <dns-filter-file> [<dns-filter-file> ...]",
        );
    }
    for (const file of files) {
        // 逐个顺序执行，以限制处理大体量 Main / Lite 列表时的内存占用。
        // eslint-disable-next-line no-await-in-loop
        await validateFile(file, HostlistCompiler);
    }
}

main().catch((error) => {
    console.error(error instanceof Error ? error.stack || error.message : String(error));
    process.exitCode = 1;
});
