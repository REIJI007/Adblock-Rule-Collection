#!/usr/bin/env node
/**
 * 使用 AdGuard Filters Compiler 校验单个聚合 ABP 过滤器文件。
 *
 * Filters Compiler 是面向过滤器注册表的库，因此本适配器会创建一个只含单个过滤器的
 * 临时注册表目录，并调用其公开的 compile() API。编译产物不会发布，也不会复制回仓库。
 */
import { cp, mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";

async function loadFiltersCompiler() {
    const modulePath = process.env.ADGUARD_FILTERS_COMPILER_MODULE;
    return modulePath
        ? import(pathToFileURL(modulePath).href)
        : import("@adguard/filters-compiler");
}

async function main() {
    const { compile } = await loadFiltersCompiler();
    const inputPath = process.argv[2];
    if (!inputPath) {
        throw new Error("Usage: validate_adguard_filters.mjs <aggregated-abp-file>");
    }

    const absoluteInput = path.resolve(inputPath);
    const name = path.basename(absoluteInput);
    const isLite = name.includes("Lite");
    const filterId = isLite ? 2 : 1;
    const tempRoot = await mkdtemp(path.join(os.tmpdir(), "adguard-filters-compiler-"));
    const filtersRoot = path.join(tempRoot, "filters");
    const filterDir = path.join(filtersRoot, `filter_${filterId}_validation`);
    const reportPath = path.join(tempRoot, "filters-compiler-report.txt");
    const diffPath = path.join(filterDir, "diff.txt");

    try {
        await mkdir(filterDir, { recursive: true });
        await cp(absoluteInput, path.join(filterDir, "template.txt"));
        await writeFile(
            path.join(filterDir, "metadata.json"),
            JSON.stringify({
                filterId,
                name: `AdBlock Rule Collection ${isLite ? "Lite" : "Main"} validation`,
                description: "Temporary CI validation input; not a published registry filter.",
                subscriptionUrl: absoluteInput,
                trustLevel: "full",
            }, null, 2),
            "utf8",
        );

        // platformsPath 传 null 时，只运行官方的规则编译/校验阶段，
        // 不生成各平台产物包，也不下载优化统计数据。
        await compile(
            filtersRoot,
            undefined,
            reportPath,
            null,
            [filterId],
            [],
        );

        const report = await readFile(reportPath, "utf8");
        const excludedMatch = report.match(/Excluded rules:\s*(\d+)/);
        const compiledMatch = report.match(/Compiled rules:\s*(\d+)/);
        if (!excludedMatch || !compiledMatch) {
            throw new Error("AdGuard Filters Compiler did not produce a recognizable validation report.");
        }

        const excludedCount = Number(excludedMatch[1]);
        const compiledCount = Number(compiledMatch[1]);
        if (compiledCount === 0) {
            throw new Error(`AdGuard Filters Compiler produced no rules for ${name}.`);
        }

        // "Excluded rules" 统计的是 diff.txt 的行数而非规则数：每个条目由一行
        // "! <原因>" 注释加上一行原始规则组成。原因分为三类：
        //   - "! Error: ..."                 -> 规则无效并被丢弃（判定失败）
        //   - "! Rule "x" converted to: "y"" -> 规则被保留，只是改写为 AdGuard 写法
        //     （如 3p -> third-party），不属于拒绝
        //   - 其他任何原因                   -> 规则被排除列表剔除（判定失败）
        const diff = excludedCount > 0 ? await readFile(diffPath, "utf8").catch(() => "") : "";
        const lines = diff.split(/\r?\n/).filter(Boolean);
        const invalid = [];
        const dropped = [];
        let converted = 0;
        for (let i = 0; i < lines.length; i += 1) {
            const reason = lines[i];
            if (!reason.startsWith("! ")) continue;
            const rule = lines[i + 1] && !lines[i + 1].startsWith("! ") ? lines[i + 1] : "";
            if (rule) i += 1;
            if (reason.startsWith("! Error:")) invalid.push(reason);
            else if (/^! Rule ".*" converted to: ".*"$/.test(reason)) converted += 1;
            else dropped.push(`${reason}\n${rule}`);
        }
        if (excludedCount > 0 && lines.length === 0) {
            throw new Error(`AdGuard Filters Compiler reported ${excludedCount} excluded lines for ${name}, but no diff was readable.`);
        }

        if (invalid.length > 0 || dropped.length > 0) {
            const sample = [...invalid, ...dropped].slice(0, 16).join("\n");
            throw new Error(
                `AdGuard Filters Compiler rejected ${invalid.length} invalid rule(s) `
                + `and excluded ${dropped.length} rule(s) in ${name}.\n${sample}`,
            );
        }

        console.log(
            `${name}: AdGuard Filters Compiler accepted ${compiledCount} compiled lines; `
            + `no invalid or excluded rules (${converted} rule(s) only respelled to AdGuard syntax).`,
        );
    } finally {
        await rm(tempRoot, { recursive: true, force: true });
    }
}

main().catch((error) => {
    console.error(error instanceof Error ? error.stack || error.message : String(error));
    process.exitCode = 1;
});
