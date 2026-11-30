#!/usr/bin/env node
/**
 * Validate one aggregated ABP filter with AdGuard Filters Compiler.
 *
 * Filters Compiler is a registry-oriented library, so this adapter creates a
 * temporary one-filter registry directory and calls its public compile() API.
 * No compiled output is published or copied back into the repository.
 */
import { cp, mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { compile } from "@adguard/filters-compiler";

async function main() {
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

        // A null platformsPath runs the official rule compilation/validation
        // stage without generating platform bundles or downloading optimization
        // statistics.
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

        // "Excluded rules" counts diff.txt LINES, not rules: every entry is a
        // "! <reason>" comment followed by the original rule. Reasons are either
        //   - "! Error: ..."               -> rule is invalid and dropped (fail)
        //   - "! Rule "x" converted to: "y"" -> rule is kept, only respelled for
        //     AdGuard (e.g. 3p -> third-party); this is not a rejection
        //   - anything else                -> rule was dropped by exclusions (fail)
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
