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

        if (excludedCount > 0 || report.includes("INVALID RULES:")) {
            const diff = await readFile(diffPath, "utf8").catch(() => "");
            const sample = diff.split(/\r?\n/).filter(Boolean).slice(0, 16).join("\n");
            throw new Error(
                `AdGuard Filters Compiler rejected ${excludedCount} rule entries in ${name}.\n`
                + (sample || report.slice(0, 4000)),
            );
        }

        console.log(
            `${name}: AdGuard Filters Compiler accepted ${compiledCount} compiled lines; `
            + "no excluded or invalid rules.",
        );
    } finally {
        await rm(tempRoot, { recursive: true, force: true });
    }
}

main().catch((error) => {
    console.error(error instanceof Error ? error.stack || error.message : String(error));
    process.exitCode = 1;
});
