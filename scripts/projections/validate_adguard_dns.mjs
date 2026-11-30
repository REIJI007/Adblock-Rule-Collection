#!/usr/bin/env node
/**
 * Validate AdGuard DNS filtering syntax with the official Hostlist Compiler.
 *
 * The compiler's Validate transformation removes incompatible entries. This
 * adapter treats any removed or changed active input rule as a hard CI failure;
 * it does not run DNS queries or simulate hostname matching.
 */
import { readFile } from "node:fs/promises";
import path from "node:path";
import HostlistCompiler from "@adguard/hostlist-compiler";

function activeRules(text) {
    return text
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => line && !line.startsWith("!") && !line.startsWith("#"));
}

async function validateFile(inputPath) {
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
    const files = process.argv.slice(2);
    if (files.length === 0) {
        throw new Error(
            "Usage: validate_adguard_dns.mjs <dns-filter-file> [<dns-filter-file> ...]",
        );
    }
    for (const file of files) {
        // Sequential execution bounds memory use for the large Main and Lite lists.
        // eslint-disable-next-line no-await-in-loop
        await validateFile(file);
    }
}

main().catch((error) => {
    console.error(error instanceof Error ? error.stack || error.message : String(error));
    process.exitCode = 1;
});
