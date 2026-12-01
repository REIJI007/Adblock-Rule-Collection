#!/usr/bin/env node
/**
 * Select a verified online AdGuard compiler runtime or the repository's offline snapshot.
 *
 * Online packages are installed into isolated temporary dependency trees. If registry access,
 * installation, integrity verification, or the expected public API check fails, the complete
 * bundled pair is used instead.
 */
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm, mkdir, appendFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import {
    PACKAGE_CONFIG,
    VENDOR_DIR,
    fetchLatestVersions,
    installPackages,
    runTar,
    verifyRuntime,
} from "./common.mjs";

function parseArguments(argv) {
    const options = { offlineOnly: false, runtimeDir: null, githubEnv: process.env.GITHUB_ENV || null };
    for (let index = 0; index < argv.length; index += 1) {
        const value = argv[index];
        if (value === "--offline-only") options.offlineOnly = true;
        else if (value === "--runtime-dir") options.runtimeDir = argv[++index];
        else if (value === "--github-env") options.githubEnv = argv[++index];
        else throw new Error("Unknown argument: " + value);
    }
    return options;
}

async function sha256File(filePath) {
    const bytes = await readFile(filePath);
    return createHash("sha256").update(bytes).digest("hex");
}

function versionsFromManifest(manifest) {
    return {
        filters: manifest.packages?.filtersCompiler?.version,
        hostlist: manifest.packages?.hostlistCompiler?.version,
    };
}

async function useBundledRuntime(runtimeDir) {
    const manifestPath = path.join(VENDOR_DIR, "manifest.json");
    const archivePath = path.join(VENDOR_DIR, "runtime.tar.gz");
    const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
    if (manifest.schema_version !== 1 || manifest.archive?.file !== "runtime.tar.gz") {
        throw new Error("Unsupported or incomplete bundled compiler manifest.");
    }
    if (!manifest.archive.sha256 || (await sha256File(archivePath)) !== manifest.archive.sha256) {
        throw new Error("Bundled AdGuard compiler archive failed SHA-256 verification.");
    }

    await mkdir(runtimeDir, { recursive: true });
    runTar(["-xzf", archivePath, "-C", runtimeDir]);
    const versions = versionsFromManifest(manifest);
    const modules = await verifyRuntime(runtimeDir, versions);
    return { source: "bundled", versions, modules, manifest };
}

async function writeGithubEnvironment(envPath, runtime) {
    if (!envPath) return;
    const values = [
        ["ADGUARD_COMPILER_SOURCE", runtime.source],
        [PACKAGE_CONFIG.filters.envModule, runtime.modules.filters.entryPath],
        [PACKAGE_CONFIG.filters.envVersion, runtime.modules.filters.version],
        [PACKAGE_CONFIG.hostlist.envModule, runtime.modules.hostlist.entryPath],
        [PACKAGE_CONFIG.hostlist.envVersion, runtime.modules.hostlist.version],
    ];
    const text = values.map(([key, value]) => key + "=" + value).join("\n") + "\n";
    await appendFile(envPath, text, "utf8");
}

async function main() {
    const options = parseArguments(process.argv.slice(2));
    const runtimeDir = options.runtimeDir
        ? path.resolve(options.runtimeDir)
        : await mkdtemp(path.join(os.tmpdir(), "adguard-compiler-runtime-"));

    let selected = null;
    let onlineError = null;
    let latest = null;

    if (!options.offlineOnly) {
        try {
            latest = await fetchLatestVersions();
        } catch (error) {
            onlineError = error;
        }

        if (latest) {
            try {
                const manifestText = await readFile(path.join(VENDOR_DIR, "manifest.json"), "utf8").catch(() => "");
                let bundledVersions = null;
                if (manifestText) {
                    try {
                        const manifest = JSON.parse(manifestText);
                        bundledVersions = versionsFromManifest(manifest);
                    } catch (manifestError) {
                        console.warn(
                            "Bundled manifest could not be parsed; will try the online packages: "
                            + (manifestError.message || String(manifestError)),
                        );
                    }
                }

                if (
                    bundledVersions
                    && bundledVersions.filters === latest.filters
                    && bundledVersions.hostlist === latest.hostlist
                ) {
                    try {
                        selected = await useBundledRuntime(runtimeDir);
                    } catch (bundleError) {
                        console.warn(
                            "The bundled snapshot matches npm latest but failed verification; "
                            + "installing the verified online packages instead: "
                            + (bundleError.message || String(bundleError)),
                        );
                        await rm(runtimeDir, { recursive: true, force: true });
                        await mkdir(runtimeDir, { recursive: true });
                        await installPackages(runtimeDir, latest);
                        const modules = await verifyRuntime(runtimeDir, latest);
                        selected = { source: "online", versions: latest, modules };
                    }
                } else {
                    await rm(runtimeDir, { recursive: true, force: true });
                    await mkdir(runtimeDir, { recursive: true });
                    await installPackages(runtimeDir, latest);
                    const modules = await verifyRuntime(runtimeDir, latest);
                    selected = { source: "online", versions: latest, modules };
                }
            } catch (error) {
                onlineError = error;
            }
        }
    }

    if (!selected) {
        try {
            await rm(runtimeDir, { recursive: true, force: true });
            selected = await useBundledRuntime(runtimeDir);
        } catch (fallbackError) {
            const onlineMessage = onlineError
                ? "Online compiler update failed: " + (onlineError.stack || onlineError.message || String(onlineError))
                : "Online compiler update was intentionally skipped.";
            throw new Error(
                onlineMessage + "\nBundled compiler fallback failed: "
                + (fallbackError.stack || fallbackError.message || String(fallbackError)),
            );
        }
    }

    selected.latestVersions = latest;
    if (selected.source === "bundled" && onlineError) {
        console.warn(
            "Online compiler update was unavailable; using the bundled snapshot: "
            + (onlineError.message || String(onlineError)),
        );
    }
    await writeGithubEnvironment(options.githubEnv, selected);
    console.log("AdGuard compiler runtime source: " + selected.source);
    console.log(
        PACKAGE_CONFIG.filters.name + "@" + selected.modules.filters.version
        + " (" + selected.modules.filters.entryPath + ")",
    );
    console.log(
        PACKAGE_CONFIG.hostlist.name + "@" + selected.modules.hostlist.version
        + " (" + selected.modules.hostlist.entryPath + ")",
    );
    if (latest) {
        console.log(
            "npm latest tags: filters=" + latest.filters + ", hostlist=" + latest.hostlist,
        );
    } else {
        console.log("npm latest tags could not be confirmed; using the verified offline snapshot.");
    }
}

main().catch((error) => {
    console.error(error instanceof Error ? error.stack || error.message : String(error));
    process.exitCode = 1;
});
