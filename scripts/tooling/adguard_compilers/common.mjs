/**
 * Shared package installation and runtime verification helpers for the bundled AdGuard compilers.
 */
import { execFileSync } from "node:child_process";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

export const REPO_ROOT = fileURLToPath(new URL("../../../", import.meta.url));
export const VENDOR_DIR = path.join(REPO_ROOT, "vendor", "adguard-compilers");
export const PACKAGE_CONFIG = {
    filters: {
        name: "@adguard/filters-compiler",
        manifestKey: "filtersCompiler",
        envModule: "ADGUARD_FILTERS_COMPILER_MODULE",
        envVersion: "ADGUARD_FILTERS_COMPILER_VERSION",
    },
    hostlist: {
        name: "@adguard/hostlist-compiler",
        manifestKey: "hostlistCompiler",
        envModule: "ADGUARD_HOSTLIST_COMPILER_MODULE",
        envVersion: "ADGUARD_HOSTLIST_COMPILER_VERSION",
    },
};

function packageRegistryUrl(packageName) {
    return "https://registry.npmjs.org/"
        + encodeURIComponent(packageName).replace(/%2F/gi, "%2f")
        + "/latest";
}

export async function fetchLatestVersions() {
    const entries = await Promise.all(
        Object.entries(PACKAGE_CONFIG).map(async ([profile, config]) => {
            const response = await fetch(packageRegistryUrl(config.name), {
                headers: { accept: "application/json" },
                signal: AbortSignal.timeout(12000),
            });
            if (!response.ok) {
                throw new Error("npm registry returned HTTP " + response.status + " for " + config.name);
            }
            const metadata = await response.json();
            if (!metadata || typeof metadata.version !== "string" || !metadata.dist || !metadata.dist.tarball) {
                throw new Error("npm registry returned incomplete latest metadata for " + config.name);
            }
            return [profile, metadata.version];
        }),
    );
    return Object.fromEntries(entries);
}

export async function installPackages(runtimeRoot, versions) {
    await mkdir(runtimeRoot, { recursive: true });
    for (const [profile, config] of Object.entries(PACKAGE_CONFIG)) {
        const prefix = path.join(runtimeRoot, profile);
        await mkdir(prefix, { recursive: true });
        await writeFile(
            path.join(prefix, "package.json"),
            JSON.stringify({
                name: "adguard-" + profile + "-compiler-runtime",
                private: true,
                version: "0.0.0",
                description: "Isolated production runtime for " + config.name,
                dependencies: { [config.name]: versions[profile] },
            }, null, 2) + "\n",
            "utf8",
        );

        // Keep both compilers in isolated dependency trees to prevent transitive-version conflicts.
        execFileSync("npm", [
            "install",
            "--prefix", prefix,
            "--no-audit",
            "--no-fund",
            "--omit=dev",
            "--ignore-scripts",
            "--package-lock=true",
        ], { stdio: "inherit" });
    }
}

async function readPackage(runtimeRoot, profile) {
    const config = PACKAGE_CONFIG[profile];
    const packageDir = path.join(runtimeRoot, profile, "node_modules", ...config.name.split("/"));
    const packageJsonPath = path.join(packageDir, "package.json");
    const packageJson = JSON.parse(await readFile(packageJsonPath, "utf8"));
    let entry = packageJson.main;

    const rootExport = packageJson.exports && packageJson.exports["."];
    if (typeof rootExport === "string") {
        entry = rootExport;
    } else if (rootExport && typeof rootExport === "object") {
        entry = rootExport.import || rootExport.require || rootExport.default || entry;
    }

    if (typeof entry !== "string" || path.isAbsolute(entry)) {
        throw new Error(config.name + " package does not expose a supported runtime entrypoint.");
    }
    const entryPath = path.resolve(packageDir, entry);
    const relativeEntry = path.relative(packageDir, entryPath);
    if (!relativeEntry || relativeEntry === ".." || relativeEntry.startsWith(".." + path.sep)) {
        throw new Error(config.name + " runtime entrypoint escapes its package directory.");
    }
    return { packageDir, packageJson, entryPath };
}

export async function verifyRuntime(runtimeRoot, expectedVersions = {}) {
    const resolved = {};
    for (const [profile, config] of Object.entries(PACKAGE_CONFIG)) {
        const item = await readPackage(runtimeRoot, profile);
        if (expectedVersions[profile] && item.packageJson.version !== expectedVersions[profile]) {
            throw new Error(
                config.name + " version mismatch: expected " + expectedVersions[profile]
                + ", found " + item.packageJson.version,
            );
        }

        const loaded = await import(pathToFileURL(item.entryPath).href);
        if (profile === "filters" && typeof loaded.compile !== "function") {
            throw new Error(config.name + " does not expose the required compile() API.");
        }
        if (profile === "hostlist" && typeof (loaded.default || loaded.HostlistCompiler) !== "function") {
            throw new Error(config.name + " does not expose the required HostlistCompiler API.");
        }

        resolved[profile] = {
            name: config.name,
            version: item.packageJson.version,
            entryPath: item.entryPath,
        };
    }
    return resolved;
}

export function runTar(args) {
    execFileSync("tar", args, { stdio: "inherit" });
}
