#!/usr/bin/env node
/**
 * Build the repository's offline fallback snapshot from the current npm latest dist-tags.
 * The resulting archive contains both compilers and their complete production dependency trees.
 */
import { createHash } from "node:crypto";
import {
    copyFile,
    mkdir,
    mkdtemp,
    readFile,
    readdir,
    rm,
    writeFile,
} from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import {
    PACKAGE_CONFIG,
    VENDOR_DIR,
    fetchLatestVersions,
    installPackages,
    runTar,
    verifyRuntime,
} from "./common.mjs";

async function sha256(bytes) {
    return createHash("sha256").update(bytes).digest("hex");
}

async function sha512(bytes) {
    return createHash("sha512").update(bytes).digest("base64");
}

async function findLicenseFile(packageDir) {
    const entries = await readdir(packageDir, { withFileTypes: true });
    const match = entries.find((entry) => (
        entry.isFile() && /^(LICENSE|LICENCE|COPYING)(\..*)?$/i.test(entry.name)
    ));
    if (!match) {
        throw new Error("No bundled license file found in " + packageDir);
    }
    return path.join(packageDir, match.name);
}

async function collectPackages(nodeModulesRoot) {
    const packages = [];
    async function visit(directory) {
        const entries = await readdir(directory, { withFileTypes: true });
        for (const entry of entries) {
            if (entry.name === ".bin" || entry.name === ".cache") continue;
            const current = path.join(directory, entry.name);
            if (!entry.isDirectory()) continue;

            if (entry.name.startsWith("@")) {
                await visit(current);
                continue;
            }

            const packageJsonPath = path.join(current, "package.json");
            try {
                const pkg = JSON.parse(await readFile(packageJsonPath, "utf8"));
                packages.push({
                    name: pkg.name || entry.name,
                    version: pkg.version || "unknown",
                    license: pkg.license || "UNSPECIFIED",
                    licensePath: path.relative(nodeModulesRoot, current).split(path.sep).join("/") + "/",
                });
            } catch {
                // Ignore non-package directories under node_modules.
            }
            const nested = path.join(current, "node_modules");
            try {
                await visit(nested);
            } catch {
                // Packages without nested dependencies are expected.
            }
        }
    }
    await visit(nodeModulesRoot);
    return packages.sort((left, right) => (
        left.name.localeCompare(right.name) || left.version.localeCompare(right.version)
    ));
}

async function main() {
    const stagingRoot = await mkdtemp(path.join(os.tmpdir(), "adguard-compiler-bundle-"));
    const outputDir = VENDOR_DIR;
    const runtimePath = path.join(outputDir, "runtime.tar.gz");
    const tempArchive = path.join(stagingRoot, "runtime.tar.gz");

    try {
        const versions = await fetchLatestVersions();
        await installPackages(stagingRoot, versions);
        const modules = await verifyRuntime(stagingRoot, versions);

        const inventory = [];
        const licenseDir = path.join(outputDir, "licenses");
        await rm(licenseDir, { recursive: true, force: true });
        await mkdir(licenseDir, { recursive: true });

        for (const [profile, config] of Object.entries(PACKAGE_CONFIG)) {
            const nodeModulesRoot = path.join(stagingRoot, profile, "node_modules");
            const packages = await collectPackages(nodeModulesRoot);
            inventory.push(...packages.map((item) => ({ ...item, runtime: profile })));

            const packageDir = path.join(nodeModulesRoot, ...config.name.split("/"));
            const licenseFile = await findLicenseFile(packageDir);
            const licenseName = profile + "-compiler-" + path.basename(licenseFile);
            await copyFile(licenseFile, path.join(licenseDir, licenseName));
        }

        await mkdir(outputDir, { recursive: true });
        const noticeLines = [
            "# Third-party notices: bundled AdGuard compiler runtime",
            "",
            "This directory contains unmodified npm production packages for the AdGuard Filters Compiler",
            "and AdGuard Hostlist Compiler, including their complete production dependency trees.",
            "The packages retain their upstream license and copyright files inside runtime.tar.gz.",
            "The two primary compiler license texts are also copied into this directory.",
            "",
            "| Runtime | Package | Version | Declared license |",
            "|---|---|---:|---|",
            ...inventory.map((item) => (
                "| " + item.runtime + " | " + item.name + " | " + item.version
                + " | " + String(item.license).replace(/\|/g, "\\|") + " |"
            )),
            "",
            "Package license files remain in each package directory inside the runtime archive.",
            "A missing or unspecified license identifier is reported as UNSPECIFIED; it is not a grant of additional rights.",
            "",
        ];
        await writeFile(path.join(outputDir, "THIRD_PARTY_NOTICES.md"), noticeLines.join("\n"), "utf8");

        const readme = [
            "# Bundled AdGuard compiler runtime",
            "",
            "runtime.tar.gz contains isolated production dependency trees for both official AdGuard compilers.",
            "The archive is used as an offline fallback when npm latest metadata or package installation is unavailable.",
            "",
            "manifest.json records the exact bundled versions and SHA-256/SHA-512 digests of the archive.",
            "Do not edit the archive or manifest manually. Run the repository workflow named Refresh AdGuard compiler runtime",
            "to build and propose an updated snapshot.",
            "",
            "The online packages are used only after a registry lookup, installation, package-version check, and public API smoke test.",
            "Rule validation failures are not silently downgraded to an older compiler.",
            "",
        ];
        await writeFile(path.join(outputDir, "README.md"), readme.join("\n"), "utf8");

        runTar([
            "--sort=name",
            "--mtime=@0",
            "--owner=0",
            "--group=0",
            "--numeric-owner",
            "-I", "gzip -n",
            "-cf", tempArchive,
            "-C", stagingRoot,
            "filters",
            "hostlist",
        ]);
        const archiveBytes = await readFile(tempArchive);
        const archiveSize = archiveBytes.byteLength;
        const maximumSize = 90 * 1024 * 1024;
        if (archiveSize > maximumSize) {
            throw new Error(
                "Bundled runtime archive is " + archiveSize + " bytes, exceeding the 90 MiB GitHub repository safety limit.",
            );
        }

        await copyFile(tempArchive, runtimePath);
        const manifest = {
            schema_version: 1,
            node_version: process.version,
            packages: {
                filtersCompiler: {
                    name: PACKAGE_CONFIG.filters.name,
                    version: modules.filters.version,
                    entrypoint: "filters/node_modules/" + PACKAGE_CONFIG.filters.name + "/",
                },
                hostlistCompiler: {
                    name: PACKAGE_CONFIG.hostlist.name,
                    version: modules.hostlist.version,
                    entrypoint: "hostlist/node_modules/" + PACKAGE_CONFIG.hostlist.name + "/",
                },
            },
            archive: {
                file: "runtime.tar.gz",
                size_bytes: archiveSize,
                sha256: await sha256(archiveBytes),
                sha512: await sha512(archiveBytes),
            },
            package_count: inventory.length,
        };
        await writeFile(
            path.join(outputDir, "manifest.json"),
            JSON.stringify(manifest, null, 2) + "\n",
            "utf8",
        );

        console.log("Created bundled AdGuard compiler runtime:");
        console.log("  filters: " + modules.filters.version);
        console.log("  hostlist: " + modules.hostlist.version);
        console.log("  packages: " + inventory.length);
        console.log("  archive bytes: " + archiveSize);
        console.log("  sha256: " + manifest.archive.sha256);
    } finally {
        await rm(stagingRoot, { recursive: true, force: true });
    }
}

main().catch((error) => {
    console.error(error instanceof Error ? error.stack || error.message : String(error));
    process.exitCode = 1;
});
