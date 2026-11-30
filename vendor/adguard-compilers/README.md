# Bundled AdGuard compiler runtime

runtime.tar.gz contains isolated production dependency trees for both official AdGuard compilers.
The archive is used as an offline fallback when npm latest metadata or package installation is unavailable.

manifest.json records the exact bundled versions and SHA-256/SHA-512 digests of the archive.
Do not edit the archive or manifest manually. Run the repository workflow named Refresh AdGuard compiler runtime
to build and propose an updated snapshot.

The online packages are used only after a registry lookup, installation, package-version check, and public API smoke test.
Rule validation failures are not silently downgraded to an older compiler.
