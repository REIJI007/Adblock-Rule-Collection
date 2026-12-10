# -*- coding: utf-8 -*-
"""AdGuard preprocessor identifier catalog and target-specific definitions.

The condition-flag catalog follows the current AdGuard Filters Compiler
platform definitions and the public filter-authoring documentation. A small
compatibility set covers additional identifiers observed in live upstream
AdGuard filters. PLATFORM()/NOT_PLATFORM() hint identifiers are deliberately
kept in a separate namespace: they are platform IDs, not !#if constants.
"""
from __future__ import annotations

class CompilationError(RuntimeError):
    """Raised when a filter preprocessor expression or directive is invalid."""


# Public !#if constants documented by AdGuard.
ADGUARD_DOCUMENTED_CONDITION_FLAGS = frozenset({
    "adguard",
    "adguard_app_windows",
    "adguard_app_mac",
    "adguard_app_cli",
    "adguard_app_android",
    "adguard_app_ios",
    "adguard_ext_safari",
    "adguard_ext_chromium",
    "adguard_ext_chromium_mv3",
    "adguard_ext_firefox",
    "adguard_ext_edge",
    "adguard_ext_edge_mv3",
    "adguard_ext_opera",
    "adguard_ext_opera_mv3",
    "adguard_ext_android_cb",
    "ext_ublock",
    "cap_html_filtering",
})

# Additional constants exposed by the current official Filters Compiler.
ADGUARD_COMPILER_CONDITION_FLAGS = frozenset({
    "adguard_corelibs",
})

# These names are used in current upstream !#if expressions but are not part
# of the public !#if constants list. Preserve their observed platform meaning.
UPSTREAM_COMPATIBILITY_CONDITION_FLAGS = frozenset({
    "ext_chromium_mv3",
    "ext_edge_mv3",
    "ext_opera_mv3",
    "ext_safari",
})

# Older/project-specific compatibility names retained to avoid regressing
# previously accepted source lists. They default to False unless a profile
# explicitly enables them.
LEGACY_COMPATIBILITY_CONDITION_FLAGS = frozenset({
    "ext_ubol",
    "ext_abp",
    "ext_devbuild",
    "env_mobile",
    "env_safari",
    "env_chromium",
    "env_firefox",
    "env_edge",
    "env_mv3",
    "env_legacy",
    "cap_ipaddress",
    "cap_user_stylesheet",
})

KNOWN_CONDITION_FLAGS = frozenset().union(
    ADGUARD_DOCUMENTED_CONDITION_FLAGS,
    ADGUARD_COMPILER_CONDITION_FLAGS,
    UPSTREAM_COMPATIBILITY_CONDITION_FLAGS,
    LEGACY_COMPATIBILITY_CONDITION_FLAGS,
)

# Identifiers accepted by !+ PLATFORM(...) / !+ NOT_PLATFORM(...).
# These are not interchangeable with the !#if constants above.
PLATFORM_HINT_IDS = frozenset({
    "windows",
    "mac",
    "android",
    "cli",
    "ios",
    "ext_chromium",
    "ext_chromium_mv3",
    "ext_edge",
    "ext_edge_mv3",
    "ext_ff",
    "ext_opera",
    "ext_opera_mv3",
    "ext_safari",
    "ext_android_cb",
    "ext_ublock",
})

# Target profile definitions mirror AdGuard Filters Compiler's built-in
# platform defines. Short ext_* aliases are added only where observed in
# upstream conditions; unrelated targets leave them False.
TARGET_PROFILES: dict[str, dict[str, bool]] = {
    "adguard-windows": {
        "adguard": True,
        "adguard_app_windows": True,
        "adguard_corelibs": True,
        "cap_html_filtering": True,
        "cap_ipaddress": True,
    },
    # Current macOS platform (MAC_V3); MAC_V2 has the same condition defines.
    "adguard-mac": {
        "adguard": True,
        "adguard_app_mac": True,
        "adguard_corelibs": True,
        "cap_html_filtering": True,
    },
    # Retain the legacy MAC_V1 profile, whose official defines omit CoreLibs
    # and HTML-filtering capability.
    "adguard-mac-legacy": {
        "adguard": True,
        "adguard_app_mac": True,
    },
    "adguard-android": {
        "adguard": True,
        "adguard_app_android": True,
        "adguard_corelibs": True,
        "cap_html_filtering": True,
        "env_mobile": True,
    },
    "adguard-ios": {
        "adguard": True,
        "adguard_app_ios": True,
        "env_mobile": True,
    },
    "adguard-cli": {
        "adguard": True,
        "adguard_app_cli": True,
        "adguard_corelibs": True,
        "cap_html_filtering": True,
    },
    "chromium": {
        "adguard": True,
        "adguard_ext_chromium": True,
        "env_chromium": True,
        "cap_user_stylesheet": True,
    },
    "chromium-mv3": {
        "adguard": True,
        "adguard_ext_chromium_mv3": True,
        "ext_chromium_mv3": True,
        "env_chromium": True,
        "env_mv3": True,
        "cap_user_stylesheet": True,
    },
    "edge": {
        "adguard": True,
        "adguard_ext_edge": True,
        "adguard_ext_chromium": True,
        "env_chromium": True,
        "env_edge": True,
        "cap_user_stylesheet": True,
    },
    "edge-mv3": {
        "adguard": True,
        "adguard_ext_edge_mv3": True,
        "adguard_ext_chromium_mv3": True,
        "ext_chromium_mv3": True,
        "ext_edge_mv3": True,
        "env_chromium": True,
        "env_edge": True,
        "env_mv3": True,
        "cap_user_stylesheet": True,
    },
    "opera": {
        "adguard": True,
        "adguard_ext_opera": True,
        "adguard_ext_chromium": True,
        "env_chromium": True,
        "cap_user_stylesheet": True,
    },
    "opera-mv3": {
        "adguard": True,
        "adguard_ext_opera_mv3": True,
        "adguard_ext_chromium_mv3": True,
        "ext_chromium_mv3": True,
        "ext_opera_mv3": True,
        "env_chromium": True,
        "env_mv3": True,
        "cap_user_stylesheet": True,
    },
    "firefox": {
        "adguard": True,
        "adguard_ext_firefox": True,
        "cap_html_filtering": True,
        "env_firefox": True,
        "cap_user_stylesheet": True,
    },
    "safari": {
        "adguard": True,
        "adguard_ext_safari": True,
        "ext_safari": True,
        "env_safari": True,
    },
    "android-content-blocker": {
        "adguard": True,
        "adguard_ext_android_cb": True,
        "env_mobile": True,
    },
    "ublock-origin-chromium": {
        "ext_ublock": True,
        "env_chromium": True,
        "cap_user_stylesheet": True,
    },
    "ublock-origin-firefox": {
        "ext_ublock": True,
        "env_firefox": True,
        "cap_user_stylesheet": True,
    },
    # Composite target: only flags common to every declared profile survive.
    "universal": {},
    "generic": {"adguard": True},
}


def target_condition_flags(target: str) -> dict[str, bool]:
    """Return a complete flag map; every undeclared flag is explicitly False."""
    if target not in TARGET_PROFILES:
        raise CompilationError(f"unknown AdGuard target profile: {target}")
    flags = {name: False for name in KNOWN_CONDITION_FLAGS}
    flags.update(TARGET_PROFILES[target])
    # This generator emits AdGuard-compatible syntax, never a development build.
    flags["ext_devbuild"] = False
    return flags
