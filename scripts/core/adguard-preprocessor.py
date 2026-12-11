# -*- coding: utf-8 -*-
"""AdGuard 预处理器标识符目录与目标平台专用定义。

条件标志目录遵循当前 AdGuard Filters Compiler 的平台定义及公开过滤规则编写文档。另有一组兼容性标志，用于覆盖在上游 AdGuard 过滤规则中实际观察到的其他标识符。PLATFORM()/NOT_PLATFORM() 提示标识符刻意保存在独立命名空间中：它们是平台 ID，并非 !#if 常量。
"""
from __future__ import annotations

class CompilationError(RuntimeError):
    """当过滤规则预处理器表达式或指令无效时抛出。"""


# AdGuard 文档公开说明的 !#if 常量。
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

# 当前官方 Filters Compiler 额外公开的常量。
ADGUARD_COMPILER_CONDITION_FLAGS = frozenset({
    "adguard_corelibs",
})

# 这些名称用于当前上游的 !#if 表达式，但不在公开的 !#if 常量列表中。
# 保留实际观察到的平台含义。
UPSTREAM_COMPATIBILITY_CONDITION_FLAGS = frozenset({
    "ext_chromium_mv3",
    "ext_edge_mv3",
    "ext_opera_mv3",
    "ext_safari",
})

# 保留较早版本及项目专用的兼容名称，避免导致先前可接受的来源清单出现回归。
# 除非某个配置明确启用，否则这些标志默认为 False。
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

# !+ PLATFORM(...) / !+ NOT_PLATFORM(...) 接受的标识符。
# 这些标识符不能与上面的 !#if 常量互换使用。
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

# 目标配置定义与 AdGuard Filters Compiler 内置的平台标志保持一致。
# 仅在上游条件表达式中实际观察到时才添加简写 ext_* 别名；无关目标保持 False。
TARGET_PROFILES: dict[str, dict[str, bool]] = {
    "adguard-windows": {
        "adguard": True,
        "adguard_app_windows": True,
        "adguard_corelibs": True,
        "cap_html_filtering": True,
        "cap_ipaddress": True,
    },
    # 当前 macOS 平台（MAC_V3）；MAC_V2 使用相同的条件定义。
    "adguard-mac": {
        "adguard": True,
        "adguard_app_mac": True,
        "adguard_corelibs": True,
        "cap_html_filtering": True,
    },
    # 保留旧版 MAC_V1 配置；其官方定义不包含 CoreLibs 和 HTML 过滤能力。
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
    # 组合目标：仅保留所有已声明配置共有的标志。
    "universal": {},
    "generic": {"adguard": True},
}


def target_condition_flags(target: str) -> dict[str, bool]:
    """返回完整的标志映射；所有未声明的标志都会显式设为 False。"""
    if target not in TARGET_PROFILES:
        raise CompilationError(f"unknown AdGuard target profile: {target}")
    flags = {name: False for name in KNOWN_CONDITION_FLAGS}
    flags.update(TARGET_PROFILES[target])
    # 此生成器只输出与 AdGuard 兼容的语法，不会生成开发构建版本。
    flags["ext_devbuild"] = False
    return flags
