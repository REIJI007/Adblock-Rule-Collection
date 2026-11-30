# -*- coding: utf-8 -*-
"""ABP 主机名规则 → IPv6 Hosts 域名列表。

IPv4 与 IPv6 Hosts 的主机名语义相同，地址族差异由生成工作流写入 0.0.0.0 / ::。
本模块提供独立入口，避免 IPv6 工作流依赖 IPv4 模块的导入路径。
"""
from __future__ import annotations

import argparse
from typing import Iterable

from .HOST_projection import project_hosts


def project_ipv6_hosts(lines: Iterable[str]) -> tuple[list[str], dict[str, int]]:
    """返回应写入 IPv6 Hosts 的主机名集合。

    Hosts 映射的地址族由调用方负责；规则解析、例外和重要规则优先级共用同一语义。
    """
    domains, stats = project_hosts(lines)
    stats["output_ipv6_hosts"] = stats["output_hosts"]
    return domains, stats


def run_self_tests() -> int:
    cases = [
        ["||example.com^"],
        ["||example.com^", "@@||example.com^"],
        ["||example.com^$important", "@@||example.com^"],
        ["||example.com^", "@@||example.com^", "@@||example.com^$badfilter"],
        [r"/^https?:\/\/(?:[^\/?#@]+@)?example\.com(?::[0-9]+)?(?:[\/?#].*)?$/"],
        [r"/^https?:\/\/(?:[^\/?#@]+@)?91\.240\.118\.168(?::[0-9]+)?(?:[\/?#].*)?$/"],
    ]
    for index, rules in enumerate(cases, start=1):
        ipv4_domains, _ = project_hosts(rules)
        ipv6_domains, stats = project_ipv6_hosts(rules)
        if ipv6_domains != ipv4_domains:
            raise AssertionError(
                f"IPv6 host projection diverged from shared hostname semantics in case {index}"
            )
        if stats["output_ipv6_hosts"] != len(ipv6_domains):
            raise AssertionError(f"IPv6 output statistic is incorrect in case {index}")
    print(f"Passed {len(cases)} IPv6 Hosts parity checks.")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        raise SystemExit(run_self_tests())
    parser.error("use --self-test")
