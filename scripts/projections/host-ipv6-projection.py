# -*- coding: utf-8 -*-
"""ABP 主机名规则 → IPv6 Hosts 域名列表。

IPv4 与 IPv6 Hosts 的主机名语义相同，地址族差异由生成工作流写入 0.0.0.0 / ::。
本模块提供独立入口，避免 IPv6 工作流依赖 IPv4 模块的导入路径。
"""
from __future__ import annotations

import argparse
import importlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
import time
import sys
from typing import Iterable

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

_host_projection = importlib.import_module("scripts.projections.host-projection")
project_hosts = _host_projection.project_hosts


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



def generate_ipv6_hosts_file(input_file: str, output_file: str, title: str) -> tuple[list[str], dict[str, int]]:
    """Project one Main or Lite ABP input into an IPv6 Hosts file."""
    source = Path(input_file)
    if not source.is_file():
        raise FileNotFoundError(f"Missing input file: {input_file}")

    started = time.perf_counter()
    with source.open("r", encoding="utf-8-sig", errors="replace") as lines:
        domains, stats = project_ipv6_hosts(lines)
    elapsed = time.perf_counter() - started

    timestamp = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S")
    header = [
        f"#Title: {title}",
        "#Description: 一个汇总了多个广告过滤器过滤规则的Host文件，每20分钟更新一次，确保即时同步上游减少误杀",
        "#Homepage: https://github.com/REIJI007/Adblock-Rule-Collection",
        "#LICENSE1: https://github.com/REIJI007/Adblock-Rule-Collection/blob/main/LICENSE-GPL 3.0",
        "#LICENSE2: https://github.com/REIJI007/Adblock-Rule-Collection/blob/main/LICENSE-CC-BY-NC-SA 4.0",
        f"#Generated: {timestamp}",
        f"#RuleCount: {len(domains)}",
        "",
    ]

    destination = Path(output_file)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write("\n".join(header) + "\n")
        for domain in domains:
            stream.write(f":: {domain}\n")

    print(f"{source.name}: IPv6 Hosts statistics: {stats}; elapsed={elapsed:.3f}s; output={destination}")
    return domains, stats


def main() -> int:
    parser = argparse.ArgumentParser(description="Project one Main or Lite ABP aggregate into IPv6 Hosts.")
    parser.add_argument("--input-file")
    parser.add_argument("--output-file")
    parser.add_argument("--title")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return run_self_tests()
    missing = [name for name, value in (("--input-file", args.input_file), ("--output-file", args.output_file), ("--title", args.title)) if not value]
    if missing:
        parser.error("required for projection: " + ", ".join(missing))
    generate_ipv6_hosts_file(args.input_file, args.output_file, args.title)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

