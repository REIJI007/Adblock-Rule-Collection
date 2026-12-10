# -*- coding: utf-8 -*-
"""ABP 主机名规则 → IPv4 Hosts 域名列表。"""
from __future__ import annotations

import argparse
import importlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
import random
import sys
import re
import time
from typing import Iterable

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

_projection_common = importlib.import_module("scripts.projections.projection-common")
_EXACT_HOST_PREFIX = _projection_common._EXACT_HOST_PREFIX
_EXACT_HOST_SUFFIX = _projection_common._EXACT_HOST_SUFFIX
_active_rules = _projection_common._active_rules
_has_ancestor_or_self = _projection_common._has_ancestor_or_self
_is_ipv4_literal = _projection_common._is_ipv4_literal
_rule_covers_host = _projection_common._rule_covers_host

def project_hosts(lines: Iterable[str]) -> tuple[list[str], dict[str, int]]:
    """借助后缀索引查找，把主机名规则投影为 Hosts 输出。

    索引使规则判定的开销只与域名层级深度成正比，
    而不必为每个候选主机名重新扫描全部拦截规则与例外规则。
    """
    active, stats = _active_rules(lines)
    blocks = [rule for rule in active if not rule.exception]
    exceptions = [rule for rule in active if rule.exception]

    # Hosts 文件只负责把名称映射到地址，无法拦截规范化主机部分
    # 本身就是 IPv4 字面量的 URL。
    ipv4_blocks = {
        rule.domain for rule in blocks
        if rule.scope == "exact" and _is_ipv4_literal(rule.domain)
    }
    candidate_hosts = {
        rule.domain for rule in blocks
        if not (rule.scope == "exact" and _is_ipv4_literal(rule.domain))
    }

    important_block_exact = {
        rule.domain for rule in blocks
        if rule.important and rule.scope == "exact"
    }
    important_block_subtree = {
        rule.domain for rule in blocks
        if rule.important and rule.scope == "subtree"
    }
    normal_exception_exact = {
        rule.domain for rule in exceptions
        if not rule.important and rule.scope == "exact"
    }
    normal_exception_subtree = {
        rule.domain for rule in exceptions
        if not rule.important and rule.scope == "subtree"
    }
    important_exception_exact = {
        rule.domain for rule in exceptions
        if rule.important and rule.scope == "exact"
    }
    important_exception_subtree = {
        rule.domain for rule in exceptions
        if rule.important and rule.scope == "subtree"
    }

    output: list[str] = []
    omitted_by_exception = 0
    important_hosts = 0

    for host in sorted(candidate_hosts):
        has_important_block = (
            host in important_block_exact
            or _has_ancestor_or_self(host, important_block_subtree)
        )
        has_normal_exception = (
            host in normal_exception_exact
            or _has_ancestor_or_self(host, normal_exception_subtree)
        )
        has_important_exception = (
            host in important_exception_exact
            or _has_ancestor_or_self(host, important_exception_subtree)
        )

        # important 例外始终有效；important 拦截可以覆盖普通例外，
        # 但不能覆盖 important 例外。
        if has_important_exception or (
            has_normal_exception and not has_important_block
        ):
            omitted_by_exception += 1
            continue

        output.append(host)
        if has_important_block:
            important_hosts += 1

    stats["output_hosts"] = len(output)
    stats["exact_ipv4_host_rules_omitted_from_hosts"] = len(ipv4_blocks)
    stats["hosts_omitted_by_exceptions"] = omitted_by_exception
    stats["hosts_kept_by_important_priority"] = important_hosts
    stats["exact_host_rules_projected"] = sum(
        1 for rule in blocks if rule.scope == "exact" and rule.domain in output
    )
    return output, stats


def _reference_project_hosts(lines: Iterable[str]) -> tuple[list[str], dict[str, int]]:
    """保留基于全量扫描的参考实现，用于差分验证索引算法。"""
    active, reference_stats = _active_rules(lines)
    blocks = [rule for rule in active if not rule.exception]
    exceptions = [rule for rule in active if rule.exception]
    ipv4_blocks = {
        rule.domain for rule in blocks
        if rule.scope == "exact" and _is_ipv4_literal(rule.domain)
    }
    candidate_hosts = {
        rule.domain for rule in blocks
        if not (rule.scope == "exact" and _is_ipv4_literal(rule.domain))
    }
    output = []
    omitted = 0
    important_kept = 0
    for host in sorted(candidate_hosts):
        applicable_blocks = [
            rule for rule in blocks if _rule_covers_host(rule, host)
        ]
        has_important_block = any(rule.important for rule in applicable_blocks)
        applicable_exceptions = [
            rule for rule in exceptions if _rule_covers_host(rule, host)
        ]
        effective_exceptions = [
            rule for rule in applicable_exceptions
            if rule.important or not has_important_block
        ]
        if effective_exceptions:
            omitted += 1
            continue
        output.append(host)
        if has_important_block:
            important_kept += 1
    reference_stats["output_hosts"] = len(output)
    reference_stats["exact_ipv4_host_rules_omitted_from_hosts"] = len(ipv4_blocks)
    reference_stats["hosts_omitted_by_exceptions"] = omitted
    reference_stats["hosts_kept_by_important_priority"] = important_kept
    reference_stats["exact_host_rules_projected"] = sum(
        1 for rule in blocks if rule.scope == "exact" and rule.domain in output
    )
    return output, reference_stats


def run_self_tests() -> int:
    def check(name: str, actual: object, expected: object) -> None:
        if actual != expected:
            raise AssertionError(f"{name}: expected {expected!r}, got {actual!r}")

    exact = _EXACT_HOST_PREFIX + r"example\.com" + _EXACT_HOST_SUFFIX
    hosts, stats = project_hosts([exact])
    check("exact-host regex projects to IPv4 Hosts", hosts, ["example.com"])
    check("exact-host projection is counted", stats["exact_host_rules_projected"], 1)

    hyphenated = exact.replace(r"example\.com", r"cdn\-edge\.example\.com")
    hosts, _ = project_hosts([hyphenated])
    check("escaped hyphen in exact-host regex is decoded", hosts, ["cdn-edge.example.com"])

    single_label = exact.replace(r"example\.com", "ttp")
    hosts, _ = project_hosts([single_label])
    check("single-label exact host regex projects to Hosts", hosts, ["ttp"])

    ipv4_exact = exact.replace(r"example\.com", r"91\.240\.118\.168")
    hosts, stats = project_hosts([ipv4_exact])
    check("IPv4 exact-host regex is not emitted as a Hosts alias", hosts, [])
    check("IPv4 exact-host omission is counted", stats["exact_ipv4_host_rules_omitted_from_hosts"], 1)

    rules = ["||example.com^", "@@||example.com^", "@@||example.com^$badfilter"]
    hosts, _ = project_hosts(rules)
    check("badfilter disables an exception in Hosts", hosts, ["example.com"])

    rules = ["||example.com^", "@@||example.com^"]
    hosts, _ = project_hosts(rules)
    check("ordinary exception suppresses ordinary Hosts block", hosts, [])

    rules = ["||example.com^$important", "@@||example.com^"]
    hosts, stats = project_hosts(rules)
    check("important block overrides ordinary Hosts exception", hosts, ["example.com"])
    check("important priority is auditable for Hosts", stats["hosts_kept_by_important_priority"], 1)

    rules = ["||example.com^$important", "||example.com^$important,badfilter", "@@||example.com^"]
    hosts, _ = project_hosts(rules)
    check("badfilter disables the important block before priority evaluation", hosts, [])

    rules = [
        "||example.com^",
        "||example.com^$important",
        "||example.com^$important,badfilter",
        "@@||example.com^",
    ]
    hosts, _ = project_hosts(rules)
    check("important badfilter does not disable the plain block", hosts, [])

    rules = ["||example.com^$important", "@@||example.com^$important"]
    hosts, _ = project_hosts(rules)
    check("important exception remains effective in Hosts", hosts, [])

    rules = [
        "||example.com^",
        "@@" + exact,
    ]
    hosts, _ = project_hosts(rules)
    check("exact-host regex exception suppresses the exact Hosts entry", hosts, [])

    # 固定随机种子的差分测试：索引输出与全量扫描参考实现必须完全一致。
    rng = random.Random(20261130)
    domain_pool = [
        "example.com", "a.example.com", "b.a.example.com", "example.net",
        "child.example.net", "deep.child.example.net", "service.example.org",
        "other.example.org", "localhost",
    ]
    mixed_rules = []
    for _ in range(2500):
        domain = rng.choice(domain_pool)
        exception = rng.random() < 0.38
        exact_scope = rng.random() < 0.24
        important = rng.random() < 0.20
        badfilter = rng.random() < 0.08
        if exact_scope:
            pattern = _EXACT_HOST_PREFIX + re.escape(domain) + _EXACT_HOST_SUFFIX
        else:
            if "." not in domain:
                domain = "localhost.example"
            pattern = f"||{domain}^"
        line = ("@@" if exception else "") + pattern
        modifiers = []
        if important:
            modifiers.append("important")
        if badfilter:
            modifiers.append("badfilter")
        if modifiers:
            line += "$" + ",".join(modifiers)
        mixed_rules.append(line)

    expected = _reference_project_hosts(mixed_rules)
    actual = project_hosts(mixed_rules)
    check("indexed Hosts output and statistics match scan-based reference", actual, expected)

    # 规模回归：12,000 条候选规则及 6,000 条例外。
    scale_rules = []
    scale_count = 12000
    for index in range(scale_count):
        domain = f"host{index:05d}.scale.example"
        scale_rules.append(f"||{domain}^")
        if index % 2 == 0:
            scale_rules.append(f"@@||{domain}^")

    started = time.perf_counter()
    scale_hosts, scale_stats = project_hosts(scale_rules)
    elapsed = time.perf_counter() - started
    check("large Hosts projection returns expected count", len(scale_hosts), scale_count // 2)
    check("large Hosts projection output statistic", scale_stats["output_hosts"], scale_count // 2)

    print(
        "Indexed IPv4 Hosts projection scale test: "
        f"{scale_count:,} candidates, {len(scale_rules) - scale_count:,} exceptions; "
        f"elapsed={elapsed:.3f}s"
    )
    print("Passed IPv4 Hosts projection semantic, differential, and scale checks.")
    return 0



def generate_hosts_file(input_file: str, output_file: str, title: str) -> tuple[list[str], dict[str, int]]:
    """Project one Main or Lite ABP input into an IPv4 Hosts file."""
    source = Path(input_file)
    if not source.is_file():
        raise FileNotFoundError(f"Missing input file: {input_file}")

    started = time.perf_counter()
    with source.open("r", encoding="utf-8-sig", errors="replace") as lines:
        domains, stats = project_hosts(lines)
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
            stream.write(f"0.0.0.0 {domain}\n")

    print(f"{source.name}: IPv4 Hosts statistics: {stats}; elapsed={elapsed:.3f}s; output={destination}")
    return domains, stats


def main() -> int:
    parser = argparse.ArgumentParser(description="Project one Main or Lite ABP aggregate into IPv4 Hosts.")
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
    generate_hosts_file(args.input_file, args.output_file, args.title)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

