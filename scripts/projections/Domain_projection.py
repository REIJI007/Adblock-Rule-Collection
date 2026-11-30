# -*- coding: utf-8 -*-
"""ABP 主机名规则 → 纯封禁域名（DOMAIN）列表。"""
from __future__ import annotations

import argparse
import random
import re
import time
from typing import Iterable

from ._projection_common import (
    _EXACT_HOST_PREFIX,
    _EXACT_HOST_SUFFIX,
    _active_rules,
    _build_descendant_parent_index,
    _has_ancestor_or_self,
    _is_subdomain,
    _rule_covers_host,
)

def project_domain_list(lines: Iterable[str]) -> tuple[list[str], dict[str, int]]:
    """借助索引查找投影子树规则，且不扩大任何规则的作用范围。

    域名列表条目覆盖候选域名及其全部子孙域名，因此与之重叠的例外
    既可能是候选域名的祖先，也可能是其子孙。父域后缀集合与子孙父域索引
    分别覆盖这两个方向，无需为每个候选域名扫描完整的例外列表。
    """
    active, stats = _active_rules(lines)
    blocks = [rule for rule in active if not rule.exception]
    exceptions = [rule for rule in active if rule.exception]
    candidate_domains = {rule.domain for rule in blocks if rule.scope == "subtree"}

    important_block_exact = {
        rule.domain for rule in blocks
        if rule.important and rule.scope == "exact"
    }
    important_block_subtree = {
        rule.domain for rule in blocks
        if rule.important and rule.scope == "subtree"
    }

    normal_exception_domains = {
        rule.domain for rule in exceptions if not rule.important
    }
    important_exception_domains = {
        rule.domain for rule in exceptions if rule.important
    }
    normal_exception_descendant_parents = _build_descendant_parent_index(
        normal_exception_domains
    )
    important_exception_descendant_parents = _build_descendant_parent_index(
        important_exception_domains
    )

    output: list[str] = []
    omitted_by_exception = 0
    important_domains = 0

    for domain in sorted(candidate_domains):
        has_important_block = (
            domain in important_block_exact
            or _has_ancestor_or_self(domain, important_block_subtree)
        )
        has_normal_exception_overlap = (
            _has_ancestor_or_self(domain, normal_exception_domains)
            or domain in normal_exception_descendant_parents
        )
        has_important_exception_overlap = (
            _has_ancestor_or_self(domain, important_exception_domains)
            or domain in important_exception_descendant_parents
        )

        # 保持保守投影原则：只要输出后缀的内部或上层存在任何例外，
        # 这条覆盖范围较广的域名条目就作废。
        if has_important_exception_overlap or (
            has_normal_exception_overlap and not has_important_block
        ):
            omitted_by_exception += 1
            continue

        output.append(domain)
        if has_important_block:
            important_domains += 1

    stats["output_domains"] = len(output)
    stats["exact_host_block_rules_omitted"] = stats["active_exact_host_block_rules"]
    stats["exact_host_exception_rules_considered"] = stats["active_exact_host_exception_rules"]
    stats["domains_omitted_by_exceptions"] = omitted_by_exception
    stats["domains_kept_by_important_priority"] = important_domains
    return output, stats


def _reference_project_domain_list(lines: Iterable[str]) -> tuple[list[str], dict[str, int]]:
    """保留基于全量扫描的参考实现，用于差分验证索引算法。"""
    active, reference_stats = _active_rules(lines)
    blocks = [rule for rule in active if not rule.exception]
    exceptions = [rule for rule in active if rule.exception]
    candidates = {rule.domain for rule in blocks if rule.scope == "subtree"}
    output = []
    omitted = 0
    important_kept = 0
    for domain in sorted(candidates):
        applicable_blocks = [
            rule for rule in blocks if _rule_covers_host(rule, domain)
        ]
        has_important_block = any(rule.important for rule in applicable_blocks)
        overlapping_exceptions = [
            rule for rule in exceptions
            if (
                _is_subdomain(domain, rule.domain)
                or _is_subdomain(rule.domain, domain)
            )
        ]
        effective_exceptions = [
            rule for rule in overlapping_exceptions
            if rule.important or not has_important_block
        ]
        if effective_exceptions:
            omitted += 1
            continue
        output.append(domain)
        if has_important_block:
            important_kept += 1
    reference_stats["output_domains"] = len(output)
    reference_stats["exact_host_block_rules_omitted"] = reference_stats["active_exact_host_block_rules"]
    reference_stats["exact_host_exception_rules_considered"] = reference_stats["active_exact_host_exception_rules"]
    reference_stats["domains_omitted_by_exceptions"] = omitted
    reference_stats["domains_kept_by_important_priority"] = important_kept
    return output, reference_stats


def run_self_tests() -> int:
    def check(name: str, actual: object, expected: object) -> None:
        if actual != expected:
            raise AssertionError(f"{name}: expected {expected!r}, got {actual!r}")

    exact = r"/^https?:\/\/(?:[^\/?#@]+@)?example\.com(?::[0-9]+)?(?:[\/?#].*)?$/"
    domains, stats = project_domain_list([exact])
    check("exact-host regex is not widened into a domain suffix", domains, [])
    check("nonrepresentable exact-host rule is reported", stats["exact_host_block_rules_omitted"], 1)

    rules = ["||example.com^", "@@||example.com^", "@@||example.com^$badfilter"]
    domains, _ = project_domain_list(rules)
    check("badfilter disables an exception in DOMAIN", domains, ["example.com"])

    rules = ["||example.com^$important", "@@||example.com^"]
    domains, stats = project_domain_list(rules)
    check("important block overrides ordinary DOMAIN exception", domains, ["example.com"])
    check("important priority is auditable for DOMAIN", stats["domains_kept_by_important_priority"], 1)

    rules = ["||example.com^$important", "||example.com^$important,badfilter", "@@||example.com^"]
    domains, _ = project_domain_list(rules)
    check("badfilter disables the important DOMAIN block before priority evaluation", domains, [])

    rules = [
        "||example.com^",
        "||example.com^$important",
        "||example.com^$important,badfilter",
        "@@||example.com^",
    ]
    domains, _ = project_domain_list(rules)
    check("important badfilter does not disable the plain DOMAIN block", domains, [])

    rules = ["||example.com^$important", "@@||example.com^$important"]
    domains, _ = project_domain_list(rules)
    check("important exception remains effective in DOMAIN", domains, [])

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

    expected = _reference_project_domain_list(mixed_rules)
    actual = project_domain_list(mixed_rules)
    check("indexed DOMAIN output and statistics match scan-based reference", actual, expected)

    # 规模回归：12,000 条候选规则及 6,000 条例外。
    scale_rules = []
    scale_count = 12000
    for index in range(scale_count):
        domain = f"host{index:05d}.scale.example"
        scale_rules.append(f"||{domain}^")
        if index % 2 == 0:
            scale_rules.append(f"@@||{domain}^")

    started = time.perf_counter()
    scale_domains, scale_stats = project_domain_list(scale_rules)
    elapsed = time.perf_counter() - started
    check("large DOMAIN projection returns expected count", len(scale_domains), scale_count // 2)
    check("large DOMAIN projection output statistic", scale_stats["output_domains"], scale_count // 2)

    print(
        "Indexed DOMAIN projection scale test: "
        f"{scale_count:,} candidates, {len(scale_rules) - scale_count:,} exceptions; "
        f"elapsed={elapsed:.3f}s"
    )
    print("Passed DOMAIN projection semantic, differential, and scale checks.")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        raise SystemExit(run_self_tests())
    parser.error("use --self-test")
