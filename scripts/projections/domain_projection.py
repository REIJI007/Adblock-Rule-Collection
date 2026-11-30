# -*- coding: utf-8 -*-
"""Loss-aware projection of network hostname filters into Hosts/domain lists.

Only unconditional hostname rules, plus the important priority modifier, are
projected. Rules with request-specific modifiers are deliberately excluded.
"""
from __future__ import annotations

import argparse
import ipaddress
import re
import random
import time
from dataclasses import dataclass
from typing import Iterable

_DOMAIN_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\Z", re.IGNORECASE)
# Exact regex emitted by Adblock_Rule_Generator.exact_hostname_regex_rule().
_EXACT_HOST_PREFIX = r"/^https?:\/\/(?:[^\/?#@]+@)?"
_EXACT_HOST_SUFFIX = r"(?::[0-9]+)?(?:[\/?#].*)?$/"
# Legacy template emitted before the AdGuard-compatible rewrite. AdGuard parses its
# trailing "$)/" as a modifier list, so it is no longer emitted, but it is still
# decoded so aggregates produced by an older generator keep projecting correctly.
_LEGACY_EXACT_HOST_SUFFIX = r"(?::[0-9]+)?(?:[\/?#]|$)/"
_EXACT_HOST_SUFFIXES = (_EXACT_HOST_SUFFIX, _LEGACY_EXACT_HOST_SUFFIX)


@dataclass(frozen=True)
class DomainRule:
    domain: str
    scope: str  # "subtree" or "exact"
    exception: bool
    important: bool
    badfilter: bool

    @property
    def key(self) -> tuple[str, str, bool, bool]:
        """Identity of the rule that a $badfilter record disables."""
        return (self.domain, self.scope, self.exception, self.important)


def canonical_domain(
    value: str,
    *,
    allow_single_label: bool = False,
    allow_ipv4: bool = False,
) -> str | None:
    if not value or value != value.strip() or "*" in value:
        return None
    value = value[:-1] if value.endswith(".") else value
    if not value or len(value) > 253 or any(ch in value for ch in "/\\\\:@?#"):
        return None
    try:
        address = ipaddress.ip_address(value)
        return str(address) if allow_ipv4 and address.version == 4 else None
    except ValueError:
        pass
    try:
        labels = [label.encode("idna").decode("ascii").lower() for label in value.split(".")]
    except UnicodeError:
        return None
    if (not allow_single_label and len(labels) < 2) or any(
        not label or len(label) > 63 or not _DOMAIN_LABEL_RE.fullmatch(label)
        for label in labels
    ):
        return None
    result = ".".join(labels)
    return result if len(result) <= 253 else None


def _is_ipv4_literal(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).version == 4
    except ValueError:
        return False


def _parse_pattern(body: str) -> tuple[str, str, str] | None:
    """Return (domain, modifier_text, scope) for supported hostname patterns."""
    if body.startswith("/"):
        closing = body.rfind("/")
        if closing <= 0:
            return None
        pattern = body[: closing + 1]
        suffix = body[closing + 1 :]
        if suffix and not suffix.startswith("$"):
            return None
        matched_suffix = next((s for s in _EXACT_HOST_SUFFIXES if pattern.endswith(s)), None)
        if not pattern.startswith(_EXACT_HOST_PREFIX) or matched_suffix is None:
            return None
        escaped_domain = pattern[len(_EXACT_HOST_PREFIX) : -len(matched_suffix)]
        domain = escaped_domain.replace(r"\.", ".").replace(r"\-", "-")
        normalized = canonical_domain(
            domain,
            allow_single_label=True,
            allow_ipv4=True,
        )
        if normalized is None or re.escape(normalized) != escaped_domain.lower():
            return None
        return normalized, suffix[1:] if suffix else "", "exact"

    pattern, separator, modifier_text = body.partition("$")
    if re.fullmatch(r"\|\|[A-Za-z0-9.-]+\^", pattern):
        domain = canonical_domain(pattern[2:-1])
        if domain is not None:
            return domain, modifier_text if separator else "", "subtree"
    return None


def parse_domain_rule(raw_line: str) -> DomainRule | None:
    line = raw_line.strip()
    if not line or line.startswith(("!", "#", "[")):
        return None
    exception = line.startswith("@@")
    body = line[2:] if exception else line
    if body.startswith("@@"):
        return None
    parsed = _parse_pattern(body)
    if parsed is None:
        return None
    domain, modifier_text, scope = parsed
    modifiers: list[str] = []
    if modifier_text:
        modifiers = [item.strip().lower() for item in modifier_text.split(",")]
        if any(not item or item not in {"important", "badfilter"} for item in modifiers):
            return None
        if len(set(modifiers)) != len(modifiers):
            return None
    return DomainRule(
        domain=domain,
        scope=scope,
        exception=exception,
        important="important" in modifiers,
        badfilter="badfilter" in modifiers,
    )


def _is_subdomain(candidate: str, parent: str) -> bool:
    return candidate == parent or candidate.endswith("." + parent)


def _rule_covers_host(rule: DomainRule, host: str) -> bool:
    if rule.scope == "exact":
        return host == rule.domain
    return _is_subdomain(host, rule.domain)


def _active_rules(lines: Iterable[str]) -> tuple[list[DomainRule], dict[str, int]]:
    parsed: list[DomainRule] = []
    unsupported = 0
    nonempty = 0
    for line in lines:
        if not line.strip() or line.lstrip().startswith(("!", "#", "[")):
            continue
        nonempty += 1
        rule = parse_domain_rule(line)
        if rule is not None:
            parsed.append(rule)
        elif "||" in line or "https?:" in line or line.startswith("@@/"):
            unsupported += 1

    disabled = {rule.key for rule in parsed if rule.badfilter}
    active = [rule for rule in parsed if not rule.badfilter and rule.key not in disabled]
    stats = {
        "input_rule_lines": nonempty,
        "parsed_hostname_rules": len(parsed),
        "unprojectable_hostname_rules": unsupported,
        "badfilter_rules": sum(rule.badfilter for rule in parsed),
        "disabled_rules": sum(1 for rule in parsed if not rule.badfilter and rule.key in disabled),
        "active_block_rules": sum(not rule.exception for rule in active),
        "active_exception_rules": sum(rule.exception for rule in active),
        "active_exact_host_block_rules": sum(not rule.exception and rule.scope == "exact" for rule in active),
        "active_exact_host_exception_rules": sum(rule.exception and rule.scope == "exact" for rule in active),
    }
    return active, stats


def _domain_suffixes(domain: str) -> Iterable[str]:
    """Yield a domain and each parent suffix, from most to least specific."""
    labels = domain.split(".")
    for index in range(len(labels)):
        yield ".".join(labels[index:])


def _has_ancestor_or_self(domain: str, indexed_domains: set[str]) -> bool:
    """Check exact or parent-domain membership in O(number of labels)."""
    return any(suffix in indexed_domains for suffix in _domain_suffixes(domain))


def _build_descendant_parent_index(domains: Iterable[str]) -> set[str]:
    """Index every proper parent of each domain for O(1) descendant checks."""
    parents: set[str] = set()
    for domain in domains:
        labels = domain.split(".")
        for index in range(1, len(labels)):
            parents.add(".".join(labels[index:]))
    return parents


def project_hosts(lines: Iterable[str]) -> tuple[list[str], dict[str, int]]:
    """Project hostname rules to Hosts output using indexed suffix lookups.

    The indexes keep rule evaluation proportional to domain depth rather than
    rescanning every block and exception rule for every candidate hostname.
    """
    active, stats = _active_rules(lines)
    blocks = [rule for rule in active if not rule.exception]
    exceptions = [rule for rule in active if rule.exception]

    # A Hosts file maps names to addresses; it cannot block a URL whose
    # canonical authority is itself an IPv4 literal.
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

        # Important exceptions always remain effective. Important blocks
        # override ordinary exceptions, but do not override important ones.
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


def project_domain_list(lines: Iterable[str]) -> tuple[list[str], dict[str, int]]:
    """Project subtree rules without widening scopes, using indexed lookups.

    Domain-list entries cover the candidate and all its descendants. Therefore
    an overlapping exception can be either an ancestor or a descendant of the
    candidate. Parent-suffix sets and descendant-parent indexes cover both
    directions without scanning the complete exception list per candidate.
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

        # Preserve the conservative projection rule: an exception anywhere
        # inside or above the emitted suffix invalidates the broad domain entry.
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


def run_self_tests() -> int:
    def check(name: str, actual: object, expected: object) -> None:
        if actual != expected:
            raise AssertionError(f"{name}: expected {expected!r}, got {actual!r}")

    def reference_project_hosts(lines):
        """Original scan-based implementation retained as a test oracle."""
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

    def reference_project_domain_list(lines):
        """Original scan-based implementation retained as a test oracle."""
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

    exact = r"/^https?:\/\/(?:[^\/?#@]+@)?example\.com(?::[0-9]+)?(?:[\/?#].*)?$/"
    hosts, stats = project_hosts([exact])
    check("exact-host regex projects to Hosts", hosts, ["example.com"])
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

    domains, stats = project_domain_list([exact])
    check("exact-host regex is not widened into a domain suffix", domains, [])
    check("nonrepresentable exact-host rule is reported", stats["exact_host_block_rules_omitted"], 1)

    rules = ["||example.com^", "@@||example.com^", "@@||example.com^$badfilter"]
    hosts, _ = project_hosts(rules)
    domains, _ = project_domain_list(rules)
    check("badfilter disables an exception in Hosts", hosts, ["example.com"])
    check("badfilter disables an exception in DOMAIN", domains, ["example.com"])

    rules = ["||example.com^", "@@||example.com^"]
    hosts, _ = project_hosts(rules)
    check("ordinary exception suppresses ordinary Hosts block", hosts, [])

    rules = ["||example.com^$important", "@@||example.com^"]
    hosts, hs = project_hosts(rules)
    domains, ds = project_domain_list(rules)
    check("important block overrides ordinary Hosts exception", hosts, ["example.com"])
    check("important block overrides ordinary DOMAIN exception", domains, ["example.com"])
    check("important priority is auditable for Hosts", hs["hosts_kept_by_important_priority"], 1)
    check("important priority is auditable for DOMAIN", ds["domains_kept_by_important_priority"], 1)

    rules = ["||example.com^$important", "||example.com^$important,badfilter", "@@||example.com^"]
    hosts, _ = project_hosts(rules)
    domains, _ = project_domain_list(rules)
    check("badfilter disables the important block before priority evaluation", hosts, [])
    check("badfilter disables the important DOMAIN block before priority evaluation", domains, [])

    rules = ["||example.com^", "||example.com^$important", "||example.com^$important,badfilter", "@@||example.com^"]
    hosts, _ = project_hosts(rules)
    check("important badfilter does not disable the plain block", hosts, [])

    rules = ["||example.com^$important", "@@||example.com^$important"]
    hosts, _ = project_hosts(rules)
    check("important exception remains effective in Hosts", hosts, [])
    domains, _ = project_domain_list(rules)
    check("important exception remains effective in DOMAIN", domains, [])

    rules = [
        "||example.com^",
        r"@@/^https?:\/\/(?:[^\/?#@]+@)?example\.com(?::[0-9]+)?(?:[\/?#].*)?$/",
    ]
    hosts, _ = project_hosts(rules)
    check("exact-host regex exception suppresses the exact Hosts entry", hosts, [])

    # Deterministic differential test: indexed results and every statistic
    # must match the previous scan-based semantics across mixed rule types.
    rng = random.Random(20261130)
    domain_pool = [
        "example.com",
        "a.example.com",
        "b.a.example.com",
        "example.net",
        "child.example.net",
        "deep.child.example.net",
        "service.example.org",
        "other.example.org",
        "localhost",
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

    reference_hosts, reference_hosts_stats = reference_project_hosts(mixed_rules)
    indexed_hosts, indexed_hosts_stats = project_hosts(mixed_rules)
    check(
        "indexed Hosts output and statistics match scan-based reference",
        (indexed_hosts, indexed_hosts_stats),
        (reference_hosts, reference_hosts_stats),
    )

    reference_domains, reference_domains_stats = reference_project_domain_list(mixed_rules)
    indexed_domains, indexed_domains_stats = project_domain_list(mixed_rules)
    check(
        "indexed DOMAIN output and statistics match scan-based reference",
        (indexed_domains, indexed_domains_stats),
        (reference_domains, reference_domains_stats),
    )

    # Scale regression: 12k candidates plus 6k exceptions. The former
    # implementation performed repeated full-list scans for every candidate.
    scale_rules = []
    scale_count = 12000
    for index in range(scale_count):
        domain = f"host{index:05d}.scale.example"
        scale_rules.append(f"||{domain}^")
        if index % 2 == 0:
            scale_rules.append(f"@@||{domain}^")

    started = time.perf_counter()
    scale_hosts, scale_hosts_stats = project_hosts(scale_rules)
    hosts_elapsed = time.perf_counter() - started
    check("large Hosts projection returns expected count", len(scale_hosts), scale_count // 2)
    check("large Hosts projection output statistic", scale_hosts_stats["output_hosts"], scale_count // 2)

    started = time.perf_counter()
    scale_domains, scale_domains_stats = project_domain_list(scale_rules)
    domains_elapsed = time.perf_counter() - started
    check("large DOMAIN projection returns expected count", len(scale_domains), scale_count // 2)
    check("large DOMAIN projection output statistic", scale_domains_stats["output_domains"], scale_count // 2)

    print(
        "Indexed projection scale test: "
        f"{scale_count:,} candidates, "
        f"{len(scale_rules) - scale_count:,} exceptions; "
        f"Hosts={hosts_elapsed:.3f}s, DOMAIN={domains_elapsed:.3f}s"
    )

    print("Passed existing domain projection checks plus differential and scale regressions.")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        raise SystemExit(run_self_tests())
    parser.error("use --self-test")
