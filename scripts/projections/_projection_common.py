# -*- coding: utf-8 -*-
"""Hosts / DOMAIN 投影共用的规则解析与索引工具。

集中维护 ABP 主机名规则的语义解析，避免各输出模块分别实现并产生行为漂移。
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Iterable

_DOMAIN_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\Z", re.IGNORECASE)
# 与 Adblock_Rule_Generator.exact_hostname_regex_rule() 输出完全一致的精确主机正则。
_EXACT_HOST_PREFIX = r"/^https?:\/\/(?:[^\/?#@]+@)?"
_EXACT_HOST_SUFFIX = r"(?::[0-9]+)?(?:[\/?#].*)?$/"
# AdGuard 兼容改写之前使用的旧模板。AdGuard 会把其末尾的 "$)/" 解析为修饰符列表，
# 因此生成器已不再输出该形式；但这里仍保留解码，以便旧版生成器产出的聚合文件
# 依然能够被正确投影。
_LEGACY_EXACT_HOST_SUFFIX = r"(?::[0-9]+)?(?:[\/?#]|$)/"
_EXACT_HOST_SUFFIXES = (_EXACT_HOST_SUFFIX, _LEGACY_EXACT_HOST_SUFFIX)


@dataclass(frozen=True)
class DomainRule:
    domain: str
    scope: str  # "subtree"（含子域）或 "exact"（仅该主机）
    exception: bool
    important: bool
    badfilter: bool

    @property
    def key(self) -> tuple[str, str, bool, bool]:
        """返回被 $badfilter 记录禁用的目标规则的身份标识。"""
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
    """对受支持的主机名模式返回 (domain, modifier_text, scope)。"""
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
    """按由具体到宽泛的顺序，依次产出域名本身及其每一级父域后缀。"""
    labels = domain.split(".")
    for index in range(len(labels)):
        yield ".".join(labels[index:])


def _has_ancestor_or_self(domain: str, indexed_domains: set[str]) -> bool:
    """以 O(标签数) 的复杂度检查域名本身或其任一父域是否在集合中。"""
    return any(suffix in indexed_domains for suffix in _domain_suffixes(domain))


def _build_descendant_parent_index(domains: Iterable[str]) -> set[str]:
    """为每个域名的所有真父域建立索引，以便 O(1) 判断是否存在子孙域名。"""
    parents: set[str] = set()
    for domain in domains:
        labels = domain.split(".")
        for index in range(1, len(labels)):
            parents.add(".".join(labels[index:]))
    return parents
