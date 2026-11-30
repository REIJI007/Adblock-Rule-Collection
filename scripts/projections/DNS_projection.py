import argparse
import datetime
import ipaddress
import json
import os
import re
from collections import Counter
from pathlib import Path
from zoneinfo import ZoneInfo

# 校验域名标签格式的正则表达式
DOMAIN_LABEL_RE = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z",
    re.IGNORECASE,
)

# 识别规则列表头部元数据的正则表达式
ADBLOCK_HEADER_RE = re.compile(
    r"^\[(?:Adblock Plus|AdGuard)\s+\d+(?:\.\d+)*\]$",
    re.IGNORECASE,
)

# $dnstype 修饰符允许的 DNS 记录类型白名单
DNS_TYPES = set("""
    A AAAA A6 AFSDB AMTRELAY ANY APL ATMA AVC AXFR
    CAA CDNSKEY CDS CERT CNAME CSYNC DHCID DLV DNAME
    DNSKEY DOA DS EID EUI48 EUI64 GID GPOS HINFO HIP
    HTTPS IPSECKEY ISDN IXFR KEY KX L32 L64 LOC MAILA
    MAILB MB MD MF MG MINFO MR MX NAPTR NID NIMLOC NS
    NSAP NSAP-PTR NSEC NSEC3 NSEC3PARAM NULL NXT
    OPENPGPKEY OPT PTR PX RKEY RP RRSIG RT SIG SMIMEA
    SOA SPF SRV SSHFP SVCB TA TALINK TKEY TLSA TSIG TXT
    UINFO UID UNSPEC URI WKS ZONEMD
""".split())

# 本转换器支持的修饰符白名单
ALLOWED_MODIFIERS = {
    "client",
    "denyallow",
    "dnstype",
    "dnsrewrite",
    "important",
}

class FatalConversionError(RuntimeError):
    pass

def canonical_domain(value: str):
    if not value or value != value.strip():
        return None

    if value.endswith(".."):
        return None

    if value.endswith("."):
        value = value[:-1]

    if not value or len(value) > 253 or "*" in value:
        return None

    try:
        labels = value.split(".")
        if (
            len(labels) < 2
            or any(not label for label in labels)
            or labels[-1].lower() == "localhost"
        ):
            return None

        ascii_labels = []
        for label in labels:
            ascii_label = label.encode("idna").decode("ascii").lower()

            if len(ascii_label) > 63:
                return None

            if not DOMAIN_LABEL_RE.fullmatch(ascii_label):
                return None

            ascii_labels.append(ascii_label)

        result = ".".join(ascii_labels)

        if len(result) > 253:
            return None

        # 顶级标签全为数字的不是域名：典型是带前导零的点分 IPv4（如 45.229.55.03），
        # ipaddress 会因前导零拒绝解析而让它漏判成"域名"，但其八进制/十进制语义有歧义，
        # AdGuard Hostlist Compiler 的 Validate 也会将其移除。
        if ascii_labels[-1].isdigit():
            return None

        try:
            ipaddress.ip_address(result)
            return None
        except ValueError:
            pass

        return result

    except (UnicodeError, ValueError):
        return None

def parse_dns_type_value(value: str):
    if not value or value != value.strip():
        return None, "invalid dnstype value"

    components = value.split("|")

    if any(not item for item in components):
        return None, "empty dnstype entry"

    normalized = []
    negation_modes = set()

    for item in components:
        negated = item.startswith("~")
        type_name = item[1:] if negated else item

        if not type_name:
            return None, "empty dnstype name"

        type_name = type_name.upper()

        if not re.fullmatch(r"[A-Z0-9]+", type_name):
            return None, f"invalid dnstype name: {type_name}"

        if type_name not in DNS_TYPES:
            return None, f"unsupported dnstype: {type_name}"

        negation_modes.add(negated)
        normalized.append(("~" if negated else "") + type_name)

    if len(negation_modes) > 1:
        return None, "mixed positive and negative dnstype entries"

    if len(set(normalized)) != len(normalized):
        return None, "duplicate dnstype entry"

    return "|".join(sorted(normalized)), None

def split_outside_quotes(value: str, separator: str):
    parts = []
    current = []
    quote = None
    escaped = False

    for char in value:
        if escaped:
            current.append(char)
            escaped = False
            continue

        if quote is not None and char == "\\":
            current.append(char)
            escaped = True
            continue

        if quote is not None:
            current.append(char)
            if char == quote:
                quote = None
            continue

        if char in ("'", '"'):
            quote = char
            current.append(char)
        elif char == separator:
            # 斜杠包围的正则内部的美元符号属于正则本身（例如字符串结尾锚点），
            # 只有位于正则未转义的结束斜杠之后的美元符号才作为分隔符拆分。
            regex_start = (
                2 if current[:2] == ["@", "@"] else 0
            )
            open_regex = (
                separator == "$"
                and len(current) > regex_start
                and current[regex_start] == "/"
            )
            if open_regex:
                regex_escaped = False
                regex_closed = False
                for regex_char in current[regex_start + 1:]:
                    if regex_escaped:
                        regex_escaped = False
                    elif regex_char == "\\":
                        regex_escaped = True
                    elif regex_char == "/":
                        regex_closed = True
                        break
                open_regex = not regex_closed

            if open_regex:
                current.append(char)
            else:
                parts.append("".join(current).strip())
                current = []
        else:
            current.append(char)

    if quote is not None or escaped:
        return None, "unterminated quoted or escaped value"

    parts.append("".join(current).strip())
    return parts, None

def parse_denyallow_value(value: str):
    if not value or value != value.strip():
        return None, "invalid denyallow value"

    raw_domains = value.split("|")
    if any(not item or item != item.strip() for item in raw_domains):
        return None, "empty or whitespace-padded denyallow domain"

    domains = []
    for raw_domain in raw_domains:
        domain = canonical_domain(raw_domain)
        if not domain:
            return None, f"invalid denyallow domain: {raw_domain}"
        domains.append(domain)

    if len(set(domains)) != len(domains):
        return None, "duplicate denyallow domain"

    return "|".join(sorted(domains)), None

def validate_client_value(value: str):
    if not value or value != value.strip():
        return None, "invalid client value"

    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        return None, "control character in client value"

    entries, error = split_outside_quotes(value, "|")
    if error:
        return None, error
    if any(not entry for entry in entries):
        return None, "empty client entry"

    for entry in entries:
        if entry.startswith("~"):
            item = entry[1:]
            if not item or item != item.strip():
                return None, "invalid whitespace or empty negated client entry"
        else:
            item = entry
        if not item:
            return None, "empty client entry"

        if item.startswith(("'", '"')):
            quote = item[0]
            if len(item) < 2 or item[-1] != quote:
                return None, "malformed quoted client name"
        elif any(char in item for char in ("'", '"', "\\")):
            return None, "quotes and escapes in client names must be quoted"
        elif any(char.isspace() for char in item):
            return None, "client names containing whitespace must be quoted"

    return value, None

def validate_dnsrewrite_value(value: str):
    if not value or value != value.strip():
        return None, "invalid dnsrewrite value"
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        return None, "control character in dnsrewrite value"

    try:
        address = ipaddress.ip_address(value)
        return str(address), None
    except ValueError:
        pass

    if value in {"NOERROR", "NXDOMAIN", "REFUSED", "SERVFAIL", "FORMERR"}:
        return value, None

    fields = value.split(";")
    if len(fields) != 3:
        domain = canonical_domain(value.rstrip("."))
        if domain:
            return domain, None
        return None, "unsupported dnsrewrite shorthand"

    rcode, rrtype, payload = fields
    allowed_rcodes = {
        "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN",
        "NOTIMP", "REFUSED", "YXDOMAIN", "YXRRSET",
        "NXRRSET", "NOTAUTH", "NOTZONE",
    }
    if rcode not in allowed_rcodes:
        return None, f"unsupported dnsrewrite response code: {rcode}"
    if rcode != "NOERROR":
        if rrtype or payload:
            return None, "non-NOERROR dnsrewrite must have empty RR type and value"
        return value, None
    if not rrtype and not payload:
        return value, None
    if rrtype not in DNS_TYPES:
        return None, f"unsupported dnsrewrite RR type: {rrtype}"
    if rrtype in {"A", "AAAA"}:
        try:
            address = ipaddress.ip_address(payload)
        except ValueError:
            return None, f"invalid dnsrewrite IP address: {payload}"
        if (rrtype == "A" and address.version != 4) or (rrtype == "AAAA" and address.version != 6):
            return None, f"dnsrewrite address family does not match {rrtype}"
        payload = str(address)
    elif rrtype in {"CNAME", "NS", "PTR"}:
        domain = canonical_domain(payload.rstrip("."))
        if not domain:
            return None, f"invalid dnsrewrite domain: {payload}"
        payload = domain
    elif not payload and rrtype not in {"TXT", "MX", "SRV", "HTTPS", "SVCB", "PTR"}:
        return None, f"empty dnsrewrite payload for {rrtype}"
    return f"{rcode};{rrtype};{payload}", None

def parse_modifiers(modifier_text: str):
    if not modifier_text:
        return None, "empty modifier list"

    raw_modifiers, split_error = split_outside_quotes(modifier_text, ",")
    if split_error:
        return None, split_error
    if any(not item for item in raw_modifiers):
        return None, "malformed modifier list"

    normalized = []
    seen = set()

    for token in raw_modifiers:
        key, separator, value = token.partition("=")
        key = key.strip().lower()
        value = value.strip()

        if not key:
            return None, "empty modifier name"
        if key == "badfilter":
            return None, "badfilter is not allowed in output rules"
        if key not in ALLOWED_MODIFIERS:
            return None, f"unsupported or non-portable modifier: {key}"
        if key in seen:
            return None, f"duplicate modifier: {key}"
        seen.add(key)

        if key == "important":
            if separator:
                return None, "important must not have a value"
            normalized.append(("important", None))
            continue

        if not separator:
            return None, f"{key} requires a value"

        if key == "dnstype":
            parsed_value, error = parse_dns_type_value(value)
        elif key == "denyallow":
            parsed_value, error = parse_denyallow_value(value)
        elif key == "client":
            parsed_value, error = validate_client_value(value)
        elif key == "dnsrewrite":
            parsed_value, error = validate_dnsrewrite_value(value)
        else:
            return None, f"unsupported modifier: {key}"

        if error:
            return None, error
        normalized.append((key, parsed_value))

    normalized.sort(key=lambda item: item[0])
    result = []
    for key, value in normalized:
        result.append(key if value is None else f"{key}={value}")

    return ",".join(result), None

def parse_adguard_dns_rule(candidate: str, allow_exact_anchor=False):
    if not candidate:
        return None, "empty rule"

    if any(ord(char) < 32 or ord(char) == 127 for char in candidate):
        return None, "control character in rule"

    # 提取白名单前缀 @@
    allow_prefix = "@@" if candidate.startswith("@@") else ""
    body = candidate[len(allow_prefix):]

    if body.startswith("@@"):
        return None, "misplaced exception marker"

    parts, split_error = split_outside_quotes(body, "$")
    if split_error:
        return None, split_error
    if len(parts) > 2:
        return None, "multiple modifier delimiters"

    pattern = parts[0]
    modifier_text = parts[1] if len(parts) == 2 else None

    domain_pattern = None
    exact_anchor = False

    if not pattern.startswith(("/", "|")) and "*" not in pattern:
        # 未锚定的 ABP 文本过滤器可能匹配请求 URL 中的任意位置，
        # 它并不是精确主机名，绝不能被提升为 DNS 规则。
        return None, (
            "unanchored ABP text filters do not have hostname-only "
            "semantics and cannot be projected to DNS"
        )

    if (
        pattern.startswith("||")
        and pattern.endswith("^")
        and "*" not in pattern[2:-1]
    ):
        # 标准形式：匹配域名及其全部子域名
        domain_pattern = pattern[2:-1]

    elif (
        allow_exact_anchor
        and pattern.startswith("|")
        and not pattern.startswith("||")
        and pattern.endswith("^")
    ):
        # 精确锚点形式：仅匹配该主机名本身
        domain_pattern = pattern[1:-1]
        exact_anchor = True

    elif pattern.startswith("/") and pattern.endswith("/") and len(pattern) > 2:
        # 主编译器会为 domains-exact / Hosts 输入输出一种刻意收窄的正则模板。
        # 这里只解码这种精确的 URL authority 形式；任意 URL 正则仍不在
        # DNS 投影的处理范围内。
        regex_body = pattern[1:-1]
        exact_url_prefix = r"^https?:\/\/(?:[^\/?#@]+@)?"
        # 现行模板 + 旧模板（旧模板末尾的 "$)" 会被 AdGuard 误判为修饰符，仅为兼容旧聚合文件保留解码）
        exact_url_suffixes = (
            r"(?::[0-9]+)?(?:[\/?#].*)?$",
            r"(?::[0-9]+)?(?:[\/?#]|$)",
        )
        exact_url_suffix = next(
            (s for s in exact_url_suffixes if regex_body.endswith(s)), None
        )
        if (
            regex_body.startswith(exact_url_prefix)
            and exact_url_suffix is not None
        ):
            escaped_host = regex_body[
                len(exact_url_prefix):-len(exact_url_suffix)
            ]
            if not re.fullmatch(r"(?:[A-Za-z0-9-]|\\\.)+", escaped_host):
                return None, "unsupported hostname encoding in exact-host URL regex"
            exact_host = canonical_domain(escaped_host.replace(r"\.", "."))
            if not exact_host:
                return None, "invalid hostname in exact-host URL regex"
            normalized = f"{allow_prefix}|{exact_host}^"
            if modifier_text is not None:
                normalized_modifiers, error = parse_modifiers(modifier_text)
                if error:
                    return None, error
                normalized += "$" + normalized_modifiers
            return normalized, None
        return None, (
            "regular-expression rule is not the compiler's canonical "
            "exact-host URL-authority template"
        )

    elif pattern.startswith("||") and pattern.endswith("^") and "*" in pattern[2:-1]:
        wildcard_domain = pattern[2:-1].lower()
        if not re.fullmatch(r"[a-z0-9*.-]+", wildcard_domain):
            return None, "unsupported wildcard hostname pattern"
        labels = wildcard_domain.split(".")
        if len(labels) < 2 or labels[-1] == "localhost":
            return None, "wildcard must target a qualified non-localhost hostname"
        if any(not label or label.startswith("-") or label.endswith("-") for label in labels):
            return None, "invalid wildcard hostname label"
        if len(wildcard_domain) > 253 or any(len(label) > 63 for label in labels):
            return None, "wildcard hostname exceeds DNS length limits"
        normalized = allow_prefix + "||" + wildcard_domain + "^"
        if modifier_text is not None:
            normalized_modifiers, error = parse_modifiers(modifier_text)
            if error:
                return None, error
            normalized += "$" + normalized_modifiers
        return normalized, None

    else:
        return None, "pattern is not a supported AdGuard DNS hostname rule"

    if (
        not domain_pattern
        or "^" in domain_pattern
        or "|" in domain_pattern
        or "/" in domain_pattern
        or "\\" in domain_pattern
        or "?" in domain_pattern
        or "#" in domain_pattern
        or "$" in domain_pattern
        or "*" in domain_pattern
    ):
        return None, "unsupported hostname pattern"

    domain = canonical_domain(domain_pattern)

    if not domain:
        return None, "invalid hostname or IP literal"

    if exact_anchor:
        normalized = f"{allow_prefix}|{domain}^"
    else:
        normalized = f"{allow_prefix}||{domain}^"

    if modifier_text is not None:
        normalized_modifiers, error = parse_modifiers(modifier_text)

        if error:
            return None, error

        normalized += "$" + normalized_modifiers

    return normalized, None

def parse_hosts_as_adguard(line: str):
    body = line.split("#", 1)[0].strip()

    if not body:
        return False, None, None

    parts = body.split()

    try:
        address = ipaddress.ip_address(parts[0])
    except (ValueError, IndexError):
        return False, None, None

    if len(parts) < 2:
        return True, None, "Hosts mapping has no hostname"

    if not (address.is_unspecified or address.is_loopback):
        return (
            True,
            None,
            "non-blocking Hosts IP mapping cannot be represented "
            "as an equivalent Adblock-style block rule",
        )

    domains = []

    for raw_domain in parts[1:]:
        domain = canonical_domain(raw_domain)

        if not domain:
            return (
                True,
                None,
                f"invalid hostname in Hosts mapping: {raw_domain}",
            )

        domains.append(domain)

    if not domains:
        return True, None, "Hosts mapping contains no valid hostname"

    return True, [f"|{domain}^" for domain in domains], None

def extract_badfilter(candidate: str):
    parts, split_error = split_outside_quotes(candidate, "$")
    if split_error or len(parts) != 2:
        return False, candidate

    pattern, modifier_text = parts
    tokens, split_error = split_outside_quotes(modifier_text, ",")
    if split_error:
        return False, candidate

    if not any(token.strip().lower() == "badfilter" for token in tokens):
        return False, candidate

    remaining = [
        token.strip() for token in tokens
        if token.strip().lower() != "badfilter"
    ]
    if remaining:
        return True, pattern + "$" + ",".join(remaining)

    return True, pattern

def classify_and_convert(line: str):
    candidate = line.strip()

    if not candidate:
        return [], "empty", None

    if candidate.startswith(("!", "#")):
        return [], "comment", None

    if ADBLOCK_HEADER_RE.fullmatch(candidate):
        return [], "comment", None

    recognized, hosts_rules, hosts_error = parse_hosts_as_adguard(
        candidate
    )

    if recognized:
        if hosts_error:
            return [], "rejected", hosts_error

        return hosts_rules, "hosts", None

    is_badfilter, stripped = extract_badfilter(candidate)
    converted, error = parse_adguard_dns_rule(stripped)

    if error:
        return [], "rejected", error

    if is_badfilter:
        return [converted], "badfilter", None

    return [converted], "adblock-style", None

def compile_file(input_path: str, output_path: str, title: str, audit_dir: str = "audit"):
    source_path = Path(input_path)

    if not source_path.is_file():
        raise RuntimeError(f"required input file does not exist: {input_path}")

    with source_path.open("r", encoding="utf-8-sig", newline=None) as source:
        input_lines = source.readlines()

    if not input_lines:
        raise RuntimeError(f"input file is empty: {input_path}")

    stats = Counter()
    badfilter_targets = set()
    rejected_samples = []
    rules = []
    seen = set()
    considered_lines = 0

    for line_number, original_line in enumerate(input_lines, 1):
        line = original_line.rstrip("\r\n")

        try:
            converted, kind, reason = classify_and_convert(line)
        except FatalConversionError as error:
            raise FatalConversionError(
                f"{input_path}:{line_number}: {error}"
            ) from error

        if kind not in ("empty", "comment"):
            considered_lines += 1

        if reason:
            stats["rejected"] += 1
            stats[f"reason: {reason}"] += 1
            if line.strip().startswith("@@"):
                stats["rejected: exception rule"] += 1

            if len(rejected_samples) < 25:
                rejected_samples.append(
                    f"{input_path}:{line_number}: "
                    f"{reason}: {line.strip()[:240]}"
                )

            continue

        if not converted:
            if kind not in ("empty", "comment"):
                stats[f"skipped: {kind}"] += 1
            continue

        if kind == "badfilter":
            stats["converted: badfilter"] += 1
            badfilter_targets.update(converted)
            continue

        stats[f"converted: {kind}"] += len(converted)

        for rule in converted:
            if rule in seen:
                stats["duplicates"] += 1
                continue

            seen.add(rule)
            rules.append(rule)

    if badfilter_targets:
        removed_targets = {
            rule for rule in rules if rule in badfilter_targets
        }
        rules = [
            rule for rule in rules if rule not in badfilter_targets
        ]
        stats["badfilter: removed"] = len(removed_targets)
        stats["badfilter: unmatched"] = len(
            badfilter_targets - removed_targets
        )

    if not rules:
        raise RuntimeError(
            f"{input_path}: conversion produced zero rules. "
            "Refusing to replace the existing output with an "
            "empty or effectively unusable list."
        )

    timestamp = datetime.datetime.now(
        ZoneInfo("Asia/Singapore")
    ).strftime("%Y-%m-%d %H:%M:%S %Z")

    rejection_rate = (
        stats["rejected"] / considered_lines
        if considered_lines
        else 0.0
    )
    configured_max_rejection_rate = (
        os.getenv("DNS_MAX_REJECTION_RATIO", "").strip() or None
    )
    if configured_max_rejection_rate is not None:
        try:
            maximum_rejection_rate = float(configured_max_rejection_rate)
        except ValueError as error:
            raise RuntimeError(
                "DNS_MAX_REJECTION_RATIO must be a number between 0 and 1"
            ) from error
        if not 0.0 <= maximum_rejection_rate <= 1.0:
            raise RuntimeError(
                "DNS_MAX_REJECTION_RATIO must be between 0 and 1"
            )
        if rejection_rate > maximum_rejection_rate:
            raise RuntimeError(
                f"{input_path}: rejected {rejection_rate:.2%} of "
                f"{considered_lines} candidate lines, exceeding "
                f"DNS_MAX_REJECTION_RATIO={maximum_rejection_rate:.2%}"
            )

    header = (
        f"!Title: {title}\n"
        f"!Description: 一个汇总了多个DNS过滤器规则的DNS过滤器，每20分钟更新一次，确保即时同步上游减少误杀\n"
        f"!Homepage: https://github.com/REIJI007/Adblock-Rule-Collection\n"
        f"!LICENSE1: https://github.com/REIJI007/Adblock-Rule-Collection/blob/main/LICENSE-GPL%203.0\n"
        f"!LICENSE2: https://github.com/REIJI007/Adblock-Rule-Collection/blob/main/LICENSE-CC-BY-NC-SA%204.0\n"
        f"!Generated: {timestamp}\n"
        f"!RuleCount: {len(rules)}\n"
    )

    document = header + "\n" + "\n".join(rules) + "\n"

    audit_path = str(Path(audit_dir) / Path(output_path).with_suffix(".audit.json").name)
    audit_report = {
        "schema_version": 1,
        "generated_at": timestamp,
        "input_file": input_path,
        "output_file": output_path,
        "output_format": "AdGuard DNS filtering syntax",
        "summary": {
            "input_lines": len(input_lines),
            "considered_lines": considered_lines,
            "rejected_lines": stats["rejected"],
            "rejection_ratio": round(rejection_rate, 6),
            "output_rules": len(rules),
            "duplicate_rules": stats["duplicates"],
            "badfilter_removed": stats["badfilter: removed"],
            "badfilter_unmatched": stats["badfilter: unmatched"],
        },
        "conversion_counts": {
            key.removeprefix("converted: "): value
            for key, value in sorted(stats.items())
            if key.startswith("converted: ")
        },
        "rejection_reasons": {
            key.removeprefix("reason: "): value
            for key, value in sorted(stats.items())
            if key.startswith("reason: ")
        },
        "stats": dict(sorted(stats.items())),
        "rejected_samples": rejected_samples,
    }
    audit_document = json.dumps(
        audit_report, ensure_ascii=False, indent=2
    ) + "\n"

    return {
        "input_path": input_path,
        "output_path": output_path,
        "audit_path": audit_path,
        "audit_document": audit_document,
        "title": title,
        "document": document,
        "rules": rules,
        "stats": stats,
        "input_lines": len(input_lines),
        "rejected_samples": rejected_samples,
    }

def validate_generated_document(result):
    output_path = result["output_path"]
    validated = 0
    seen = set()

    for line_number, line in enumerate(
        result["document"].splitlines(), 1
    ):
        candidate = line.strip()

        if not candidate or candidate.startswith(("!", "#")):
            continue

        normalized, error = parse_adguard_dns_rule(
            candidate,
            allow_exact_anchor=True,
        )

        if error:
            raise RuntimeError(
                f"{output_path}:{line_number}: output validation "
                f"failed: {error}: {candidate}"
            )

        if normalized != candidate:
            raise RuntimeError(
                f"{output_path}:{line_number}: output is not in "
                f"canonical form: {candidate}"
            )

        if candidate in seen:
            raise RuntimeError(
                f"{output_path}:{line_number}: duplicate output rule: "
                f"{candidate}"
            )

        seen.add(candidate)
        validated += 1

def run_semantic_regression_tests():
    """ABP 到 DNS 语义边界与安全投影的黄金测试用例。"""
    def expect_accept(candidate, expected, *, allow_exact_anchor=False):
        actual, error = parse_adguard_dns_rule(
            candidate, allow_exact_anchor=allow_exact_anchor
        )
        if error or actual != expected:
            raise AssertionError(
                f"expected {candidate!r} -> {expected!r}; "
                f"got {actual!r}, error={error!r}"
            )

    def expect_reject(candidate):
        actual, error = parse_adguard_dns_rule(candidate)
        if not error or actual is not None:
            raise AssertionError(
                f"expected rejection for {candidate!r}; "
                f"got {actual!r}, error={error!r}"
            )

    # 未锚定的 ABP 文本可能出现在 URL 的任意位置。
    expect_reject("example.com")
    # ABP 单竖线锚定的是请求 URL，而不是 DNS 主机名。
    expect_reject("|example.com^")
    # 双竖线域名锚点具有预期的“根域名 + 子域名”作用范围。
    expect_accept("||example.com^", "||example.com^")
    expect_accept("@@||example.com^", "@@||example.com^")
    expect_accept(
        "||example.com^$important",
        "||example.com^$important",
    )
    # 只解码 exact_hostname_regex_rule 输出的精确正则。
    exact_host_regex = (
        r"/^https?:\/\/(?:[^\/?#@]+@)?example\.com"
        r"(?::[0-9]+)?(?:[\/?#].*)?$/"
    )
    expect_accept(exact_host_regex, "|example.com^")
    expect_accept(
        exact_host_regex + "$important",
        "|example.com^$important",
    )
    expect_accept(
        "@@" + exact_host_regex,
        "@@|example.com^",
    )
    # 旧版聚合文件中的旧模板仍可被解码。
    legacy_exact_host_regex = (
        r"/^https?:\/\/(?:[^\/?#@]+@)?example\.com"
        r"(?::[0-9]+)?(?:[\/?#]|$)/"
    )
    expect_accept(legacy_exact_host_regex, "|example.com^")
    expect_accept(
        "@@" + legacy_exact_host_regex,
        "@@|example.com^",
    )
    expect_reject(r"/^https?:\/\/.*example\.com/")
    # 带前导零的点分数字主机是有歧义的 IPv4，而不是域名。
    expect_reject("||45.229.55.03^")
    expect_reject("||0056.0151.0121.0114^")
    expect_reject("||example.com^$script")

    badfilter_rule = "@@" + exact_host_regex + "$badfilter"
    is_badfilter, stripped_badfilter = extract_badfilter(badfilter_rule)
    if not is_badfilter or stripped_badfilter != "@@" + exact_host_regex:
        raise AssertionError(
            "regex end anchors must not be mistaken for modifier delimiters"
        )

    hosts_recognized, hosts_rules, hosts_error = parse_hosts_as_adguard(
        "0.0.0.0 example.com"
    )
    if (
        not hosts_recognized
        or hosts_error
        or hosts_rules != ["|example.com^"]
    ):
        raise AssertionError(
            "Hosts mappings must remain exact-host DNS projections"
        )

    # 精确锚点只在校验已生成的 AdGuard DNS 输出时接受，
    # 解析 ABP 输入行时不接受。
    expect_accept(
        "|example.com^",
        "|example.com^",
        allow_exact_anchor=True,
    )
    print("DNS projection semantic regression tests: passed (13 cases)")


def generate_dns_projection(
    input_path: str,
    output_path: str,
    title: str,
    audit_dir: str = "audit",
):
    """Compile one Main or Lite ABP aggregate into a separate DNS list and audit report."""
    result = compile_file(input_path, output_path, title, audit_dir)
    validate_generated_document(result)

    output_file = Path(result["output_path"])
    output_file.parent.mkdir(parents=True, exist_ok=True)
    output_file.write_text(result["document"], encoding="utf-8")

    audit_file = Path(result["audit_path"])
    audit_file.parent.mkdir(parents=True, exist_ok=True)
    audit_file.write_text(result["audit_document"], encoding="utf-8")

    summary = json.loads(result["audit_document"])["summary"]
    print(
        f"Generated {output_file}: {len(result['rules'])} DNS rules; "
        f"rejected {summary['rejected_lines']}/"
        f"{summary['considered_lines']} candidate lines "
        f"({summary['rejection_ratio']:.2%})."
    )
    print(f"Conversion audit: {audit_file}")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Project one Main or Lite ABP aggregate into AdGuard DNS syntax."
    )
    parser.add_argument("--input-file", help="Main or Lite ABP input file")
    parser.add_argument("--output-file", help="DNS output file")
    parser.add_argument("--title", help="DNS subscription title")
    parser.add_argument("--audit-dir", default="audit", help="JSON audit directory")
    parser.add_argument("--self-test", action="store_true", help="Run DNS semantic regression tests")
    args = parser.parse_args()

    if args.self_test:
        run_semantic_regression_tests()
        return 0

    missing = [
        name for name, value in (
            ("--input-file", args.input_file),
            ("--output-file", args.output_file),
            ("--title", args.title),
        ) if not value
    ]
    if missing:
        parser.error("required for projection: " + ", ".join(missing))

    generate_dns_projection(args.input_file, args.output_file, args.title, args.audit_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
