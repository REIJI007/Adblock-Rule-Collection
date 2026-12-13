# -*- coding: utf-8 -*-
"""本模块定义 Main 与 Lite 生成器共用的 Universal 语法兼容契约。

Universal 不包含 Safari 内容拦截器目标：其 safari_cb_affinity 分组元数据无法保存在单一扁平订阅中。它在规则发布前充当保守的安全门，只接受所有 Universal 目标共同支持的 ABP/EasyList 网络过滤语法及有限的基础 CSS 选择器；对于脚本注入、程序化 CSS、HTML 过滤和引擎专有修饰符等无法确认跨平台等价性的语法，会给出排除原因。

本模块不是 AdGuard、uBlock Origin 或任何浏览器过滤器解析器的完整实现；通过检查只表示规则符合项目当前定义的共同语法范围，并不构成所有运行时执行行为完全一致的证明。
"""
from __future__ import annotations

import re

UNIVERSAL_TARGETS = (
    "adguard-windows",
    "chromium",               # AdGuard Chromium 扩展（MV2）。
    "chromium-mv3",            # AdGuard Chromium 扩展（MV3）。
    "edge",                    # AdGuard Edge 扩展（MV2）。
    "edge-mv3",                # AdGuard Edge 扩展（MV3）。
    "opera",                   # AdGuard Opera 扩展（MV2）。
    "opera-mv3",               # AdGuard Opera 扩展（MV3）。
    "firefox",                 # AdGuard Firefox 扩展。
    "ublock-origin-chromium",  # uBlock Origin Chromium 扩展。
    "ublock-origin-firefox",   # uBlock Origin Firefox 扩展。
)

_RESOURCE_TYPES = {
    "script", "image", "stylesheet", "object", "xmlhttprequest",
    "subdocument", "font", "media", "popup", "other", "document",
}
_COMMON_FLAGS = {"third-party", "3p", "match-case", "important", "badfilter"}
_DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$", re.I)

_COSMETIC_MARKERS_UNSUPPORTED = (
    "#@$?#", "#$?#", "#@?#", "#?#", "#$#", "#%#", "#@%#",
)
_COSMETIC_MARKERS_SUPPORTED = ("#@#", "##")

def _valid_domain_modifier(value: str) -> bool:
    if not value:
        return False
    for item in value.split("|"):
        item = item.strip()
        if not item:
            return False
        if item.startswith("~"):
            item = item[1:]
        if item == "*":
            continue
        if item.startswith("*."):
            item = item[2:]
        if not item or len(item) > 253 or item.startswith(".") or item.endswith("."):
            return False
        labels = item.split(".")
        if len(labels) < 2 or any(not _DOMAIN_LABEL.fullmatch(label) for label in labels):
            return False
    return True

def _basic_css_selector(selector: str) -> bool:
    """仅接受基础、可跨目标复用的 CSS 选择器，并拒绝脚本注入及程序化选择器语法。此处的限制用于排除依赖特定引擎脚本库或 DOM 操作能力的规则，避免将不同运行时中行为不确定的语法发布到 Universal 订阅。"""
    selector = selector.strip()
    if not selector or any(ch in selector for ch in "{};\n\r"):
        return False
    # "##^selector" 是 uBO 的 HTML 过滤语法（AdGuard 会改写为 $$，ABP 不支持），不是 CSS 选择器。
    if selector.startswith("^"):
        return False
    lowered = selector.lower()
    forbidden = (
        "+js(", ":has-text(", ":contains(", ":matches-", ":matches(",
        ":xpath(", ":upward(", ":watch-attr(", ":remove(",
        ":remove-attr(", ":remove-class(", ":style(",
    )
    if any(token in lowered for token in forbidden):
        return False

    pseudo_pattern = re.compile(
        r":(?:not\([^()]*\)|nth-child\([^()]*\)|nth-of-type\([^()]*\)|"
        r"first-child|last-child|only-child|first-of-type|last-of-type|only-of-type|"
        r"nth-last-child\([^()]*\)|nth-last-of-type\([^()]*\)|before|after|empty|root|checked|disabled|enabled|"
        r"focus|hover|active|visited|link|target|required|optional|valid|invalid|"
        r"read-only|read-write|focus-within)(?![a-z0-9_-])",
        re.I,
    )
    without_pseudos = pseudo_pattern.sub("", selector)
    if ":" in without_pseudos:
        return False

    return re.fullmatch(r"[A-Za-z0-9_.*#:\[\]()=~|^$'\"\s>,+\-]+", selector) is not None

def _cosmetic_rule_error(line: str) -> str | None:
    for marker in _COSMETIC_MARKERS_UNSUPPORTED:
        if marker in line:
            return f"cosmetic operator {marker!r} is outside the shared native-CSS subset"
    marker = next((m for m in _COSMETIC_MARKERS_SUPPORTED if m in line), None)
    if marker is None:
        return None

    domain_scope, selector_text = line.split(marker, 1)
    if "$$" in line:
        return "AdGuard HTML filtering is not part of the shared browser-filter syntax"
    if not selector_text.strip():
        return "empty cosmetic selector"
    if "+js(" in selector_text.lower():
        return "scriptlet injection is excluded because resource availability differs by engine"

    if domain_scope.strip():
        for domain in domain_scope.split(","):
            domain = domain.strip()
            if domain.startswith("~"):
                domain = domain[1:]
            if domain in {"", "*"}:
                continue
            if not _valid_domain_modifier(domain):
                return f"unsupported cosmetic domain scope: {domain!r}"

    selectors = selector_text.split(",")
    if any(not _basic_css_selector(item) for item in selectors):
        return "selector is not in the conservative shared native-CSS subset"
    return None

def _find_slash_regex_end(body: str) -> int | None:
    """查找后缀为空或紧跟修饰符列表的正则结束分隔符。"""
    if not body.startswith("/"):
        return None
    escaped = False
    for index in range(1, len(body)):
        char = body[index]
        if escaped:
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if char == "/":
            suffix = body[index + 1:]
            if not suffix:
                return index
            if not suffix.startswith("$"):
                continue
            # 只要求首个令牌形似修饰符名即可认定为正则结束：
            # - 修饰符名可以数字开头（1p / 3p），否则整行会被误当成一个"大正则"放行；
            # - 修饰符值本身可能含逗号（如 ipaddress=/.../ 里的 {2,3}），逐令牌全量校验
            #   会让判定失败并同样退化成"整行即正则"。后续令牌交由修饰符白名单逐个拒绝。
            first_token = suffix[1:].split(",", 1)[0].strip()
            if re.fullmatch(r"~?[A-Za-z0-9][A-Za-z0-9_-]*(?:=.*)?", first_token):
                return index
    return None


def _split_network_pattern(line: str) -> tuple[str, list[str]] | None:
    body = line[2:] if line.startswith("@@") else line
    if not body:
        return None

    if body.startswith("/"):
        end = _find_slash_regex_end(body)
        if end is not None:
            pattern = body[: end + 1]
            tail = body[end + 1 :]
            if not tail:
                return pattern, []
            return pattern, [part.strip() for part in tail[1:].split(",")]
        # /^... 明确表示正则，但缺少可信的结束分隔符；不能降级成普通 URL 子串。
        if body.startswith("/^"):
            return None

    # 未闭合的 /foo 形式可以是合法的普通 ABP URL 子串过滤模式。
    pattern, separator, tail = body.partition("$")
    modifiers = [part.strip() for part in tail.split(",")] if separator else []
    return pattern, modifiers


def _has_inner_unescaped_dollar(regex_pattern: str) -> bool:
    """正则体中是否存在未转义、且不在末尾的 "$"。"""
    body = regex_pattern[1:-1]
    escaped = False
    for index, char in enumerate(body):
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == "$" and index != len(body) - 1:
            return True
    return False


def _portable_regex(pattern: str) -> bool:
    if len(pattern) < 2 or not pattern.startswith("/") or not pattern.endswith("/"):
        return False
    body = pattern[1:-1]
    unsupported = (
        "(?=", "(?!", "(?<=", "(?<!", "(?P", "(?>", r"\k<",
        r"\g<", r"\1", r"\2", r"\3", r"\A", r"\Z",
    )
    if any(token in body for token in unsupported):
        return False
    if re.search(r"(?:\*|\+|\?|\{\d+(?:,\d*)?\})[+?]", body):
        return False
    try:
        re.compile(body)
    except re.error:
        return False
    return True

def universal_rule_error(raw_rule: str) -> str | None:
    """检查单条规则是否超出 当前 Universal 目标集合（AdGuard Windows、AdGuard 浏览器扩展和 uBlock Origin 浏览器扩展）共同采用的兼容性契约。返回 None 表示该规则通过当前保守语法检查；返回原因字符串表示该规则应被排除并写入审计记录。通过检查不等于证明所有目标运行时的执行细节完全一致。"""
    line = raw_rule.strip()
    if not line:
        return None
    if line.startswith("!#"):
        return "unexpanded filter preprocessor directive"
    if line.startswith("!") or line.startswith("["):
        return None
    if "$$" in line:
        return "AdGuard HTML filtering is not shared by all target engines"

    cosmetic_error = _cosmetic_rule_error(line)
    if cosmetic_error is not None:
        return cosmetic_error

    parsed = _split_network_pattern(line)
    if parsed is None:
        return "malformed or unsupported network-filter pattern"
    pattern, modifiers = parsed
    if not pattern or any(ch.isspace() for ch in pattern):
        return "empty or whitespace-containing network-filter pattern"
    # 与 AdGuard tsurlfilter 的 NetworkRule.isTooGeneral 对齐：无修饰符且模式短于 4 个字符的规则
    # 会被 AdGuard 直接判为无效；这类规则（如上游断行残片 "ttp"）在其他引擎中也几乎必然误杀。
    if not modifiers and len(pattern) < 4:
        return "network-filter pattern is too general (shorter than 4 characters without modifiers)"

    if pattern.startswith("/") and pattern.endswith("/"):
        if not _portable_regex(pattern):
            return "regular expression uses syntax outside the conservative shared subset"
        # 无修饰符时，AdGuard 会把正则体内最后一个未转义的非末尾 "$"（如 "(?:\\?|$)/"）
        # 当成修饰符分隔符，整条规则失效；带修饰符时 AdGuard 取最后一个 "$"，不受影响。
        if not modifiers and _has_inner_unescaped_dollar(pattern):
            return "regex has an inner unescaped '$' that AdGuard parses as a modifier delimiter"
    elif pattern.startswith("/^"):
        return "regular expression is missing a trustworthy closing delimiter"
    elif any(ord(ch) < 32 for ch in pattern):
        return "control character in network-filter pattern"

    seen: set[str] = set()
    for token in modifiers:
        if not token:
            return "empty network-filter modifier"
        key, equals, value = token.partition("=")
        key = key.strip().lower()
        if key in seen:
            return f"duplicate modifier: {key}"
        seen.add(key)

        negated = key.startswith("~")
        normalized = key[1:] if negated else key
        if normalized in _RESOURCE_TYPES:
            if equals:
                return f"resource-type modifier must not have a value: {key}"
            continue
        if normalized in _COMMON_FLAGS:
            if equals:
                return f"flag modifier must not have a value: {key}"
            continue
        if normalized == "domain" and equals and not negated:
            if not _valid_domain_modifier(value):
                return f"invalid or unsupported domain modifier: {value!r}"
            continue

        return f"modifier {key!r} is not in the shared ABP/EasyList compatibility contract"

    return None
