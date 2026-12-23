"""
CyberGuard - URL-only feature extraction for the phishing model (design doc Table 17).

This file is the Python half of a shared specification. The C# half is
src/CyberGuard.Domain/Engines/UrlFeatureExtractor.cs. Both must produce the same
24 numbers, in the same order, for the same URL, otherwise the model sees different
inputs in training and in production (train/serve skew). The parity test
(tests/CyberGuard.UnitTests/FeatureParityTests.cs) feeds 1,000 exported URLs through the
C# extractor and fails if any value differs from this file by more than 1e-4.

Rules that keep the two implementations identical:
  * URLs are parsed by our own small parser (parse_url), never by urllib / System.Uri.
  * Only ASCII character classes are used ('0'-'9', 'a'-'z', 'A'-'Z').
  * Values are computed in float64 and cast to float32 at the end.
  * Statistics that depend on the training data (TLD phishing rate, character
    probabilities) are learned from the training fold only and saved in metadata.json.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field

import numpy as np

FEATURE_NAMES = [
    "url_length", "host_length", "path_length", "query_length", "num_subdomains",
    "num_dots", "num_hyphens", "digit_ratio", "letter_ratio", "special_chars",
    "has_at", "has_ip_host", "is_https", "has_port", "is_punycode",
    "double_slash_in_path", "path_segments", "host_entropy", "longest_token",
    "keyword_hits", "brand_edit_distance", "char_continuation", "tld_phish_rate",
    "char_prob",
]

KEYWORDS = [
    "login", "signin", "verify", "secure", "account", "update", "bank", "confirm",
    "password", "webscr", "ebayisapi", "lucky", "bonus", "free", "wallet", "support",
]

# Brand names (registered-domain label only). Pakistani banks and telecoms are included
# on purpose (design doc 9.8: local brands may be under-represented in PhiUSIIL).
BRANDS = [
    "paypal", "google", "microsoft", "apple", "amazon", "facebook", "instagram", "netflix",
    "whatsapp", "linkedin", "twitter", "outlook", "office", "live", "yahoo", "dropbox",
    "adobe", "github", "steam", "binance", "coinbase", "blockchain", "ebay", "walmart",
    "chase", "wellsfargo", "bankofamerica", "citibank", "hsbc", "barclays", "santander",
    "americanexpress", "visa", "mastercard", "dhl", "fedex", "ups", "usps", "alibaba",
    "aliexpress", "spotify", "tiktok", "telegram", "zoom", "docusign", "icloud", "irs",
    "hbl", "ubl", "meezanbank", "bankalfalah", "mcb", "allied", "easypaisa", "jazzcash",
    "jazz", "telenor", "zong", "ufone", "daraz", "nadra", "fbr", "sadapay", "nayapay",
]

# Two-level public suffixes. registered_domain() keeps three labels when the last two
# labels are one of these, otherwise two. Deliberately small and identical in C#.
MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
    "com.pk", "org.pk", "edu.pk", "gov.pk", "net.pk", "web.pk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.in", "net.in", "org.in", "gov.in", "ac.in",
    "co.jp", "ne.jp", "or.jp", "com.br", "net.br", "org.br", "gov.br",
    "com.cn", "net.cn", "org.cn", "com.tr", "org.tr", "gov.tr",
    "co.za", "org.za", "com.mx", "org.mx", "co.nz", "org.nz",
    "com.sg", "com.my", "co.kr", "or.kr", "com.ar", "com.ng", "co.id",
    "com.hk", "com.tw", "com.sa", "com.eg", "com.vn", "com.ph", "com.ua",
    "co.il", "com.co", "com.pe", "com.bd", "com.np", "com.lk",
}

SPECIAL = set("@~%=&_")
IPV4 = re.compile(r"^[0-9]{1,3}(\.[0-9]{1,3}){3}$")


@dataclass
class ParsedUrl:
    scheme: str
    host: str
    port: str
    path: str
    query: str


@dataclass
class FeatureStats:
    """Training-fold statistics, saved to metadata.json and loaded by the C# extractor."""
    tld_rates: dict = field(default_factory=dict)
    tld_prior: float = 0.5
    char_probs: dict = field(default_factory=dict)
    char_floor: float = 1e-6

    def to_json(self) -> dict:
        return {"tld_rates": self.tld_rates, "tld_prior": self.tld_prior,
                "char_probs": self.char_probs, "char_floor": self.char_floor}

    @staticmethod
    def from_json(d: dict) -> "FeatureStats":
        return FeatureStats(d["tld_rates"], d["tld_prior"], d["char_probs"], d["char_floor"])


def _is_digit(c: str) -> bool:
    return "0" <= c <= "9"


def _is_letter(c: str) -> bool:
    return ("a" <= c <= "z") or ("A" <= c <= "Z")


def _ascii_lower(s: str) -> str:
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in s)


def _trim(s: str) -> str:
    return s.strip(" \t\r\n")


def parse_url(raw: str) -> ParsedUrl:
    s = _trim(raw)
    idx = s.find("://")
    if idx >= 0:
        scheme, rest = _ascii_lower(s[:idx]), s[idx + 3:]
    else:
        scheme, rest = "", s

    cut = len(rest)
    for ch in "/?#":
        p = rest.find(ch)
        if 0 <= p < cut:
            cut = p
    authority, remainder = rest[:cut], rest[cut:]

    at = authority.rfind("@")
    hostport = authority[at + 1:] if at >= 0 else authority

    port = ""
    if hostport.startswith("["):
        end = hostport.find("]")
        if end >= 0:
            host = hostport[1:end]
            after = hostport[end + 1:]
            if after.startswith(":"):
                port = after[1:]
        else:
            host = hostport[1:]
    else:
        colon = hostport.rfind(":")
        if colon >= 0:
            host, port = hostport[:colon], hostport[colon + 1:]
        else:
            host = hostport
    host = _ascii_lower(host).rstrip(".")

    hash_pos = remainder.find("#")
    if hash_pos >= 0:
        remainder = remainder[:hash_pos]
    q = remainder.find("?")
    if q >= 0:
        path, query = remainder[:q], remainder[q + 1:]
    else:
        path, query = remainder, ""
    return ParsedUrl(scheme, host, port, path, query)


def is_ip_host(host: str) -> bool:
    return bool(IPV4.match(host)) or ":" in host


def _labels(host: str) -> list:
    return [x for x in host.split(".") if x]


def registered_domain(host: str) -> str:
    """'login.paypal.com.evil.co.uk' -> 'evil.co.uk'. IP hosts are returned unchanged."""
    if not host or is_ip_host(host):
        return host
    labels = _labels(host)
    if len(labels) <= 2:
        return ".".join(labels)
    last_two = ".".join(labels[-2:])
    keep = 3 if last_two in MULTI_PART_SUFFIXES else 2
    return ".".join(labels[-keep:])


def registered_domain_of_url(url: str) -> str:
    return registered_domain(parse_url(url).host)


def tld_of(host: str) -> str:
    if not host or is_ip_host(host):
        return "<ip>"
    labels = _labels(host)
    return labels[-1] if labels else ""


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
        prev = cur
    return prev[len(b)]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = {}
    for c in text:
        counts[c] = counts.get(c, 0) + 1
    n = len(text)
    total = 0.0
    for c in sorted(counts, key=ord):  # fixed (ordinal) order so the float sum matches C#
        p = counts[c] / n
        total -= p * math.log2(p)
    return total


def _char_class(c: str) -> int:
    if _is_letter(c):
        return 0
    if _is_digit(c):
        return 1
    return 2


def extract(url: str, stats: FeatureStats) -> list:
    s = _trim(url)
    p = parse_url(s)
    host = p.host
    n = len(s)
    ip = is_ip_host(host)

    reg = registered_domain(host)
    num_sub = 0 if (not host or ip) else max(0, len(_labels(host)) - len(reg.split(".")))

    digits = sum(1 for c in s if _is_digit(c))
    letters = sum(1 for c in s if _is_letter(c))

    default_port = {"http": "80", "https": "443"}.get(p.scheme, "")
    has_port = 1.0 if (p.port != "" and p.port != default_port) else 0.0

    longest_token = run = 0
    for c in s:
        if _is_digit(c) or _is_letter(c):
            run += 1
            longest_token = max(longest_token, run)
        else:
            run = 0

    lower = _ascii_lower(s)
    keyword_hits = sum(1 for k in KEYWORDS if k in lower)

    if not host or ip:
        brand_dist = 10
    else:
        name = reg.split(".")[0]
        brand_dist = min(10, min(levenshtein(name, b) for b in BRANDS))

    longest_run = run = 0
    prev_cls = -1
    for c in s:
        cls = _char_class(c)
        run = run + 1 if cls == prev_cls else 1
        prev_cls = cls
        longest_run = max(longest_run, run)

    tld_rate = stats.tld_rates.get(tld_of(host), stats.tld_prior)
    char_prob = (sum(stats.char_probs.get(c, stats.char_floor) for c in lower) / n) if n else 0.0

    values = [
        n, len(host), len(p.path), len(p.query), num_sub,
        host.count("."), s.count("-"),
        digits / n if n else 0.0, letters / n if n else 0.0,
        sum(1 for c in s if c in SPECIAL),
        1.0 if "@" in s else 0.0, 1.0 if ip else 0.0,
        1.0 if p.scheme == "https" else 0.0, has_port,
        1.0 if "xn--" in host else 0.0, 1.0 if "//" in p.path else 0.0,
        len([x for x in p.path.split("/") if x]),
        shannon_entropy(host), longest_token, keyword_hits, brand_dist,
        longest_run / n if n else 0.0, tld_rate, char_prob,
    ]
    return [float(v) for v in values]


def model_input(url: str) -> str:
    """Canonical form of a URL that the model scores (design doc 9.3, shortcut removal).

    The scheme and a leading "www." are removed, the host is lower-cased, the fragment is
    dropped and a lone trailing "/" is removed:
        "HTTPS://www.Example.com/a/b?x=1#top" -> "example.com/a/b?x=1"
    Reason: in PhiUSIIL every legitimate URL is "https://www.<domain>", and in the second
    dataset no URL has a scheme at all, so http/https/www would only teach the model where a
    row came from. The scheme is judged by the heuristic rules instead.
    """
    s = _trim(url)
    idx = s.find("://")
    if idx >= 0:
        s = s[idx + 3:]
    cut = len(s)
    for ch in "/?#":
        p = s.find(ch)
        if 0 <= p < cut:
            cut = p
    host, rest = _ascii_lower(s[:cut]), s[cut:]
    if host.startswith("www."):
        host = host[4:]
    hash_pos = rest.find("#")
    if hash_pos >= 0:
        rest = rest[:hash_pos]
    if rest == "/":
        rest = ""
    return host + rest


def extract_for_model(url: str, stats: FeatureStats) -> list:
    return extract(model_input(url), stats)


def extract_all(urls, stats: FeatureStats) -> np.ndarray:
    return np.array([extract_for_model(u, stats) for u in urls], dtype=np.float64).astype(np.float32)


def fit_fold_stats(urls, labels, smoothing: float = 20.0) -> FeatureStats:
    """Learn TLD phishing rates and legitimate-URL character probabilities from the
    training fold only (labels: 1 = phishing)."""
    urls, labels = list(urls), list(labels)
    prior = float(np.mean(labels)) if labels else 0.5

    counts = {}
    for u, y in zip(urls, labels):
        t = tld_of(parse_url(u).host)
        c = counts.setdefault(t, [0, 0])
        c[0] += int(y)
        c[1] += 1
    tld_rates = {t: round((pos + smoothing * prior) / (tot + smoothing), 6)
                 for t, (pos, tot) in counts.items() if tot >= 5}

    char_counts, total = {}, 0
    for u, y in zip(urls, labels):
        if y == 0:
            for c in _ascii_lower(_trim(u)):
                char_counts[c] = char_counts.get(c, 0) + 1
                total += 1
    char_probs = {c: round(k / total, 8) for c, k in char_counts.items() if k >= 20} if total else {}
    return FeatureStats(tld_rates, round(prior, 6), char_probs, 1e-6)
