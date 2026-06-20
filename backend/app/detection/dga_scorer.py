"""
DGA (Domain Generation Algorithm) Scoring Engine.
Multi-metric statistical scoring — no ML model needed, works offline.

Metrics used:
  1. Shannon entropy of the domain label
  2. Vowel-to-consonant ratio (DGA domains have very few vowels)
  3. Consonant-run length (long consonant streaks = not English)
  4. Numeric character ratio
  5. Unigram log-probability vs English letter frequencies
  6. Known-good TLD check
  7. Subdomain depth
  8. Hexadecimal pattern (pure hex subdomains)
  9. Alexa top-1M whitelist (embedded subset)
 10. Bigram perplexity against English domain bigrams
"""
import re
import math
import logging
from typing import Optional

logger = logging.getLogger(__name__)

# ── English character frequencies (from Brown corpus) ─────────────────────────
ENGLISH_FREQ: dict[str, float] = {
    "e": 0.1270, "t": 0.0906, "a": 0.0817, "o": 0.0751, "i": 0.0697,
    "n": 0.0675, "s": 0.0633, "h": 0.0609, "r": 0.0599, "d": 0.0425,
    "l": 0.0403, "c": 0.0278, "u": 0.0276, "m": 0.0241, "w": 0.0234,
    "f": 0.0223, "g": 0.0202, "y": 0.0197, "p": 0.0193, "b": 0.0149,
    "v": 0.0098, "k": 0.0077, "j": 0.0015, "x": 0.0015, "q": 0.0010,
    "z": 0.0007,
}

# ── English domain bigram frequencies ─────────────────────────────────────────
# Approximation based on common English domain names
DOMAIN_BIGRAMS: dict[str, float] = {
    "ww": 0.04, "wh": 0.02, "th": 0.03, "he": 0.025, "in": 0.025,
    "er": 0.023, "an": 0.022, "re": 0.020, "on": 0.019, "en": 0.018,
    "at": 0.018, "es": 0.017, "st": 0.016, "ou": 0.015, "to": 0.015,
    "nt": 0.014, "is": 0.014, "it": 0.014, "ti": 0.013, "as": 0.013,
    "ha": 0.013, "io": 0.012, "al": 0.012, "le": 0.012, "na": 0.011,
    "ta": 0.011, "la": 0.010, "ar": 0.010, "te": 0.010, "ma": 0.010,
    "de": 0.009, "ra": 0.009, "ne": 0.009, "or": 0.009, "ge": 0.009,
    "li": 0.009, "co": 0.009, "me": 0.009, "ro": 0.008, "ri": 0.008,
    "ca": 0.008, "se": 0.008, "di": 0.008, "tr": 0.007, "pr": 0.007,
    "om": 0.007, "et": 0.007, "nd": 0.007, "ed": 0.007, "ci": 0.007,
    "ni": 0.006, "no": 0.006, "ce": 0.006, "ve": 0.006, "ly": 0.006,
    "si": 0.006, "ac": 0.006, "lo": 0.006, "il": 0.006, "ab": 0.005,
    "ic": 0.005, "ng": 0.005, "us": 0.005, "ch": 0.005, "pa": 0.005,
    "fo": 0.005, "po": 0.005, "ba": 0.005, "pe": 0.005, "un": 0.005,
}

# ── Known legitimate TLDs ──────────────────────────────────────────────────────
GOOD_TLDS = {
    "com", "net", "org", "edu", "gov", "mil", "co", "io", "app",
    "dev", "tech", "ai", "cloud", "online", "store", "shop", "web",
    "in", "uk", "us", "au", "de", "fr", "jp", "cn", "ca", "br",
    "nl", "ru", "it", "es", "pl", "se", "no", "fi", "dk", "ch",
    "at", "be", "nz", "sg", "hk", "tw", "kr", "mx", "ar", "za",
}

# ── Top-500 legitimate domain whitelist (embedded) ────────────────────────────
WHITELIST_DOMAINS = {
    "google", "youtube", "facebook", "twitter", "instagram", "linkedin",
    "amazon", "microsoft", "apple", "github", "stackoverflow", "reddit",
    "wikipedia", "cloudflare", "fastly", "akamai", "netflix", "spotify",
    "dropbox", "salesforce", "zoom", "slack", "atlassian", "adobe",
    "oracle", "ibm", "cisco", "vmware", "intel", "nvidia", "amd",
    "paypal", "stripe", "shopify", "wordpress", "drupal", "joomla",
    "nginx", "apache", "ubuntu", "debian", "centos", "fedora",
    "python", "nodejs", "npmjs", "pypi", "dockerhub", "quay",
    "kubernetes", "helm", "terraform", "ansible", "puppet", "chef",
    "elastic", "splunk", "datadog", "newrelic", "dynatrace",
    "letsencrypt", "digicert", "verisign", "comodo", "globalsign",
    "office", "outlook", "hotmail", "gmail", "yahoo", "protonmail",
    "whatsapp", "telegram", "signal", "discord", "twitch", "tiktok",
    "baidu", "alibaba", "tencent", "weibo", "taobao", "jd",
    "update", "download", "cdn", "static", "media", "images",
    "api", "mail", "smtp", "imap", "pop", "ftp", "ssh", "rdp",
    "vpn", "proxy", "gateway", "router", "firewall", "switch",
    "ntp", "dns", "dhcp", "ldap", "radius", "syslog", "snmp",
    "windows", "linux", "macos", "android", "ios", "chromeos",
}

# ── Regexes ────────────────────────────────────────────────────────────────────
HEX_PATTERN = re.compile(r'^[0-9a-f]{8,}$', re.I)
NUMERIC_HEAVY = re.compile(r'\d{4,}')
KNOWN_DGA_PATTERNS = [
    re.compile(r'^[a-z]{6,20}\d{4,}$', re.I),        # abc123456789 style
    re.compile(r'^[a-f0-9]{16,32}$', re.I),            # hex DGA
    re.compile(r'^[a-z]{12,}(?:\.(?:com|net|org|ru|pw|tk))$', re.I),  # long consonant-heavy
]


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    s = s.lower()
    n = len(s)
    freq: dict[str, int] = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    return -sum((cnt / n) * math.log2(cnt / n) for cnt in freq.values())


def vowel_ratio(s: str) -> float:
    """Ratio of vowels to all alpha characters. DGA domains: <0.20"""
    alpha = [c for c in s.lower() if c.isalpha()]
    if not alpha:
        return 0.0
    vowels = sum(1 for c in alpha if c in "aeiou")
    return vowels / len(alpha)


def max_consonant_run(s: str) -> int:
    """Length of longest consecutive consonant sequence."""
    consonants = set("bcdfghjklmnpqrstvwxyz")
    max_run = 0
    cur = 0
    for c in s.lower():
        if c in consonants:
            cur += 1
            max_run = max(max_run, cur)
        else:
            cur = 0
    return max_run


def numeric_ratio(s: str) -> float:
    if not s:
        return 0.0
    return sum(1 for c in s if c.isdigit()) / len(s)


def unigram_log_prob(s: str) -> float:
    """Log-probability of the string under English character distribution."""
    s = s.lower()
    log_p = 0.0
    for c in s:
        if c.isalpha():
            p = ENGLISH_FREQ.get(c, 0.0001)
            log_p += math.log(p)
    return log_p / max(len(s), 1)


def bigram_perplexity(s: str) -> float:
    """
    Per-character perplexity under English domain bigram model.
    Higher perplexity = less English-like.
    """
    s = s.lower()
    s = re.sub(r'[^a-z]', '', s)
    if len(s) < 2:
        return 100.0
    log_p = 0.0
    count = 0
    for i in range(1, len(s)):
        bg = s[i - 1] + s[i]
        p = DOMAIN_BIGRAMS.get(bg, 0.0001)
        log_p += math.log(p)
        count += 1
    avg_log_p = log_p / max(count, 1)
    # Perplexity = 2^(-avg_log_p / log(2))
    return 2 ** (-avg_log_p / math.log(2)) if avg_log_p < 0 else 100.0


def _extract_sld(domain: str) -> str:
    """Extract second-level domain label."""
    parts = domain.rstrip(".").lower().split(".")
    if len(parts) >= 2:
        return parts[-2]
    return parts[0] if parts else ""


def score_dga(domain: str) -> dict:
    """
    Score a domain for DGA likelihood.
    Returns: {score: float [0..1], reasons: list[str], is_dga: bool}
    """
    domain = domain.rstrip(".").lower()
    parts = domain.split(".")
    tld = parts[-1] if parts else ""
    sld = parts[-2] if len(parts) >= 2 else parts[0]
    all_labels = parts[:-1]  # everything except TLD

    reasons: list[str] = []
    score_contributions: list[float] = []

    # ── Whitelist: skip known good domains ────────────────────────────────────
    if sld in WHITELIST_DOMAINS:
        return {"score": 0.0, "is_dga": False, "reasons": ["whitelisted_domain"], "sld": sld}

    # ── Feature: Shannon entropy ──────────────────────────────────────────────
    ent = shannon_entropy(sld)
    if ent > 4.0:
        reasons.append(f"high_entropy:{ent:.2f}")
        score_contributions.append(0.30)
    elif ent > 3.5:
        reasons.append(f"elevated_entropy:{ent:.2f}")
        score_contributions.append(0.15)

    # ── Feature: Vowel ratio ──────────────────────────────────────────────────
    vr = vowel_ratio(sld)
    if vr < 0.15:
        reasons.append(f"low_vowel_ratio:{vr:.2f}")
        score_contributions.append(0.25)
    elif vr < 0.25:
        reasons.append(f"below_avg_vowel_ratio:{vr:.2f}")
        score_contributions.append(0.10)

    # ── Feature: Consonant run ────────────────────────────────────────────────
    cr = max_consonant_run(sld)
    if cr >= 6:
        reasons.append(f"consonant_run:{cr}")
        score_contributions.append(0.20)
    elif cr >= 4:
        reasons.append(f"consonant_run:{cr}")
        score_contributions.append(0.10)

    # ── Feature: Numeric ratio ────────────────────────────────────────────────
    nr = numeric_ratio(sld)
    if nr > 0.40:
        reasons.append(f"high_numeric_ratio:{nr:.2f}")
        score_contributions.append(0.20)
    elif nr > 0.25:
        reasons.append(f"moderate_numeric_ratio:{nr:.2f}")
        score_contributions.append(0.10)

    # ── Feature: Domain label length ─────────────────────────────────────────
    if len(sld) > 20:
        reasons.append(f"very_long_label:{len(sld)}")
        score_contributions.append(0.15)
    elif len(sld) > 12:
        reasons.append(f"long_label:{len(sld)}")
        score_contributions.append(0.05)

    # ── Feature: Hex pattern ──────────────────────────────────────────────────
    if HEX_PATTERN.match(sld):
        reasons.append("pure_hex_label")
        score_contributions.append(0.40)

    # ── Feature: Bigram perplexity ────────────────────────────────────────────
    perp = bigram_perplexity(sld)
    if perp > 500:
        reasons.append(f"very_high_bigram_perplexity:{perp:.0f}")
        score_contributions.append(0.25)
    elif perp > 200:
        reasons.append(f"high_bigram_perplexity:{perp:.0f}")
        score_contributions.append(0.10)

    # ── Feature: Unigram log-prob ─────────────────────────────────────────────
    ulp = unigram_log_prob(sld)
    if ulp < -2.5:
        reasons.append(f"low_unigram_prob:{ulp:.2f}")
        score_contributions.append(0.15)

    # ── Feature: Known DGA patterns ───────────────────────────────────────────
    for pattern in KNOWN_DGA_PATTERNS:
        if pattern.match(domain):
            reasons.append("known_dga_pattern")
            score_contributions.append(0.30)
            break

    # ── Feature: Subdomain depth ──────────────────────────────────────────────
    if len(all_labels) > 4:
        reasons.append(f"deep_subdomain:{len(all_labels)}")
        score_contributions.append(0.15)

    # ── Feature: Unknown/rare TLD ─────────────────────────────────────────────
    if tld not in GOOD_TLDS and len(tld) <= 2:
        reasons.append(f"rare_tld:.{tld}")
        score_contributions.append(0.10)

    # ── Aggregate score (cap at 1.0) ─────────────────────────────────────────
    total = min(1.0, sum(score_contributions))

    return {
        "score": round(total, 4),
        "is_dga": total >= 0.55,
        "reasons": reasons,
        "sld": sld,
        "entropy": round(ent, 3),
        "vowel_ratio": round(vr, 3),
        "max_consonant_run": cr,
        "bigram_perplexity": round(perp, 1),
    }
