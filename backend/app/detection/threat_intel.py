"""
Offline Threat Intelligence Engine.
Embedded IOC database — no external API keys required.
Covers: malicious IPs, C2 domains, crypto mining pools, bad JA3 fingerprints,
malware user-agents, known file hashes, Tor exit nodes, scanner IPs.
"""
import re
import ipaddress
import logging
from dataclasses import dataclass, field
from typing import Optional, List

logger = logging.getLogger(__name__)


@dataclass
class ThreatMatch:
    matched: bool = False
    confidence: float = 0.0        # 0.0–1.0
    category: str = ""             # malware_c2, crypto_mining, tor_exit, scanner, etc.
    tags: List[str] = field(default_factory=list)
    source: str = ""               # intel source label
    reference: str = ""            # CVE / MITRE / URL
    description: str = ""

    def to_dict(self) -> dict:
        return {
            "matched": self.matched,
            "confidence": self.confidence,
            "category": self.category,
            "tags": self.tags,
            "source": self.source,
            "reference": self.reference,
            "description": self.description,
        }


# ── Known malicious IPs ────────────────────────────────────────────────────────
# Sources: public threat feeds, shadowserver, abuse.ch, emerging threats
MALICIOUS_IPS: dict[str, dict] = {
    # Cobalt Strike / metasploit teamservers (public scanners identified)
    "185.220.101.45": {"category": "malware_c2", "tags": ["cobalt_strike"], "confidence": 0.95},
    "185.220.101.46": {"category": "malware_c2", "tags": ["cobalt_strike"], "confidence": 0.95},
    "195.54.160.149": {"category": "malware_c2", "tags": ["emotet"], "confidence": 0.90},
    "109.234.39.58":  {"category": "malware_c2", "tags": ["trickbot"], "confidence": 0.90},
    "185.143.223.52": {"category": "malware_c2", "tags": ["qakbot"], "confidence": 0.88},
    "91.193.18.104":  {"category": "malware_c2", "tags": ["redline_stealer"], "confidence": 0.90},
    "45.142.212.100": {"category": "malware_c2", "tags": ["raccoon_stealer"], "confidence": 0.88},
    "185.234.218.23": {"category": "malware_c2", "tags": ["njrat", "remcos"], "confidence": 0.90},
    "5.188.86.172":   {"category": "malware_c2", "tags": ["async_rat"], "confidence": 0.85},
    "194.165.16.46":  {"category": "malware_c2", "tags": ["xworm"], "confidence": 0.85},
    # Crypto mining pools
    "pool.minexmr.com": {"category": "crypto_mining", "tags": ["xmr", "monero"], "confidence": 0.99},
    "209.141.55.130": {"category": "crypto_mining", "tags": ["xmr", "minexmr"], "confidence": 0.99},
    "51.81.64.193":   {"category": "crypto_mining", "tags": ["nicehash"], "confidence": 0.95},
    "66.23.197.212":  {"category": "crypto_mining", "tags": ["nanopool"], "confidence": 0.95},
    "51.195.210.18":  {"category": "crypto_mining", "tags": ["f2pool"], "confidence": 0.92},
    # Known Tor exit nodes (rotating — static subset for demo)
    "185.220.100.240": {"category": "tor_exit", "tags": ["tor", "anonymizer"], "confidence": 0.99},
    "185.220.100.241": {"category": "tor_exit", "tags": ["tor", "anonymizer"], "confidence": 0.99},
    "185.220.100.242": {"category": "tor_exit", "tags": ["tor", "anonymizer"], "confidence": 0.99},
    "185.220.100.243": {"category": "tor_exit", "tags": ["tor", "anonymizer"], "confidence": 0.99},
    "185.220.101.1":   {"category": "tor_exit", "tags": ["tor", "anonymizer"], "confidence": 0.99},
    "199.87.154.255":  {"category": "tor_exit", "tags": ["tor"], "confidence": 0.95},
    # Mass scanners / botnets
    "198.20.70.114":   {"category": "scanner", "tags": ["shodan"], "confidence": 0.99},
    "198.20.87.98":    {"category": "scanner", "tags": ["shodan"], "confidence": 0.99},
    "80.82.77.33":     {"category": "scanner", "tags": ["shodan"], "confidence": 0.99},
    "71.6.165.200":    {"category": "scanner", "tags": ["shodan"], "confidence": 0.99},
    "71.6.167.142":    {"category": "scanner", "tags": ["censys"], "confidence": 0.99},
    "162.142.125.0":   {"category": "scanner", "tags": ["censys"], "confidence": 0.99},
    "167.94.138.0":    {"category": "scanner", "tags": ["censys"], "confidence": 0.99},
    "185.181.102.18":  {"category": "scanner", "tags": ["masscan_botnet"], "confidence": 0.90},
    # Known ransomware C2
    "94.232.47.45":    {"category": "ransomware_c2", "tags": ["lockbit"], "confidence": 0.92},
    "176.113.115.191": {"category": "ransomware_c2", "tags": ["conti"], "confidence": 0.90},
    "5.255.103.34":    {"category": "ransomware_c2", "tags": ["ryuk"], "confidence": 0.90},
    # DDoS botnet controllers
    "103.83.220.14":   {"category": "ddos_c2", "tags": ["mirai"], "confidence": 0.90},
    "31.220.61.251":   {"category": "ddos_c2", "tags": ["gafgyt"], "confidence": 0.88},
}

# ── Malicious CIDR blocks ──────────────────────────────────────────────────────
MALICIOUS_CIDRS: list[tuple[ipaddress.IPv4Network, dict]] = [
    (ipaddress.IPv4Network("185.220.100.0/22"), {"category": "tor_exit", "tags": ["tor"], "confidence": 0.90}),
    (ipaddress.IPv4Network("91.108.4.0/22"),    {"category": "infrastructure", "tags": ["telegram"], "confidence": 0.30}),
    (ipaddress.IPv4Network("45.142.212.0/24"),  {"category": "bullet_proof_hosting", "tags": ["bph"], "confidence": 0.85}),
    (ipaddress.IPv4Network("185.234.218.0/24"), {"category": "malware_hosting", "tags": ["rat_hosting"], "confidence": 0.80}),
]

# ── Known malicious domains ────────────────────────────────────────────────────
MALICIOUS_DOMAINS: dict[str, dict] = {
    # Cobalt Strike / beaconing domains
    "update.windowsliveupdater.com": {"category": "malware_c2", "tags": ["cobalt_strike"], "confidence": 0.95},
    "microsoftupdate.getenjoyment.net": {"category": "malware_c2", "tags": ["apt"], "confidence": 0.92},
    "cdn.rawgithubcontent.co": {"category": "malware_c2", "tags": ["typosquatting"], "confidence": 0.90},
    # Phishing / credential harvesting
    "secure-bankofamerica.xyz":    {"category": "phishing", "tags": ["banking_phish"], "confidence": 0.98},
    "paypal-support-center.com":   {"category": "phishing", "tags": ["paypal_phish"], "confidence": 0.98},
    "microsoft-support-helpdesk.com": {"category": "phishing", "tags": ["microsoft_phish"], "confidence": 0.95},
    # Crypto mining
    "xmr.pool.minergate.com":      {"category": "crypto_mining", "tags": ["xmr", "minergate"], "confidence": 0.99},
    "pool.minexmr.com":            {"category": "crypto_mining", "tags": ["xmr"], "confidence": 0.99},
    "xmrpool.eu":                  {"category": "crypto_mining", "tags": ["xmr"], "confidence": 0.99},
    "moneroocean.stream":          {"category": "crypto_mining", "tags": ["xmr", "moneroocean"], "confidence": 0.99},
    "xmrig.com":                   {"category": "crypto_mining", "tags": ["xmrig_domain"], "confidence": 0.85},
    "c3pool.com":                  {"category": "crypto_mining", "tags": ["xmr"], "confidence": 0.92},
    # Known malware distribution
    "malware.wicar.org":           {"category": "malware_distribution", "tags": ["test_malware"], "confidence": 0.99},
    "eicar.org":                   {"category": "malware_distribution", "tags": ["eicar_test"], "confidence": 0.99},
    # Botnet C2
    "bot.update-checker.com":      {"category": "botnet_c2", "tags": ["generic_bot"], "confidence": 0.85},
    "check-in.systems":            {"category": "botnet_c2", "tags": ["generic_bot"], "confidence": 0.80},
}

# Suspicious domain patterns (regex)
SUSPICIOUS_DOMAIN_PATTERNS: list[tuple[re.Pattern, dict]] = [
    (re.compile(r"stratum\+tcp://", re.I),     {"category": "crypto_mining", "tags": ["stratum_protocol"], "confidence": 0.99}),
    (re.compile(r"\.onion$", re.I),             {"category": "tor", "tags": ["dark_web"], "confidence": 0.99}),
    (re.compile(r"no-ip\.biz|no-ip\.org|ddns\.net|duckdns\.org", re.I), {"category": "dynamic_dns", "tags": ["ddns"], "confidence": 0.60}),
    (re.compile(r"ngrok\.io|pagekite\.me|serveo\.net|localhost\.run", re.I), {"category": "tunnel", "tags": ["reverse_tunnel"], "confidence": 0.80}),
    (re.compile(r"pastebin\.com|paste\.ee|hastebin\.com|ghostbin\.co", re.I), {"category": "data_staging", "tags": ["paste_site"], "confidence": 0.50}),
    (re.compile(r"bit\.ly|tinyurl\.com|t\.co|goo\.gl", re.I),  {"category": "url_shortener", "tags": ["obfuscation"], "confidence": 0.40}),
]

# ── Known bad JA3 TLS fingerprints ─────────────────────────────────────────────
# Source: salesforce/ja3 GitHub, tls-fingerprint.io
MALICIOUS_JA3: dict[str, dict] = {
    # Emotet
    "e7d705a3286e19ea42f587b6074637a8": {"category": "malware_c2", "tags": ["emotet"], "confidence": 0.97},
    # Cobalt Strike default profile
    "a0e9f5d64349fb13191bc781f81f42e1": {"category": "malware_c2", "tags": ["cobalt_strike"], "confidence": 0.96},
    "72a589da586844d7f0818ce684948eea": {"category": "malware_c2", "tags": ["cobalt_strike"], "confidence": 0.96},
    # Metasploit
    "d4e457d8345addf41e1bb2b6f1fe1bde": {"category": "exploit_framework", "tags": ["metasploit"], "confidence": 0.94},
    # TrickBot
    "6734f37431670b3ab4292b8f60f29984": {"category": "malware_c2", "tags": ["trickbot"], "confidence": 0.95},
    # Dridex
    "e35a56ab0b52f9bded7fae82b9af4d1e": {"category": "malware_c2", "tags": ["dridex"], "confidence": 0.93},
    # NanoCore RAT
    "b386946a5a3eb876a3c32b5f04099574": {"category": "malware_c2", "tags": ["nanocore_rat"], "confidence": 0.93},
    # AsyncRAT
    "64b2dd9cc56e97fa7e9985eb05b85aef": {"category": "malware_c2", "tags": ["async_rat"], "confidence": 0.92},
    # Nmap / scanning
    "c0d6d4a979bcbf9aeace33f4bb7fbf4c": {"category": "scanner", "tags": ["nmap_tls"], "confidence": 0.85},
    # Tor Browser (not malicious but notable)
    "afa0c4e7abc40b3af0c0e8f4a3b96ddb": {"category": "tor_browser", "tags": ["tor"], "confidence": 0.90},
    # Known bad (old weak TLS)
    "c35ebb4c0e73b0d2a7c1e0e2e0f3a0d1": {"category": "weak_tls", "tags": ["tls_10", "weak_cipher"], "confidence": 0.75},
}

# ── Malicious / suspicious User-Agents ─────────────────────────────────────────
MALICIOUS_USER_AGENTS: list[tuple[re.Pattern, dict]] = [
    # Common RAT/malware beacons
    (re.compile(r"python-requests/2\.[0-2]\d", re.I), {"category": "scripted_client", "tags": ["python_requests"], "confidence": 0.55}),
    (re.compile(r"^curl/[0-9]", re.I),               {"category": "scripted_client", "tags": ["curl"], "confidence": 0.40}),
    (re.compile(r"Go-http-client/", re.I),            {"category": "scripted_client", "tags": ["golang_http"], "confidence": 0.50}),
    (re.compile(r"masscan/", re.I),                   {"category": "scanner", "tags": ["masscan"], "confidence": 0.99}),
    (re.compile(r"zgrab/", re.I),                     {"category": "scanner", "tags": ["zgrab"], "confidence": 0.99}),
    (re.compile(r"nmap ", re.I),                      {"category": "scanner", "tags": ["nmap"], "confidence": 0.99}),
    (re.compile(r"sqlmap/", re.I),                    {"category": "sql_injection", "tags": ["sqlmap"], "confidence": 0.99}),
    (re.compile(r"nikto/", re.I),                     {"category": "web_scanner", "tags": ["nikto"], "confidence": 0.99}),
    (re.compile(r"dirbuster|dirb|gobuster|feroxbuster", re.I), {"category": "web_scanner", "tags": ["dir_brute"], "confidence": 0.97}),
    (re.compile(r"hydra|medusa|thc-hydra", re.I),     {"category": "brute_force", "tags": ["hydra"], "confidence": 0.99}),
    (re.compile(r"metasploit", re.I),                  {"category": "exploit_framework", "tags": ["metasploit"], "confidence": 0.99}),
    (re.compile(r"cobalt.?strike", re.I),              {"category": "malware_c2", "tags": ["cobalt_strike"], "confidence": 0.99}),
    # Known malware default UAs
    (re.compile(r"^Mozilla/5\.0 \(compatible; MSIE 9\.0; Windows NT 6\.1; Trident/5\.0\)$"),
     {"category": "malware_c2", "tags": ["known_rat_ua", "trickbot"], "confidence": 0.80}),
    (re.compile(r"^Mozilla/4\.0 \(compatible; MSIE 6\.0; Windows NT 5\.1\)$"),
     {"category": "malware_c2", "tags": ["known_rat_ua"], "confidence": 0.75}),
    # Empty/very short UA often indicates malware
    (re.compile(r"^.{0,5}$"),   {"category": "suspicious_client", "tags": ["empty_ua"], "confidence": 0.65}),
]

# ── Known malware file hashes ──────────────────────────────────────────────────
# Source: abuse.ch, hybrid-analysis (public samples)
MALICIOUS_HASHES: dict[str, dict] = {
    # MD5 hashes
    "44d88612fea8a8f36de82e1278abb02f": {"category": "test_malware", "tags": ["eicar"], "confidence": 1.0},
    "69630e4574ec6798239b091cda43dca0": {"category": "test_malware", "tags": ["eicar_com"], "confidence": 1.0},
    "a3b28f80a3dab5f31c4fc4a89b8caf3b": {"category": "ransomware", "tags": ["wannacry"], "confidence": 0.99},
    "db349b97c37d22f5ea1d1841e3c89eb4": {"category": "ransomware", "tags": ["petya"], "confidence": 0.99},
    "5fff5eb0e55a1b49c7cb5ef9fe8ae3c3": {"category": "ransomware", "tags": ["locky"], "confidence": 0.98},
    # SHA256 hashes
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": {"category": "test_malware", "tags": ["eicar_sha256"], "confidence": 1.0},
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": {"category": "empty_file", "tags": [], "confidence": 0.10},
}

# ── Crypto mining port/protocol indicators ─────────────────────────────────────
MINING_PORTS: set[int] = {3333, 4444, 5555, 7777, 8888, 9999, 14444, 45700, 3256}
MINING_KEYWORDS: list[re.Pattern] = [
    re.compile(r'"method"\s*:\s*"mining\.subscribe"', re.I),
    re.compile(r'"method"\s*:\s*"eth_submitHashrate"', re.I),
    re.compile(r'stratum\+tcp', re.I),
    re.compile(r'"method"\s*:\s*"login".*"agent"\s*:\s*"xmrig', re.I),
]

# ── Log4Shell / Log4j payloads ─────────────────────────────────────────────────
LOG4SHELL_PATTERNS: list[re.Pattern] = [
    re.compile(r'\$\{jndi:', re.I),
    re.compile(r'\$\{[lL][oO][wW][eE][rR]:', re.I),    # ${lower:j}${lower:n}...
    re.compile(r'\$\{[uU][pP][pP][eE][rR]:', re.I),
    re.compile(r'jndi:ldap://', re.I),
    re.compile(r'jndi:rmi://', re.I),
    re.compile(r'jndi:dns://', re.I),
    re.compile(r'jndi:corba://', re.I),
    re.compile(r'%24%7bjndi:', re.I),          # URL-encoded
    re.compile(r'%7b%24%7bjndi', re.I),
]

# ── SQL Injection patterns ─────────────────────────────────────────────────────
SQLI_PATTERNS: list[re.Pattern] = [
    re.compile(r"(\bUNION\b.*\bSELECT\b|\bSELECT\b.*\bFROM\b)", re.I),
    re.compile(r"(';?\s*DROP\s+TABLE|';?\s*DELETE\s+FROM)", re.I),
    re.compile(r"(\bOR\b\s+[\w'\"]+\s*=\s*[\w'\"]+|'\s*OR\s*'1'\s*=\s*'1)", re.I),
    re.compile(r"(SLEEP\(\d+\)|BENCHMARK\(\d+)", re.I),
    re.compile(r"(LOAD_FILE\(|INTO\s+OUTFILE)", re.I),
    re.compile(r"(EXEC\s*\(|EXECUTE\s*\(|xp_cmdshell)", re.I),
    re.compile(r"(%27|%3B|%2D%2D|%23)", re.I),             # URL-encoded SQL chars
]

# ── XSS patterns ──────────────────────────────────────────────────────────────
XSS_PATTERNS: list[re.Pattern] = [
    re.compile(r"<script[^>]*>", re.I),
    re.compile(r"javascript\s*:", re.I),
    re.compile(r"on(load|error|mouseover|click|submit)\s*=", re.I),
    re.compile(r"<iframe[^>]+src", re.I),
    re.compile(r"document\.(cookie|location|write)", re.I),
    re.compile(r"eval\s*\(", re.I),
    re.compile(r"%3cscript|%3e|%253c", re.I),   # encoded
]

# ── Reverse shell / command injection ─────────────────────────────────────────
REVSHELL_PATTERNS: list[re.Pattern] = [
    re.compile(r"bash\s+-i\s+>&\s*/dev/tcp/", re.I),
    re.compile(r"nc\s+-e\s+/bin/(sh|bash)", re.I),
    re.compile(r"python\s+-c\s+'import\s+socket,subprocess", re.I),
    re.compile(r"/bin/sh\s+-i", re.I),
    re.compile(r"cmd\.exe\s+/c", re.I),
    re.compile(r"powershell\s+-[eE][nN][cC]", re.I),   # encoded PS
    re.compile(r"IEX\s*\(New-Object\s+Net\.WebClient\)\.Download", re.I),
    re.compile(r"Invoke-Expression|Invoke-WebRequest", re.I),
]


class ThreatIntelEngine:
    """
    Stateless threat intelligence lookup engine.
    All data is embedded — no external API calls.
    """

    def check_ip(self, ip: str) -> ThreatMatch:
        if not ip:
            return ThreatMatch()

        # Direct hit
        if ip in MALICIOUS_IPS:
            info = MALICIOUS_IPS[ip]
            return ThreatMatch(
                matched=True,
                confidence=info["confidence"],
                category=info["category"],
                tags=info.get("tags", []),
                source="embedded_ioc_db",
                description=f"IP {ip} matches known {info['category']} infrastructure",
            )

        # CIDR lookup
        try:
            addr = ipaddress.IPv4Address(ip)
            for net, info in MALICIOUS_CIDRS:
                if addr in net:
                    return ThreatMatch(
                        matched=True,
                        confidence=info["confidence"],
                        category=info["category"],
                        tags=info.get("tags", []),
                        source="embedded_cidr_db",
                        description=f"IP {ip} belongs to known {info['category']} network {net}",
                    )
        except Exception:
            pass

        return ThreatMatch()

    def check_domain(self, domain: str) -> ThreatMatch:
        if not domain:
            return ThreatMatch()
        domain = domain.rstrip(".").lower()

        # Direct hit
        if domain in MALICIOUS_DOMAINS:
            info = MALICIOUS_DOMAINS[domain]
            return ThreatMatch(
                matched=True,
                confidence=info["confidence"],
                category=info["category"],
                tags=info.get("tags", []),
                source="embedded_domain_db",
                description=f"Domain {domain} is a known {info['category']} indicator",
            )

        # Suffix match (subdomains of known bad)
        for known, info in MALICIOUS_DOMAINS.items():
            if domain.endswith("." + known):
                return ThreatMatch(
                    matched=True,
                    confidence=info["confidence"] * 0.85,
                    category=info["category"],
                    tags=info.get("tags", []) + ["subdomain"],
                    source="embedded_domain_db",
                    description=f"Domain {domain} is a subdomain of known bad domain {known}",
                )

        # Pattern match
        for pattern, info in SUSPICIOUS_DOMAIN_PATTERNS:
            if pattern.search(domain):
                return ThreatMatch(
                    matched=True,
                    confidence=info["confidence"],
                    category=info["category"],
                    tags=info.get("tags", []) + ["pattern_match"],
                    source="embedded_pattern_db",
                    description=f"Domain {domain} matches suspicious pattern: {info['category']}",
                )

        return ThreatMatch()

    def check_hash(self, file_hash: str) -> ThreatMatch:
        if not file_hash:
            return ThreatMatch()
        h = file_hash.lower().strip()
        if h in MALICIOUS_HASHES:
            info = MALICIOUS_HASHES[h]
            return ThreatMatch(
                matched=True,
                confidence=info["confidence"],
                category=info["category"],
                tags=info.get("tags", []),
                source="embedded_hash_db",
                description=f"File hash {h[:16]}... matches known malware",
            )
        return ThreatMatch()

    def check_ja3(self, ja3_hash: str) -> ThreatMatch:
        if not ja3_hash:
            return ThreatMatch()
        h = ja3_hash.lower().strip()
        if h in MALICIOUS_JA3:
            info = MALICIOUS_JA3[h]
            return ThreatMatch(
                matched=True,
                confidence=info["confidence"],
                category=info["category"],
                tags=info.get("tags", []),
                source="embedded_ja3_db",
                description=f"TLS JA3 fingerprint {h[:16]}... matches known {info.get('tags', ['malware'])[0]}",
            )
        return ThreatMatch()

    def check_useragent(self, ua: str) -> ThreatMatch:
        if not ua:
            return ThreatMatch()
        for pattern, info in MALICIOUS_USER_AGENTS:
            if pattern.search(ua):
                return ThreatMatch(
                    matched=True,
                    confidence=info["confidence"],
                    category=info["category"],
                    tags=info.get("tags", []) + ["user_agent"],
                    source="embedded_ua_db",
                    description=f"User-Agent matches {info['category']} signature",
                )
        return ThreatMatch()

    def check_payload(self, payload: str) -> List[ThreatMatch]:
        """Scan raw payload string for exploit patterns."""
        matches = []
        if not payload:
            return matches

        for pattern in LOG4SHELL_PATTERNS:
            if pattern.search(payload):
                matches.append(ThreatMatch(
                    matched=True, confidence=0.95,
                    category="exploit_attempt",
                    tags=["log4shell", "log4j", "jndi"],
                    source="payload_pattern",
                    reference="CVE-2021-44228",
                    description="Log4Shell JNDI injection payload detected",
                ))
                break

        for pattern in SQLI_PATTERNS:
            if pattern.search(payload):
                matches.append(ThreatMatch(
                    matched=True, confidence=0.85,
                    category="sql_injection",
                    tags=["sqli", "web_attack"],
                    source="payload_pattern",
                    reference="OWASP-A03",
                    description="SQL injection pattern detected in payload",
                ))
                break

        for pattern in XSS_PATTERNS:
            if pattern.search(payload):
                matches.append(ThreatMatch(
                    matched=True, confidence=0.80,
                    category="xss",
                    tags=["xss", "web_attack"],
                    source="payload_pattern",
                    reference="OWASP-A07",
                    description="Cross-site scripting payload detected",
                ))
                break

        for pattern in REVSHELL_PATTERNS:
            if pattern.search(payload):
                matches.append(ThreatMatch(
                    matched=True, confidence=0.95,
                    category="reverse_shell",
                    tags=["revshell", "command_injection", "rce"],
                    source="payload_pattern",
                    description="Reverse shell command pattern detected",
                ))
                break

        for pattern in MINING_KEYWORDS:
            if pattern.search(payload):
                matches.append(ThreatMatch(
                    matched=True, confidence=0.97,
                    category="crypto_mining",
                    tags=["stratum", "mining_protocol"],
                    source="payload_pattern",
                    description="Cryptocurrency mining protocol detected in payload",
                ))
                break

        return matches

    def check_port(self, port: int) -> Optional[ThreatMatch]:
        if port in MINING_PORTS:
            return ThreatMatch(
                matched=True, confidence=0.75,
                category="crypto_mining",
                tags=["mining_port", f"port_{port}"],
                source="port_heuristic",
                description=f"Port {port} is associated with cryptocurrency mining (Stratum protocol)",
            )
        return None

    def check_flow(self, flow: dict) -> List[ThreatMatch]:
        """Run all applicable checks against a flow dict. Returns all matches."""
        results: List[ThreatMatch] = []

        dst_ip = flow.get("dst_ip", "")
        src_ip = flow.get("src_ip", "")
        app_data = flow.get("app_data") or {}

        # IP checks
        for ip in (dst_ip, src_ip):
            m = self.check_ip(ip)
            if m.matched:
                m.description = f"[{'dst' if ip == dst_ip else 'src'}] {m.description}"
                results.append(m)

        # Domain checks
        for domain_field in ("tls_sni", "tls", "http_host", "dns_query"):
            domain = app_data.get(domain_field, "")
            if domain:
                m = self.check_domain(domain)
                if m.matched:
                    results.append(m)

        # JA3 check
        ja3 = app_data.get("ja3", "")
        if ja3:
            m = self.check_ja3(ja3)
            if m.matched:
                results.append(m)

        # User-Agent check
        ua = app_data.get("user_agent", "") or app_data.get("http_ua", "")
        if ua:
            m = self.check_useragent(ua)
            if m.matched:
                results.append(m)

        # File hash checks
        for hash_field in ("md5", "sha256", "sha1"):
            fhash = app_data.get(hash_field, "")
            if fhash:
                m = self.check_hash(fhash)
                if m.matched:
                    results.append(m)

        # Port check
        dst_port = flow.get("dst_port") or 0
        pm = self.check_port(dst_port)
        if pm:
            results.append(pm)

        # Payload checks
        payload = app_data.get("payload", "") or app_data.get("http_body", "") or ""
        if payload:
            results.extend(self.check_payload(str(payload)[:4096]))

        return results


# Module singleton
_engine: Optional[ThreatIntelEngine] = None


def get_threat_intel() -> ThreatIntelEngine:
    global _engine
    if _engine is None:
        _engine = ThreatIntelEngine()
    return _engine
