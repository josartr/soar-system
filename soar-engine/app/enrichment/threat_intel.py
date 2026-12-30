import hashlib
import ipaddress
import logging
from typing import Optional

import httpx

from app.config import settings
from app.schemas import ThreatIntelReport

logger = logging.getLogger(__name__)

# Deterministic Threat Intelligence Mock Dataset for zero-config portfolio demos
MOCK_IP_INTEL: dict[str, dict] = {
    "185.220.101.45": {
        "abuseipdb_confidence": 98,
        "abuseipdb_reports": 1420,
        "country_code": "DE",
        "isp": "Tor Exit Node / Zwiebelfreunde e.V.",
        "is_tor": True,
        "virustotal_malicious": 18,
        "virustotal_score": 88,
        "categories": ["SSH Brute Force", "Tor Exit Node", "Port Scan"],
    },
    "45.155.205.233": {
        "abuseipdb_confidence": 94,
        "abuseipdb_reports": 890,
        "country_code": "RU",
        "isp": "HostBaza Bulletproof Hosting",
        "is_tor": False,
        "virustotal_malicious": 14,
        "virustotal_score": 82,
        "categories": ["Brute Force", "Web App Attack", "Exploited Host"],
    },
    "194.26.135.10": {
        "abuseipdb_confidence": 87,
        "abuseipdb_reports": 512,
        "country_code": "NL",
        "isp": "Stark Industries Solutions",
        "is_tor": False,
        "virustotal_malicious": 11,
        "virustotal_score": 76,
        "categories": ["C2 Server", "Malware Distribution"],
    },
    "91.240.118.172": {
        "abuseipdb_confidence": 55,
        "abuseipdb_reports": 74,
        "country_code": "BG",
        "isp": "NetBreeze Cloud VPS",
        "is_tor": False,
        "virustotal_malicious": 4,
        "virustotal_score": 45,
        "categories": ["Port Scan", "Reconnaissance"],
    },
    "103.21.244.15": {
        "abuseipdb_confidence": 42,
        "abuseipdb_reports": 19,
        "country_code": "SG",
        "isp": "APAC Cloud Research",
        "is_tor": False,
        "virustotal_malicious": 2,
        "virustotal_score": 30,
        "categories": ["Web Crawler", "Port Scan"],
    },
    "8.8.8.8": {
        "abuseipdb_confidence": 0,
        "abuseipdb_reports": 0,
        "country_code": "US",
        "isp": "Google LLC",
        "is_tor": False,
        "virustotal_malicious": 0,
        "virustotal_score": 0,
        "categories": ["Public DNS"],
    },
}

MOCK_HASH_INTEL: dict[str, dict] = {
    # EICAR test file SHA-256
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": {
        "verdict": "MALICIOUS (EICAR-Test-Signature)",
        "vt_malicious": 64,
        "vt_score": 96,
    },
    # WannaCry sample hash
    "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa": {
        "verdict": "MALICIOUS (Ransomware.WannaCry)",
        "vt_malicious": 68,
        "vt_score": 99,
    },
    # Suspicious / PUA sample
    "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90": {
        "verdict": "SUSPICIOUS (PUA.PortScanner)",
        "vt_malicious": 9,
        "vt_score": 48,
    },
}


class ThreatIntelService:
    """Enriches IPs and file hashes using AbuseIPDB & VirusTotal (or deterministic local mock)."""

    def __init__(self, mode: Optional[str] = None) -> None:
        self.mode = (mode or settings.threat_intel_mode).lower()

    async def enrich(self, ip_address: str, file_hash: Optional[str] = None) -> ThreatIntelReport:
        if self.mode == "mock":
            return self._mock_enrich(ip_address, file_hash)

        if self.mode in ("live", "hybrid"):
            try:
                return await self._live_enrich(ip_address, file_hash)
            except Exception as exc:
                logger.warning("Live Threat Intel lookup failed (%s); mode=%s", exc, self.mode)
                if self.mode == "hybrid":
                    report = self._mock_enrich(ip_address, file_hash)
                    report.mode = "hybrid-fallback-mock"
                    return report
                raise

        return self._mock_enrich(ip_address, file_hash)

    def _mock_enrich(self, ip_address: str, file_hash: Optional[str]) -> ThreatIntelReport:
        # Check RFC1918 / loopback private IPs -> low risk by default
        is_private = False
        try:
            ip_obj = ipaddress.ip_address(ip_address)
            is_private = ip_obj.is_private or ip_obj.is_loopback
        except ValueError:
            pass

        if ip_address in MOCK_IP_INTEL:
            data = MOCK_IP_INTEL[ip_address]
            report = ThreatIntelReport(
                mode="mock",
                ip_address=ip_address,
                abuseipdb_confidence=data["abuseipdb_confidence"],
                abuseipdb_reports=data["abuseipdb_reports"],
                country_code=data["country_code"],
                isp=data["isp"],
                is_tor=data["is_tor"],
                virustotal_malicious=data["virustotal_malicious"],
                virustotal_score=data["virustotal_score"],
                categories=list(data["categories"]),
            )
        elif is_private:
            report = ThreatIntelReport(
                mode="mock",
                ip_address=ip_address,
                abuseipdb_confidence=5,
                abuseipdb_reports=0,
                country_code="LOCAL",
                isp="Internal RFC1918 Corporate Network",
                is_tor=False,
                virustotal_malicious=0,
                virustotal_score=0,
                categories=["Internal Network"],
            )
        else:
            # Deterministic synthetic score for arbitrary public IPs so tests/demos are reproducible
            digest = int(hashlib.sha256(ip_address.encode()).hexdigest()[:4], 16)
            abuse_score = digest % 95
            vt_mal = max(0, (abuse_score // 8) - 1)
            report = ThreatIntelReport(
                mode="mock",
                ip_address=ip_address,
                abuseipdb_confidence=abuse_score,
                abuseipdb_reports=abuse_score * 3,
                country_code="US",
                isp="Synthetic External ASN",
                is_tor=abuse_score > 85,
                virustotal_malicious=vt_mal,
                virustotal_score=min(100, vt_mal * 6),
                categories=["Suspicious Activity"] if abuse_score >= 40 else ["Unclassified"],
            )

        if file_hash:
            h_lower = file_hash.strip().lower()
            if h_lower in MOCK_HASH_INTEL:
                h_data = MOCK_HASH_INTEL[h_lower]
                report.file_hash_verdict = h_data["verdict"]
                report.virustotal_malicious = max(report.virustotal_malicious, h_data["vt_malicious"])
                report.virustotal_score = max(report.virustotal_score, h_data["vt_score"])
            else:
                report.file_hash_verdict = "CLEAN (0 detections in mock DB)"

        return report

    async def _live_enrich(self, ip_address: str, file_hash: Optional[str]) -> ThreatIntelReport:
        abuse_confidence = 0
        abuse_reports = 0
        country_code = "UNKNOWN"
        isp = "Unknown ISP"
        is_tor = False
        vt_malicious = 0
        vt_total = 70
        vt_score = 0
        file_verdict = None
        categories: list[str] = []

        ipaddress.ip_address(ip_address)
        safe_hash: Optional[str] = None
        if file_hash:
            candidate = file_hash.strip().lower()
            if not all(c in "0123456789abcdef" for c in candidate) or not (32 <= len(candidate) <= 128):
                raise ValueError("Invalid hexadecimal file_hash for Threat Intel lookup")
            safe_hash = candidate

        async with httpx.AsyncClient(timeout=8.0) as client:
            if settings.abuseipdb_api_key:
                resp = await client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    headers={
                        "Key": settings.abuseipdb_api_key,
                        "Accept": "application/json",
                    },
                    params={"ipAddress": ip_address, "maxAgeInDays": 90},
                )
                resp.raise_for_status()
                d = resp.json().get("data", {})
                abuse_confidence = int(d.get("abuseConfidenceScore", 0))
                abuse_reports = int(d.get("totalReports", 0))
                country_code = d.get("countryCode") or "UNKNOWN"
                isp = d.get("isp") or "Unknown ISP"
                is_tor = bool(d.get("isTor", False))
                if is_tor:
                    categories.append("Tor Exit Node")

            if settings.virustotal_api_key:
                target_url = (
                    f"https://www.virustotal.com/api/v3/files/{safe_hash}"
                    if safe_hash
                    else f"https://www.virustotal.com/api/v3/ip_addresses/{ip_address}"
                )
                vt_resp = await client.get(
                    target_url,
                    headers={"x-apikey": settings.virustotal_api_key},
                )
                if vt_resp.status_code == 200:
                    stats = (
                        vt_resp.json()
                        .get("data", {})
                        .get("attributes", {})
                        .get("last_analysis_stats", {})
                    )
                    vt_malicious = int(stats.get("malicious", 0)) + int(stats.get("suspicious", 0))
                    vt_total = max(1, sum(int(v) for v in stats.values()))
                    vt_score = min(100, int((vt_malicious / max(1, vt_total)) * 250))
                    if file_hash:
                        file_verdict = (
                            f"MALICIOUS ({vt_malicious}/{vt_total} engines)"
                            if vt_malicious >= 5
                            else f"CLEAN ({vt_malicious}/{vt_total} engines)"
                        )

        return ThreatIntelReport(
            mode="live",
            ip_address=ip_address,
            abuseipdb_confidence=abuse_confidence,
            abuseipdb_reports=abuse_reports,
            country_code=country_code,
            isp=isp,
            is_tor=is_tor,
            virustotal_malicious=vt_malicious,
            virustotal_total=vt_total,
            virustotal_score=vt_score,
            file_hash_verdict=file_verdict,
            categories=categories,
        )
