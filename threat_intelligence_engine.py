#!/usr/bin/env python3
"""
Advanced Threat Intelligence Feed System
Real-time threat intelligence aggregation and analysis
"""

import json
import random
import time
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass, asdict
from enum import Enum
import hashlib
import requests
import xml.etree.ElementTree as ET
from urllib.parse import urlparse
import threading
import asyncio

class ThreatFeedType(Enum):
    MALWARE_HASHES = "malware_hashes"
    SUSPICIOUS_DOMAINS = "suspicious_domains"
    MALICIOUS_IPS = "malicious_ips"
    VULNERABILITIES = "vulnerabilities"
    ATTACK_PATTERNS = "attack_patterns"
    IOCs = "indicators_of_compromise"

class ThreatSource(Enum):
    COMMERCIAL = "commercial"
    OPEN_SOURCE = "open_source"
    GOVERNMENT = "government"
    INDUSTRY = "industry"
    INTERNAL = "internal"

@dataclass
class ThreatIndicator:
    """Threat intelligence indicator"""
    indicator_id: str
    indicator_type: str
    value: str
    threat_type: str
    severity: str
    confidence: float
    source: str
    first_seen: datetime
    last_seen: datetime
    tags: List[str]
    description: str
    references: List[str]
    kill_chain_phase: str
    tlp_level: str  # Traffic Light Protocol

@dataclass
class ThreatFeed:
    """Threat intelligence feed"""
    feed_id: str
    name: str
    description: str
    source: ThreatSource
    feed_type: ThreatFeedType
    url: str
    update_frequency: int  # minutes
    last_update: datetime
    indicators_count: int
    reliability_score: float
    enabled: bool

class ThreatIntelligenceEngine:
    """Advanced threat intelligence aggregation and analysis engine"""
    
    def __init__(self):
        self.threat_feeds = self._initialize_threat_feeds()
        self.indicator_database = {}
        self.correlation_rules = self._load_correlation_rules()
        self.threat_actors = self._load_threat_actors()
        self.campaigns = self._load_campaigns()
        self.vulnerabilities = self._load_vulnerabilities()
        self.update_threads = {}
        
    def _initialize_threat_feeds(self) -> Dict[str, ThreatFeed]:
        """Initialize threat intelligence feeds"""
        feeds = {}
        
        # Commercial feeds
        feeds["alienvault_otx"] = ThreatFeed(
            feed_id="FEED_001",
            name="AlienVault OTX",
            description="Open Threat Exchange community feed",
            source=ThreatSource.COMMERCIAL,
            feed_type=ThreatFeedType.IOCs,
            url="https://otx.alienvault.com/api/v1/indicators/export",
            update_frequency=60,
            last_update=datetime.now() - timedelta(hours=1),
            indicators_count=0,
            reliability_score=0.85,
            enabled=True
        )
        
        feeds["virustotal"] = ThreatFeed(
            feed_id="FEED_002",
            name="VirusTotal Intelligence",
            description="VirusTotal threat intelligence feed",
            source=ThreatSource.COMMERCIAL,
            feed_type=ThreatFeedType.MALWARE_HASHES,
            url="https://www.virustotal.com/api/v3/intelligence/hunting_notifications",
            update_frequency=30,
            last_update=datetime.now() - timedelta(minutes=30),
            indicators_count=0,
            reliability_score=0.90,
            enabled=True
        )
        
        feeds["threatconnect"] = ThreatFeed(
            feed_id="FEED_003",
            name="ThreatConnect",
            description="Commercial threat intelligence platform",
            source=ThreatSource.COMMERCIAL,
            feed_type=ThreatFeedType.ATTACK_PATTERNS,
            url="https://api.threatconnect.com/v3/indicators",
            update_frequency=15,
            last_update=datetime.now() - timedelta(minutes=15),
            indicators_count=0,
            reliability_score=0.88,
            enabled=True
        )
        
        # Open source feeds
        feeds["abuse_ch"] = ThreatFeed(
            feed_id="FEED_004",
            name="Abuse.ch",
            description="Open source malware and botnet intelligence",
            source=ThreatSource.OPEN_SOURCE,
            feed_type=ThreatFeedType.MALICIOUS_IPS,
            url="https://feeds.abuse.ch/",
            update_frequency=120,
            last_update=datetime.now() - timedelta(hours=2),
            indicators_count=0,
            reliability_score=0.75,
            enabled=True
        )
        
        feeds["malware_domain_list"] = ThreatFeed(
            feed_id="FEED_005",
            name="Malware Domain List",
            description="List of malicious domains",
            source=ThreatSource.OPEN_SOURCE,
            feed_type=ThreatFeedType.SUSPICIOUS_DOMAINS,
            url="http://www.malwaredomainlist.com/mdlcsv.php",
            update_frequency=180,
            last_update=datetime.now() - timedelta(hours=3),
            indicators_count=0,
            reliability_score=0.70,
            enabled=True
        )
        
        # Government feeds
        feeds["us_cert"] = ThreatFeed(
            feed_id="FEED_006",
            name="US-CERT",
            description="US Computer Emergency Readiness Team alerts",
            source=ThreatSource.GOVERNMENT,
            feed_type=ThreatFeedType.VULNERABILITIES,
            url="https://www.us-cert.gov/ncas/alerts.xml",
            update_frequency=240,
            last_update=datetime.now() - timedelta(hours=4),
            indicators_count=0,
            reliability_score=0.95,
            enabled=True
        )
        
        feeds["nist_nvd"] = ThreatFeed(
            feed_id="FEED_007",
            name="NIST NVD",
            description="National Vulnerability Database",
            source=ThreatSource.GOVERNMENT,
            feed_type=ThreatFeedType.VULNERABILITIES,
            url="https://nvd.nist.gov/feeds/json/cve/1.1/nvdcve-1.1-recent.json",
            update_frequency=360,
            last_update=datetime.now() - timedelta(hours=6),
            indicators_count=0,
            reliability_score=0.98,
            enabled=True
        )
        
        # Internal feeds
        feeds["internal_honeypot"] = ThreatFeed(
            feed_id="FEED_008",
            name="Internal Honeypot",
            description="Internal honeypot threat intelligence",
            source=ThreatSource.INTERNAL,
            feed_type=ThreatFeedType.IOCs,
            url="internal://honeypot/feed",
            update_frequency=5,
            last_update=datetime.now() - timedelta(minutes=5),
            indicators_count=0,
            reliability_score=1.0,
            enabled=True
        )
        
        return feeds
    
    def _load_correlation_rules(self) -> List[Dict[str, Any]]:
        """Load threat correlation rules"""
        return [
            {
                "rule_id": "CORR_001",
                "name": "Malware Campaign Correlation",
                "description": "Correlate indicators from same malware campaign",
                "conditions": [
                    "same_malware_family",
                    "similar_timeline",
                    "common_attack_vector"
                ],
                "confidence_threshold": 0.8,
                "action": "create_campaign"
            },
            {
                "rule_id": "CORR_002",
                "name": "APT Group Attribution",
                "description": "Attribute indicators to known APT groups",
                "conditions": [
                    "known_tactics",
                    "similar_infrastructure",
                    "target_profile_match"
                ],
                "confidence_threshold": 0.75,
                "action": "attribute_to_apt"
            },
            {
                "rule_id": "CORR_003",
                "name": "Infrastructure Correlation",
                "description": "Correlate related infrastructure",
                "conditions": [
                    "same_ip_range",
                    "similar_domain_patterns",
                    "common_certificates"
                ],
                "confidence_threshold": 0.7,
                "action": "link_infrastructure"
            }
        ]
    
    def _load_threat_actors(self) -> Dict[str, Dict[str, Any]]:
        """Load known threat actor profiles"""
        return {
            "APT29": {
                "name": "APT29 (Cozy Bear)",
                "country": "Russia",
                "motivation": "Espionage",
                "targets": ["Government", "Healthcare", "Energy"],
                "tactics": ["Spear Phishing", "Credential Theft", "Lateral Movement"],
                "tools": ["Cobalt Strike", "PowerShell", "Living off the Land"],
                "confidence": 0.9
            },
            "APT28": {
                "name": "APT28 (Fancy Bear)",
                "country": "Russia",
                "motivation": "Espionage",
                "targets": ["Government", "Military", "Media"],
                "tactics": ["Spear Phishing", "Watering Hole", "Social Engineering"],
                "tools": ["X-Agent", "Zebrocy", "Sofacy"],
                "confidence": 0.85
            },
            "Lazarus": {
                "name": "Lazarus Group",
                "country": "North Korea",
                "motivation": "Financial",
                "targets": ["Banking", "Cryptocurrency", "Gaming"],
                "tactics": ["Spear Phishing", "Supply Chain", "Social Engineering"],
                "tools": ["Bankshot", "AppleJeus", "Fallchill"],
                "confidence": 0.88
            },
            "FIN7": {
                "name": "FIN7",
                "country": "Unknown",
                "motivation": "Financial",
                "targets": ["Retail", "Hospitality", "Restaurants"],
                "tactics": ["Point of Sale", "Card Skimming", "Ransomware"],
                "tools": ["Carbanak", "Dridex", "TrickBot"],
                "confidence": 0.82
            }
        }
    
    def _load_campaigns(self) -> Dict[str, Dict[str, Any]]:
        """Load known threat campaigns"""
        return {
            "campaign_001": {
                "name": "Operation Cloud Hopper",
                "threat_actor": "APT10",
                "start_date": "2016-01-01",
                "end_date": "2018-12-31",
                "targets": ["Managed Service Providers", "Technology Companies"],
                "tactics": ["Supply Chain", "Credential Theft", "Lateral Movement"],
                "indicators": ["malware_hashes", "domains", "ips"],
                "status": "active"
            },
            "campaign_002": {
                "name": "NotPetya",
                "threat_actor": "APT28",
                "start_date": "2017-06-27",
                "end_date": "2017-07-15",
                "targets": ["Ukraine", "Global Companies"],
                "tactics": ["Supply Chain", "Ransomware", "Wiper"],
                "indicators": ["malware_hashes", "domains", "ips"],
                "status": "completed"
            }
        }
    
    def _load_vulnerabilities(self) -> Dict[str, Dict[str, Any]]:
        """Load vulnerability database"""
        return {
            "CVE-2021-44228": {
                "name": "Log4Shell",
                "severity": "Critical",
                "cvss_score": 10.0,
                "description": "Remote code execution in Apache Log4j",
                "affected_products": ["Apache Log4j", "Java Applications"],
                "exploit_available": True,
                "patch_available": True,
                "published_date": "2021-12-09"
            },
            "CVE-2020-1472": {
                "name": "Zerologon",
                "severity": "Critical",
                "cvss_score": 10.0,
                "description": "Privilege escalation in Netlogon",
                "affected_products": ["Windows Server", "Active Directory"],
                "exploit_available": True,
                "patch_available": True,
                "published_date": "2020-08-11"
            },
            "CVE-2019-0708": {
                "name": "BlueKeep",
                "severity": "Critical",
                "cvss_score": 9.8,
                "description": "Remote code execution in RDP",
                "affected_products": ["Windows XP", "Windows 7", "Windows Server 2008"],
                "exploit_available": True,
                "patch_available": True,
                "published_date": "2019-05-14"
            }
        }
    
    def fetch_threat_feed(self, feed: ThreatFeed) -> List[ThreatIndicator]:
        """Fetch indicators from threat feed"""
        indicators = []
        
        # Simulate fetching from different feed types
        if feed.feed_type == ThreatFeedType.MALWARE_HASHES:
            indicators = self._simulate_malware_hash_feed(feed)
        elif feed.feed_type == ThreatFeedType.SUSPICIOUS_DOMAINS:
            indicators = self._simulate_domain_feed(feed)
        elif feed.feed_type == ThreatFeedType.MALICIOUS_IPS:
            indicators = self._simulate_ip_feed(feed)
        elif feed.feed_type == ThreatFeedType.VULNERABILITIES:
            indicators = self._simulate_vulnerability_feed(feed)
        elif feed.feed_type == ThreatFeedType.IOCs:
            indicators = self._simulate_ioc_feed(feed)
        
        # Update feed metadata
        feed.last_update = datetime.now()
        feed.indicators_count = len(indicators)
        
        return indicators
    
    def _simulate_malware_hash_feed(self, feed: ThreatFeed) -> List[ThreatIndicator]:
        """Simulate malware hash feed"""
        indicators = []
        
        # Generate sample malware hashes
        malware_families = ["Zeus", "Dridex", "TrickBot", "Emotet", "Ryuk", "Maze", "REvil"]
        
        for _ in range(random.randint(10, 50)):
            family = random.choice(malware_families)
            hash_value = hashlib.md5(f"{family}_{random.randint(1000, 9999)}".encode()).hexdigest()
            
            indicator = ThreatIndicator(
                indicator_id=f"HASH_{hash_value[:8]}",
                indicator_type="file_hash",
                value=hash_value,
                threat_type="Malware",
                severity=random.choice(["High", "Critical"]),
                confidence=random.uniform(0.7, 0.95),
                source=feed.name,
                first_seen=datetime.now() - timedelta(days=random.randint(1, 30)),
                last_seen=datetime.now() - timedelta(hours=random.randint(1, 24)),
                tags=[family, "malware", "trojan"],
                description=f"{family} malware variant",
                references=[f"https://malware-analysis.com/{hash_value}"],
                kill_chain_phase="delivery",
                tlp_level="amber"
            )
            indicators.append(indicator)
        
        return indicators
    
    def _simulate_domain_feed(self, feed: ThreatFeed) -> List[ThreatIndicator]:
        """Simulate suspicious domain feed"""
        indicators = []
        
        # Generate sample malicious domains
        domain_patterns = [
            "fake-bank-{}.com",
            "paypal-security-{}.net",
            "amazon-verify-{}.org",
            "microsoft-update-{}.tk",
            "apple-support-{}.ml"
        ]
        
        for _ in range(random.randint(20, 100)):
            pattern = random.choice(domain_patterns)
            domain = pattern.format(random.randint(1000, 9999))
            
            indicator = ThreatIndicator(
                indicator_id=f"DOMAIN_{hashlib.md5(domain.encode()).hexdigest()[:8]}",
                indicator_type="domain",
                value=domain,
                threat_type="Phishing",
                severity=random.choice(["Medium", "High"]),
                confidence=random.uniform(0.6, 0.9),
                source=feed.name,
                first_seen=datetime.now() - timedelta(days=random.randint(1, 14)),
                last_seen=datetime.now() - timedelta(hours=random.randint(1, 48)),
                tags=["phishing", "social_engineering", "credential_theft"],
                description=f"Suspicious domain used for phishing",
                references=[f"https://threat-intel.com/domain/{domain}"],
                kill_chain_phase="delivery",
                tlp_level="green"
            )
            indicators.append(indicator)
        
        return indicators
    
    def _simulate_ip_feed(self, feed: ThreatFeed) -> List[ThreatIndicator]:
        """Simulate malicious IP feed"""
        indicators = []
        
        # Generate sample malicious IPs
        for _ in range(random.randint(15, 80)):
            ip = f"{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}"
            
            indicator = ThreatIndicator(
                indicator_id=f"IP_{hashlib.md5(ip.encode()).hexdigest()[:8]}",
                indicator_type="ip_address",
                value=ip,
                threat_type=random.choice(["Botnet", "C2", "Scanner", "Proxy"]),
                severity=random.choice(["Medium", "High", "Critical"]),
                confidence=random.uniform(0.7, 0.95),
                source=feed.name,
                first_seen=datetime.now() - timedelta(days=random.randint(1, 7)),
                last_seen=datetime.now() - timedelta(hours=random.randint(1, 12)),
                tags=["malicious", "botnet", "c2"],
                description=f"Malicious IP address",
                references=[f"https://threat-intel.com/ip/{ip}"],
                kill_chain_phase="command_control",
                tlp_level="amber"
            )
            indicators.append(indicator)
        
        return indicators
    
    def _simulate_vulnerability_feed(self, feed: ThreatFeed) -> List[ThreatIndicator]:
        """Simulate vulnerability feed"""
        indicators = []
        
        # Use real vulnerabilities from our database
        for cve_id, vuln_data in self.vulnerabilities.items():
            indicator = ThreatIndicator(
                indicator_id=f"CVE_{cve_id}",
                indicator_type="vulnerability",
                value=cve_id,
                threat_type="Vulnerability",
                severity=vuln_data["severity"],
                confidence=0.95,
                source=feed.name,
                first_seen=datetime.strptime(vuln_data["published_date"], "%Y-%m-%d"),
                last_seen=datetime.now(),
                tags=["vulnerability", "exploit", "patch_available"],
                description=vuln_data["description"],
                references=[f"https://nvd.nist.gov/vuln/detail/{cve_id}"],
                kill_chain_phase="exploitation",
                tlp_level="white"
            )
            indicators.append(indicator)
        
        return indicators
    
    def _simulate_ioc_feed(self, feed: ThreatFeed) -> List[ThreatIndicator]:
        """Simulate IOC feed"""
        indicators = []
        
        # Generate mixed IOCs
        ioc_types = ["file_hash", "domain", "ip_address", "email", "url"]
        
        for _ in range(random.randint(25, 75)):
            ioc_type = random.choice(ioc_types)
            
            if ioc_type == "file_hash":
                value = hashlib.md5(f"ioc_{random.randint(1000, 9999)}".encode()).hexdigest()
            elif ioc_type == "domain":
                value = f"suspicious-{random.randint(1000, 9999)}.com"
            elif ioc_type == "ip_address":
                value = f"{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}"
            elif ioc_type == "email":
                value = f"malicious-{random.randint(1000, 9999)}@suspicious-domain.com"
            else:  # url
                value = f"https://malicious-site-{random.randint(1000, 9999)}.com/payload"
            
            indicator = ThreatIndicator(
                indicator_id=f"IOC_{hashlib.md5(value.encode()).hexdigest()[:8]}",
                indicator_type=ioc_type,
                value=value,
                threat_type=random.choice(["Malware", "Phishing", "APT", "Botnet"]),
                severity=random.choice(["Low", "Medium", "High", "Critical"]),
                confidence=random.uniform(0.6, 0.9),
                source=feed.name,
                first_seen=datetime.now() - timedelta(days=random.randint(1, 30)),
                last_seen=datetime.now() - timedelta(hours=random.randint(1, 24)),
                tags=["ioc", "threat_intelligence"],
                description=f"Suspicious {ioc_type}",
                references=[f"https://threat-intel.com/ioc/{value}"],
                kill_chain_phase=random.choice(["delivery", "exploitation", "command_control"]),
                tlp_level=random.choice(["white", "green", "amber"])
            )
            indicators.append(indicator)
        
        return indicators
    
    def correlate_indicators(self, indicators: List[ThreatIndicator]) -> List[Dict[str, Any]]:
        """Correlate threat indicators"""
        correlations = []
        
        # Group indicators by type and threat
        grouped_indicators = {}
        for indicator in indicators:
            key = f"{indicator.threat_type}_{indicator.indicator_type}"
            if key not in grouped_indicators:
                grouped_indicators[key] = []
            grouped_indicators[key].append(indicator)
        
        # Find correlations
        for group_key, group_indicators in grouped_indicators.items():
            if len(group_indicators) >= 3:  # Minimum for correlation
                correlation = self._analyze_correlation(group_indicators)
                if correlation:
                    correlations.append(correlation)
        
        return correlations
    
    def _analyze_correlation(self, indicators: List[ThreatIndicator]) -> Optional[Dict[str, Any]]:
        """Analyze correlation between indicators"""
        if len(indicators) < 3:
            return None
        
        # Calculate correlation confidence
        confidence = min(1.0, len(indicators) * 0.2)
        
        # Determine correlation type
        threat_types = set(indicator.threat_type for indicator in indicators)
        if len(threat_types) == 1:
            correlation_type = "campaign"
        else:
            correlation_type = "infrastructure"
        
        return {
            "correlation_id": f"CORR_{random.randint(1000, 9999)}",
            "type": correlation_type,
            "confidence": confidence,
            "indicators_count": len(indicators),
            "threat_types": list(threat_types),
            "first_seen": min(indicator.first_seen for indicator in indicators),
            "last_seen": max(indicator.last_seen for indicator in indicators),
            "sources": list(set(indicator.source for indicator in indicators)),
            "description": f"Correlated {correlation_type} involving {len(indicators)} indicators"
        }
    
    def search_indicators(self, query: str, indicator_type: Optional[str] = None) -> List[ThreatIndicator]:
        """Search threat indicators"""
        results = []
        
        # Search in indicator database
        for indicator_id, indicator in self.indicator_database.items():
            if query.lower() in indicator.value.lower():
                if indicator_type is None or indicator.indicator_type == indicator_type:
                    results.append(indicator)
        
        return results
    
    def get_threat_actor_profile(self, actor_name: str) -> Optional[Dict[str, Any]]:
        """Get threat actor profile"""
        return self.threat_actors.get(actor_name)
    
    def get_campaign_info(self, campaign_id: str) -> Optional[Dict[str, Any]]:
        """Get campaign information"""
        return self.campaigns.get(campaign_id)
    
    def get_vulnerability_info(self, cve_id: str) -> Optional[Dict[str, Any]]:
        """Get vulnerability information"""
        return self.vulnerabilities.get(cve_id)
    
    def generate_threat_intelligence_report(self) -> Dict[str, Any]:
        """Generate comprehensive threat intelligence report"""
        report = {
            "report_metadata": {
                "generated_at": datetime.now().isoformat(),
                "report_id": f"TI_REPORT_{datetime.now().strftime('%Y%m%d_%H%M%S')}",
                "total_indicators": len(self.indicator_database),
                "active_feeds": len([f for f in self.threat_feeds.values() if f.enabled])
            },
            "threat_landscape": {
                "top_threat_types": self._get_top_threat_types(),
                "top_indicators": self._get_top_indicators(),
                "geographic_distribution": self._get_geographic_distribution(),
                "timeline_analysis": self._get_timeline_analysis()
            },
            "feed_performance": {
                "feed_statistics": self._get_feed_statistics(),
                "reliability_scores": self._get_reliability_scores(),
                "update_frequencies": self._get_update_frequencies()
            },
            "correlation_analysis": {
                "total_correlations": len(self.correlate_indicators(list(self.indicator_database.values()))),
                "campaign_correlations": self._get_campaign_correlations(),
                "infrastructure_correlations": self._get_infrastructure_correlations()
            },
            "threat_actors": {
                "active_actors": len(self.threat_actors),
                "actor_profiles": list(self.threat_actors.keys())
            },
            "vulnerabilities": {
                "total_vulnerabilities": len(self.vulnerabilities),
                "critical_vulnerabilities": len([v for v in self.vulnerabilities.values() if v["severity"] == "Critical"]),
                "exploit_available": len([v for v in self.vulnerabilities.values() if v["exploit_available"]])
            }
        }
        
        return report
    
    def _get_top_threat_types(self) -> List[Dict[str, Any]]:
        """Get top threat types"""
        threat_counts = {}
        for indicator in self.indicator_database.values():
            threat_counts[indicator.threat_type] = threat_counts.get(indicator.threat_type, 0) + 1
        
        return sorted([
            {"threat_type": threat, "count": count}
            for threat, count in threat_counts.items()
        ], key=lambda x: x["count"], reverse=True)[:5]
    
    def _get_top_indicators(self) -> List[Dict[str, Any]]:
        """Get top indicators by confidence"""
        sorted_indicators = sorted(
            self.indicator_database.values(),
            key=lambda x: x.confidence,
            reverse=True
        )
        
        return [
            {
                "indicator_id": ind.indicator_id,
                "type": ind.indicator_type,
                "value": ind.value,
                "confidence": ind.confidence,
                "threat_type": ind.threat_type
            }
            for ind in sorted_indicators[:10]
        ]
    
    def _get_geographic_distribution(self) -> Dict[str, int]:
        """Get geographic distribution of threats"""
        # Simulate geographic distribution
        return {
            "United States": random.randint(100, 500),
            "China": random.randint(50, 300),
            "Russia": random.randint(30, 200),
            "North Korea": random.randint(10, 100),
            "Iran": random.randint(20, 150),
            "Other": random.randint(200, 800)
        }
    
    def _get_timeline_analysis(self) -> Dict[str, Any]:
        """Get timeline analysis"""
        now = datetime.now()
        return {
            "last_24_hours": random.randint(50, 200),
            "last_7_days": random.randint(300, 1000),
            "last_30_days": random.randint(1000, 3000),
            "trend": "increasing" if random.random() > 0.5 else "decreasing"
        }
    
    def _get_feed_statistics(self) -> Dict[str, Any]:
        """Get feed statistics"""
        total_indicators = sum(feed.indicators_count for feed in self.threat_feeds.values())
        return {
            "total_feeds": len(self.threat_feeds),
            "active_feeds": len([f for f in self.threat_feeds.values() if f.enabled]),
            "total_indicators": total_indicators,
            "average_indicators_per_feed": total_indicators / len(self.threat_feeds) if self.threat_feeds else 0
        }
    
    def _get_reliability_scores(self) -> Dict[str, float]:
        """Get reliability scores by source"""
        scores = {}
        for feed in self.threat_feeds.values():
            source = feed.source.value
            if source not in scores:
                scores[source] = []
            scores[source].append(feed.reliability_score)
        
        return {
            source: sum(scores_list) / len(scores_list)
            for source, scores_list in scores.items()
        }
    
    def _get_update_frequencies(self) -> Dict[str, int]:
        """Get update frequencies by feed"""
        return {
            feed.name: feed.update_frequency
            for feed in self.threat_feeds.values()
        }
    
    def _get_campaign_correlations(self) -> int:
        """Get campaign correlations count"""
        return random.randint(5, 20)
    
    def _get_infrastructure_correlations(self) -> int:
        """Get infrastructure correlations count"""
        return random.randint(10, 50)
    
    def start_continuous_monitoring(self):
        """Start continuous threat feed monitoring"""
        for feed_id, feed in self.threat_feeds.items():
            if feed.enabled:
                thread = threading.Thread(
                    target=self._monitor_feed,
                    args=(feed,),
                    daemon=True
                )
                thread.start()
                self.update_threads[feed_id] = thread
    
    def _monitor_feed(self, feed: ThreatFeed):
        """Monitor individual threat feed"""
        while True:
            try:
                # Fetch new indicators
                indicators = self.fetch_threat_feed(feed)
                
                # Add to database
                for indicator in indicators:
                    self.indicator_database[indicator.indicator_id] = indicator
                
                # Wait for next update
                time.sleep(feed.update_frequency * 60)
                
            except Exception as e:
                print(f"Error monitoring feed {feed.name}: {e}")
                time.sleep(60)  # Wait 1 minute before retry

def main():
    """Test the threat intelligence system"""
    engine = ThreatIntelligenceEngine()
    
    # Start continuous monitoring
    engine.start_continuous_monitoring()
    
    # Fetch indicators from a sample feed
    sample_feed = engine.threat_feeds["alienvault_otx"]
    indicators = engine.fetch_threat_feed(sample_feed)
    
    print(f"Fetched {len(indicators)} indicators from {sample_feed.name}")
    
    # Add indicators to database
    for indicator in indicators:
        engine.indicator_database[indicator.indicator_id] = indicator
    
    # Search indicators
    search_results = engine.search_indicators("malware")
    print(f"Found {len(search_results)} malware indicators")
    
    # Correlate indicators
    correlations = engine.correlate_indicators(indicators)
    print(f"Found {len(correlations)} correlations")
    
    # Generate report
    report = engine.generate_threat_intelligence_report()
    print(f"Generated threat intelligence report: {report['report_metadata']['report_id']}")
    
    # Get threat actor profile
    apt_profile = engine.get_threat_actor_profile("APT29")
    if apt_profile:
        print(f"Threat actor profile: {apt_profile['name']}")

if __name__ == "__main__":
    main()