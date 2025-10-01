#!/usr/bin/env python3
"""
AI-Powered Threat Detection Engine
Advanced machine learning models for real-time threat analysis
"""

import numpy as np
import pandas as pd
import json
import random
import time
from datetime import datetime, timedelta
from typing import Dict, List, Any, Tuple, Optional
import hashlib
import re
from dataclasses import dataclass
from enum import Enum
import asyncio
import threading

class ThreatSeverity(Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"

class AttackType(Enum):
    MALWARE = "Malware"
    PHISHING = "Phishing"
    DDOS = "DDoS"
    INSIDER_THREAT = "Insider Threat"
    RANSOMWARE = "Ransomware"
    DATA_EXFILTRATION = "Data Exfiltration"
    SQL_INJECTION = "SQL Injection"
    XSS = "XSS"
    BRUTE_FORCE = "Brute Force"
    APT = "Advanced Persistent Threat"

@dataclass
class ThreatDetection:
    """Threat detection result"""
    threat_id: str
    timestamp: datetime
    attack_type: AttackType
    severity: ThreatSeverity
    confidence: float
    source_ip: str
    target_ip: str
    description: str
    indicators: List[str]
    recommended_actions: List[str]
    risk_score: float

class MLThreatDetector:
    """Advanced ML-based threat detection system"""
    
    def __init__(self):
        self.model_weights = self._initialize_model_weights()
        self.feature_importance = self._calculate_feature_importance()
        self.thresholds = self._get_detection_thresholds()
        self.anomaly_patterns = self._load_anomaly_patterns()
        self.behavioral_baselines = self._establish_baselines()
        
    def _initialize_model_weights(self) -> Dict[str, float]:
        """Initialize ML model weights (simulated)"""
        return {
            "network_anomaly": 0.25,
            "behavioral_deviation": 0.20,
            "signature_match": 0.18,
            "temporal_pattern": 0.15,
            "geographic_anomaly": 0.12,
            "protocol_analysis": 0.10
        }
    
    def _calculate_feature_importance(self) -> Dict[str, float]:
        """Calculate feature importance scores"""
        return {
            "packet_size_variance": 0.15,
            "connection_frequency": 0.14,
            "port_scanning": 0.13,
            "payload_entropy": 0.12,
            "time_pattern": 0.11,
            "geographic_distance": 0.10,
            "protocol_mismatch": 0.09,
            "dns_queries": 0.08,
            "file_access_pattern": 0.08
        }
    
    def _get_detection_thresholds(self) -> Dict[str, float]:
        """Get detection thresholds for different attack types"""
        return {
            "malware": 0.75,
            "phishing": 0.70,
            "ddos": 0.80,
            "insider_threat": 0.65,
            "ransomware": 0.85,
            "data_exfiltration": 0.72,
            "sql_injection": 0.78,
            "xss": 0.68,
            "brute_force": 0.82,
            "apt": 0.90
        }
    
    def _load_anomaly_patterns(self) -> Dict[str, List[str]]:
        """Load known anomaly patterns"""
        return {
            "network_anomaly": [
                "unusual_traffic_spike",
                "port_scanning_detected",
                "protocol_anomaly",
                "geographic_anomaly",
                "time_pattern_deviation"
            ],
            "behavioral_deviation": [
                "unusual_login_time",
                "privilege_escalation",
                "data_access_pattern",
                "file_modification_spike",
                "command_execution_anomaly"
            ],
            "signature_match": [
                "known_malware_hash",
                "suspicious_domain",
                "malicious_payload",
                "exploit_kit_signature",
                "trojan_communication"
            ]
        }
    
    def _establish_baselines(self) -> Dict[str, Dict[str, float]]:
        """Establish behavioral baselines"""
        return {
            "network_traffic": {
                "avg_packets_per_minute": 150.0,
                "avg_bytes_per_connection": 1024.0,
                "normal_port_range": (80, 443, 22, 21)
            },
            "user_behavior": {
                "avg_login_frequency": 2.5,
                "normal_hours": (8, 18),
                "typical_data_access": 50.0
            },
            "system_metrics": {
                "cpu_threshold": 80.0,
                "memory_threshold": 85.0,
                "disk_threshold": 90.0
            }
        }
    
    def extract_features(self, raw_data: Dict[str, Any]) -> Dict[str, float]:
        """Extract ML features from raw data"""
        features = {}
        
        # Network features
        if "network_data" in raw_data:
            net_data = raw_data["network_data"]
            features["packet_size_variance"] = self._calculate_variance(net_data.get("packet_sizes", []))
            features["connection_frequency"] = net_data.get("connections_per_minute", 0)
            features["port_scanning"] = self._detect_port_scanning(net_data.get("ports", []))
            features["payload_entropy"] = self._calculate_entropy(net_data.get("payload", ""))
        
        # Behavioral features
        if "user_behavior" in raw_data:
            behavior = raw_data["user_behavior"]
            features["time_pattern"] = self._analyze_time_pattern(behavior.get("login_times", []))
            features["file_access_pattern"] = self._analyze_file_access(behavior.get("file_accesses", []))
            features["privilege_escalation"] = behavior.get("privilege_changes", 0)
        
        # Geographic features
        if "geographic_data" in raw_data:
            geo_data = raw_data["geographic_data"]
            features["geographic_distance"] = self._calculate_geo_distance(geo_data)
        
        # Protocol features
        if "protocol_data" in raw_data:
            proto_data = raw_data["protocol_data"]
            features["protocol_mismatch"] = self._detect_protocol_mismatch(proto_data)
            features["dns_queries"] = proto_data.get("dns_query_count", 0)
        
        return features
    
    def _calculate_variance(self, values: List[float]) -> float:
        """Calculate variance of values"""
        if not values:
            return 0.0
        mean = sum(values) / len(values)
        return sum((x - mean) ** 2 for x in values) / len(values)
    
    def _detect_port_scanning(self, ports: List[int]) -> float:
        """Detect port scanning behavior"""
        if len(ports) < 10:
            return 0.0
        
        # Check for sequential port access
        sequential_count = 0
        for i in range(1, len(ports)):
            if abs(ports[i] - ports[i-1]) == 1:
                sequential_count += 1
        
        return min(1.0, sequential_count / len(ports))
    
    def _calculate_entropy(self, text: str) -> float:
        """Calculate Shannon entropy of text"""
        if not text:
            return 0.0
        
        # Count character frequencies
        char_counts = {}
        for char in text:
            char_counts[char] = char_counts.get(char, 0) + 1
        
        # Calculate entropy
        entropy = 0.0
        text_len = len(text)
        for count in char_counts.values():
            probability = count / text_len
            entropy -= probability * np.log2(probability)
        
        return entropy
    
    def _analyze_time_pattern(self, login_times: List[datetime]) -> float:
        """Analyze login time patterns"""
        if len(login_times) < 2:
            return 0.0
        
        # Check for unusual login times (outside business hours)
        unusual_logins = 0
        for login_time in login_times:
            hour = login_time.hour
            if hour < 6 or hour > 22:  # Outside 6 AM - 10 PM
                unusual_logins += 1
        
        return unusual_logins / len(login_times)
    
    def _analyze_file_access(self, file_accesses: List[str]) -> float:
        """Analyze file access patterns"""
        if not file_accesses:
            return 0.0
        
        # Check for access to sensitive files
        sensitive_patterns = [
            r".*\.(pwd|pass|key|secret).*",
            r".*\/etc\/.*",
            r".*\/root\/.*",
            r".*\.(bak|backup|old).*"
        ]
        
        sensitive_accesses = 0
        for file_path in file_accesses:
            for pattern in sensitive_patterns:
                if re.match(pattern, file_path, re.IGNORECASE):
                    sensitive_accesses += 1
                    break
        
        return min(1.0, sensitive_accesses / len(file_accesses))
    
    def _calculate_geo_distance(self, geo_data: Dict[str, Any]) -> float:
        """Calculate geographic distance anomaly"""
        if "source_country" not in geo_data or "target_country" not in geo_data:
            return 0.0
        
        # Simulate geographic distance calculation
        source_country = geo_data["source_country"]
        target_country = geo_data["target_country"]
        
        # High-risk countries
        high_risk_countries = ["China", "Russia", "North Korea", "Iran"]
        
        if source_country in high_risk_countries:
            return 0.8
        elif source_country != target_country:
            return 0.3
        else:
            return 0.1
    
    def _detect_protocol_mismatch(self, proto_data: Dict[str, Any]) -> float:
        """Detect protocol mismatches"""
        expected_protocols = {
            80: "HTTP",
            443: "HTTPS", 
            22: "SSH",
            21: "FTP",
            25: "SMTP"
        }
        
        port = proto_data.get("port", 0)
        protocol = proto_data.get("protocol", "")
        
        if port in expected_protocols:
            expected = expected_protocols[port]
            return 0.0 if protocol.upper() == expected else 0.7
        
        return 0.5  # Unknown port
    
    def predict_threat(self, features: Dict[str, float]) -> Tuple[AttackType, float, ThreatSeverity]:
        """Predict threat type and confidence"""
        # Simulate ML prediction using weighted features
        threat_scores = {}
        
        for attack_type in AttackType:
            score = 0.0
            attack_name = attack_type.value.lower().replace(" ", "_")
            
            # Calculate weighted score based on features
            for feature, value in features.items():
                if feature in self.feature_importance:
                    # Simulate different attack patterns
                    if attack_name == "malware" and feature in ["payload_entropy", "file_access_pattern"]:
                        score += value * self.feature_importance[feature] * 1.5
                    elif attack_name == "phishing" and feature in ["dns_queries", "geographic_distance"]:
                        score += value * self.feature_importance[feature] * 1.3
                    elif attack_name == "ddos" and feature in ["connection_frequency", "packet_size_variance"]:
                        score += value * self.feature_importance[feature] * 1.4
                    elif attack_name == "insider_threat" and feature in ["time_pattern", "privilege_escalation"]:
                        score += value * self.feature_importance[feature] * 1.6
                    else:
                        score += value * self.feature_importance[feature]
            
            # Add some randomness for realism
            score += random.uniform(-0.1, 0.1)
            threat_scores[attack_type] = max(0.0, min(1.0, score))
        
        # Find the highest scoring threat
        best_threat = max(threat_scores.items(), key=lambda x: x[1])
        attack_type, confidence = best_threat
        
        # Determine severity based on confidence
        if confidence >= 0.9:
            severity = ThreatSeverity.CRITICAL
        elif confidence >= 0.75:
            severity = ThreatSeverity.HIGH
        elif confidence >= 0.6:
            severity = ThreatSeverity.MEDIUM
        else:
            severity = ThreatSeverity.LOW
        
        return attack_type, confidence, severity
    
    def generate_threat_detection(self, raw_data: Dict[str, Any]) -> ThreatDetection:
        """Generate complete threat detection result"""
        # Extract features
        features = self.extract_features(raw_data)
        
        # Predict threat
        attack_type, confidence, severity = self.predict_threat(features)
        
        # Generate threat details
        threat_id = self._generate_threat_id(raw_data)
        timestamp = datetime.now()
        
        # Generate realistic indicators
        indicators = self._generate_indicators(attack_type, features)
        
        # Generate recommended actions
        recommended_actions = self._generate_recommended_actions(attack_type, severity)
        
        # Calculate risk score
        risk_score = self._calculate_risk_score(confidence, severity, features)
        
        return ThreatDetection(
            threat_id=threat_id,
            timestamp=timestamp,
            attack_type=attack_type,
            severity=severity,
            confidence=confidence,
            source_ip=raw_data.get("source_ip", "Unknown"),
            target_ip=raw_data.get("target_ip", "Unknown"),
            description=self._generate_description(attack_type, severity),
            indicators=indicators,
            recommended_actions=recommended_actions,
            risk_score=risk_score
        )
    
    def _generate_threat_id(self, raw_data: Dict[str, Any]) -> str:
        """Generate unique threat ID"""
        data_str = json.dumps(raw_data, sort_keys=True, default=str)
        hash_obj = hashlib.md5(data_str.encode())
        return f"THREAT_{hash_obj.hexdigest()[:8].upper()}"
    
    def _generate_indicators(self, attack_type: AttackType, features: Dict[str, float]) -> List[str]:
        """Generate threat indicators"""
        indicators = []
        
        # Base indicators for attack type
        base_indicators = {
            AttackType.MALWARE: [
                "Suspicious file execution",
                "Registry modification",
                "Network communication to C&C server"
            ],
            AttackType.PHISHING: [
                "Suspicious email domain",
                "Social engineering attempt",
                "Credential harvesting attempt"
            ],
            AttackType.DDOS: [
                "High volume of requests",
                "Multiple source IPs",
                "Service unavailability"
            ],
            AttackType.INSIDER_THREAT: [
                "Unusual access patterns",
                "Privilege escalation",
                "Data exfiltration attempt"
            ],
            AttackType.RANSOMWARE: [
                "File encryption detected",
                "Ransom note creation",
                "Network scanning for lateral movement"
            ]
        }
        
        indicators.extend(base_indicators.get(attack_type, ["Suspicious activity detected"]))
        
        # Add feature-based indicators
        if features.get("payload_entropy", 0) > 0.7:
            indicators.append("High entropy payload detected")
        
        if features.get("port_scanning", 0) > 0.5:
            indicators.append("Port scanning activity detected")
        
        if features.get("geographic_distance", 0) > 0.6:
            indicators.append("Geographic anomaly detected")
        
        return indicators[:5]  # Limit to 5 indicators
    
    def _generate_recommended_actions(self, attack_type: AttackType, severity: ThreatSeverity) -> List[str]:
        """Generate recommended response actions"""
        actions = []
        
        # Immediate actions based on severity
        if severity == ThreatSeverity.CRITICAL:
            actions.extend([
                "Immediately isolate affected systems",
                "Activate incident response team",
                "Notify senior management",
                "Preserve evidence for forensic analysis"
            ])
        elif severity == ThreatSeverity.HIGH:
            actions.extend([
                "Block source IP addresses",
                "Increase monitoring on affected systems",
                "Review access logs",
                "Update security policies"
            ])
        elif severity == ThreatSeverity.MEDIUM:
            actions.extend([
                "Monitor for additional indicators",
                "Review system configurations",
                "Update threat intelligence feeds"
            ])
        else:
            actions.extend([
                "Log for future analysis",
                "Monitor for escalation"
            ])
        
        # Attack-specific actions
        attack_actions = {
            AttackType.MALWARE: [
                "Run full system scan",
                "Update antivirus signatures",
                "Check for lateral movement"
            ],
            AttackType.PHISHING: [
                "Block malicious domains",
                "Educate users about phishing",
                "Review email security settings"
            ],
            AttackType.DDOS: [
                "Activate DDoS protection",
                "Implement rate limiting",
                "Scale up resources"
            ],
            AttackType.INSIDER_THREAT: [
                "Review user permissions",
                "Monitor user activities",
                "Conduct security awareness training"
            ],
            AttackType.RANSOMWARE: [
                "Disconnect from network",
                "Check backup integrity",
                "Prepare for recovery procedures"
            ]
        }
        
        actions.extend(attack_actions.get(attack_type, []))
        
        return actions[:6]  # Limit to 6 actions
    
    def _calculate_risk_score(self, confidence: float, severity: ThreatSeverity, features: Dict[str, float]) -> float:
        """Calculate overall risk score"""
        severity_multipliers = {
            ThreatSeverity.LOW: 0.3,
            ThreatSeverity.MEDIUM: 0.6,
            ThreatSeverity.HIGH: 0.8,
            ThreatSeverity.CRITICAL: 1.0
        }
        
        base_score = confidence * severity_multipliers[severity]
        
        # Adjust based on feature anomalies
        anomaly_bonus = 0.0
        for feature, value in features.items():
            if value > 0.7:  # High anomaly
                anomaly_bonus += 0.05
        
        return min(1.0, base_score + anomaly_bonus)
    
    def _generate_description(self, attack_type: AttackType, severity: ThreatSeverity) -> str:
        """Generate threat description"""
        descriptions = {
            AttackType.MALWARE: f"{severity.value} severity malware activity detected with potential for system compromise and data theft.",
            AttackType.PHISHING: f"{severity.value} severity phishing attempt identified targeting user credentials and sensitive information.",
            AttackType.DDOS: f"{severity.value} severity DDoS attack in progress attempting to overwhelm target systems.",
            AttackType.INSIDER_THREAT: f"{severity.value} severity insider threat activity detected with potential unauthorized access.",
            AttackType.RANSOMWARE: f"{severity.value} severity ransomware attack detected with potential for data encryption and extortion.",
            AttackType.DATA_EXFILTRATION: f"{severity.value} severity data exfiltration attempt detected with potential for sensitive data theft.",
            AttackType.SQL_INJECTION: f"{severity.value} severity SQL injection attempt detected targeting database systems.",
            AttackType.XSS: f"{severity.value} severity cross-site scripting attack detected targeting web applications.",
            AttackType.BRUTE_FORCE: f"{severity.value} severity brute force attack detected attempting to compromise user accounts.",
            AttackType.APT: f"{severity.value} severity advanced persistent threat activity detected with sophisticated attack techniques."
        }
        
        return descriptions.get(attack_type, f"{severity.value} severity threat activity detected.")

class ThreatIntelligenceEngine:
    """Advanced threat intelligence and correlation engine"""
    
    def __init__(self):
        self.threat_feeds = self._initialize_threat_feeds()
        self.ioc_database = self._build_ioc_database()
        self.correlation_rules = self._load_correlation_rules()
        
    def _initialize_threat_feeds(self) -> Dict[str, List[Dict]]:
        """Initialize threat intelligence feeds"""
        return {
            "malware_hashes": [
                {"hash": "a1b2c3d4e5f6", "type": "trojan", "family": "zeus"},
                {"hash": "f6e5d4c3b2a1", "type": "ransomware", "family": "wannacry"},
                {"hash": "123456789abc", "type": "backdoor", "family": "darkcomet"}
            ],
            "suspicious_domains": [
                {"domain": "malicious-site.com", "type": "phishing", "risk": "high"},
                {"domain": "fake-bank.net", "type": "phishing", "risk": "critical"},
                {"domain": "c2-server.org", "type": "c2", "risk": "high"}
            ],
            "malicious_ips": [
                {"ip": "192.168.1.100", "type": "botnet", "country": "Russia"},
                {"ip": "10.0.0.50", "type": "scanner", "country": "China"},
                {"ip": "172.16.0.25", "type": "c2", "country": "North Korea"}
            ]
        }
    
    def _build_ioc_database(self) -> Dict[str, Dict]:
        """Build indicators of compromise database"""
        return {
            "file_hashes": {
                "a1b2c3d4e5f6": {"type": "malware", "severity": "high", "family": "zeus"},
                "f6e5d4c3b2a1": {"type": "ransomware", "severity": "critical", "family": "wannacry"}
            },
            "domains": {
                "malicious-site.com": {"type": "phishing", "severity": "high"},
                "fake-bank.net": {"type": "phishing", "severity": "critical"}
            },
            "ips": {
                "192.168.1.100": {"type": "botnet", "severity": "high", "country": "Russia"},
                "10.0.0.50": {"type": "scanner", "severity": "medium", "country": "China"}
            }
        }
    
    def _load_correlation_rules(self) -> List[Dict]:
        """Load correlation rules for threat detection"""
        return [
            {
                "rule_id": "CORR_001",
                "name": "Multiple Failed Logins",
                "conditions": ["failed_login_count > 5", "time_window < 300"],
                "action": "trigger_brute_force_alert"
            },
            {
                "rule_id": "CORR_002", 
                "name": "Data Exfiltration Pattern",
                "conditions": ["large_data_transfer", "unusual_time", "external_destination"],
                "action": "trigger_data_exfiltration_alert"
            },
            {
                "rule_id": "CORR_003",
                "name": "Lateral Movement",
                "conditions": ["multiple_host_access", "privilege_escalation", "network_scanning"],
                "action": "trigger_lateral_movement_alert"
            }
        ]
    
    def correlate_threats(self, detections: List[ThreatDetection]) -> List[Dict]:
        """Correlate multiple threat detections"""
        correlations = []
        
        # Group detections by time window
        time_window = timedelta(minutes=30)
        grouped_detections = self._group_by_time_window(detections, time_window)
        
        for group in grouped_detections:
            if len(group) >= 2:
                correlation = self._analyze_correlation(group)
                if correlation:
                    correlations.append(correlation)
        
        return correlations
    
    def _group_by_time_window(self, detections: List[ThreatDetection], window: timedelta) -> List[List[ThreatDetection]]:
        """Group detections by time window"""
        if not detections:
            return []
        
        sorted_detections = sorted(detections, key=lambda x: x.timestamp)
        groups = []
        current_group = [sorted_detections[0]]
        
        for detection in sorted_detections[1:]:
            if detection.timestamp - current_group[0].timestamp <= window:
                current_group.append(detection)
            else:
                groups.append(current_group)
                current_group = [detection]
        
        groups.append(current_group)
        return groups
    
    def _analyze_correlation(self, detections: List[ThreatDetection]) -> Optional[Dict]:
        """Analyze correlation between detections"""
        if len(detections) < 2:
            return None
        
        # Check for common patterns
        common_ips = set()
        attack_types = set()
        severities = set()
        
        for detection in detections:
            common_ips.add(detection.source_ip)
            attack_types.add(detection.attack_type)
            severities.add(detection.severity)
        
        # Determine correlation type
        if len(attack_types) == 1 and len(detections) >= 3:
            return {
                "correlation_id": f"CORR_{random.randint(1000, 9999)}",
                "type": "campaign",
                "description": f"Sustained {list(attack_types)[0].value} campaign detected",
                "detection_count": len(detections),
                "time_span": (max(d.timestamp for d in detections) - min(d.timestamp for d in detections)).total_seconds(),
                "severity": max(severities, key=lambda x: x.value),
                "confidence": min(1.0, len(detections) * 0.2)
            }
        
        return None

def main():
    """Test the threat detection system"""
    detector = MLThreatDetector()
    intel_engine = ThreatIntelligenceEngine()
    
    # Generate sample threat data
    sample_data = {
        "source_ip": "192.168.1.100",
        "target_ip": "10.0.0.50",
        "network_data": {
            "packet_sizes": [64, 1500, 64, 1500, 64],
            "connections_per_minute": 150,
            "ports": [80, 81, 82, 83, 84, 85],
            "payload": "GET /malicious/payload.php HTTP/1.1"
        },
        "user_behavior": {
            "login_times": [datetime.now() - timedelta(hours=2)],
            "file_accesses": ["/etc/passwd", "/root/.ssh/id_rsa"],
            "privilege_changes": 1
        },
        "geographic_data": {
            "source_country": "Russia",
            "target_country": "United States"
        },
        "protocol_data": {
            "port": 80,
            "protocol": "HTTP",
            "dns_query_count": 25
        }
    }
    
    # Detect threat
    detection = detector.generate_threat_detection(sample_data)
    
    print(f"Threat Detected: {detection.threat_id}")
    print(f"Type: {detection.attack_type.value}")
    print(f"Severity: {detection.severity.value}")
    print(f"Confidence: {detection.confidence:.2f}")
    print(f"Risk Score: {detection.risk_score:.2f}")
    print(f"Description: {detection.description}")
    print(f"Indicators: {', '.join(detection.indicators)}")
    print(f"Recommended Actions: {', '.join(detection.recommended_actions)}")

if __name__ == "__main__":
    main()