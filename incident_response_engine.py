#!/usr/bin/env python3
"""
Incident Response Automation System
Automated playbooks and response workflows for security incidents
"""

import json
import time
import random
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass, asdict
from enum import Enum
import asyncio
import threading
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

class IncidentStatus(Enum):
    NEW = "New"
    ASSIGNED = "Assigned"
    IN_PROGRESS = "In Progress"
    CONTAINED = "Contained"
    RESOLVED = "Resolved"
    CLOSED = "Closed"

class IncidentPriority(Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"

class ResponseAction(Enum):
    ISOLATE_SYSTEM = "Isolate System"
    BLOCK_IP = "Block IP Address"
    RESET_CREDENTIALS = "Reset Credentials"
    SCAN_MALWARE = "Run Malware Scan"
    BACKUP_DATA = "Backup Data"
    NOTIFY_TEAM = "Notify Response Team"
    ESCALATE = "Escalate to Management"
    FORENSIC_ANALYSIS = "Start Forensic Analysis"
    UPDATE_POLICIES = "Update Security Policies"
    MONITOR_CONTINUE = "Continue Monitoring"

@dataclass
class Incident:
    """Security incident data structure"""
    incident_id: str
    title: str
    description: str
    priority: IncidentPriority
    status: IncidentStatus
    created_at: datetime
    updated_at: datetime
    assigned_to: Optional[str]
    threat_type: str
    affected_assets: List[str]
    source_ip: str
    target_ip: str
    indicators: List[str]
    response_actions: List[Dict[str, Any]]
    timeline: List[Dict[str, Any]]
    resolution_notes: Optional[str]
    lessons_learned: Optional[str]

@dataclass
class Playbook:
    """Incident response playbook"""
    playbook_id: str
    name: str
    description: str
    threat_types: List[str]
    priority_levels: List[IncidentPriority]
    steps: List[Dict[str, Any]]
    automation_level: str  # "manual", "semi-automated", "fully-automated"
    estimated_duration: int  # minutes
    success_criteria: List[str]

class IncidentResponseEngine:
    """Advanced incident response automation engine"""
    
    def __init__(self):
        self.playbooks = self._load_playbooks()
        self.response_team = self._initialize_response_team()
        self.automation_rules = self._load_automation_rules()
        self.escalation_matrix = self._build_escalation_matrix()
        self.active_incidents = {}
        self.response_history = []
        
    def _load_playbooks(self) -> Dict[str, Playbook]:
        """Load incident response playbooks"""
        playbooks = {}
        
        # Malware Response Playbook
        playbooks["malware_response"] = Playbook(
            playbook_id="PB_MALWARE_001",
            name="Malware Incident Response",
            description="Comprehensive response to malware incidents",
            threat_types=["Malware", "Ransomware", "Trojan", "Virus"],
            priority_levels=[IncidentPriority.HIGH, IncidentPriority.CRITICAL],
            steps=[
                {
                    "step_id": 1,
                    "name": "Initial Assessment",
                    "description": "Assess the scope and impact of malware",
                    "actions": ["Isolate System", "Run Malware Scan", "Notify Response Team"],
                    "automated": True,
                    "estimated_time": 5
                },
                {
                    "step_id": 2,
                    "name": "Containment",
                    "description": "Contain the malware spread",
                    "actions": ["Block IP", "Disconnect Network", "Quarantine Files"],
                    "automated": True,
                    "estimated_time": 10
                },
                {
                    "step_id": 3,
                    "name": "Analysis",
                    "description": "Analyze malware characteristics",
                    "actions": ["Forensic Analysis", "Signature Analysis", "Behavior Analysis"],
                    "automated": False,
                    "estimated_time": 30
                },
                {
                    "step_id": 4,
                    "name": "Recovery",
                    "description": "Recover affected systems",
                    "actions": ["Restore from Backup", "Patch Vulnerabilities", "Update Signatures"],
                    "automated": False,
                    "estimated_time": 60
                }
            ],
            automation_level="semi-automated",
            estimated_duration=105,
            success_criteria=[
                "All malware instances removed",
                "Systems restored to normal operation",
                "Vulnerabilities patched",
                "Lessons learned documented"
            ]
        )
        
        # Phishing Response Playbook
        playbooks["phishing_response"] = Playbook(
            playbook_id="PB_PHISHING_001",
            name="Phishing Incident Response",
            description="Response to phishing attacks and credential compromise",
            threat_types=["Phishing", "Social Engineering", "Credential Theft"],
            priority_levels=[IncidentPriority.MEDIUM, IncidentPriority.HIGH],
            steps=[
                {
                    "step_id": 1,
                    "name": "Immediate Response",
                    "description": "Immediate actions to prevent further damage",
                    "actions": ["Block Domain", "Reset Credentials", "Notify Users"],
                    "automated": True,
                    "estimated_time": 5
                },
                {
                    "step_id": 2,
                    "name": "Investigation",
                    "description": "Investigate the phishing campaign",
                    "actions": ["Analyze Email Headers", "Check Logs", "Identify Affected Users"],
                    "automated": False,
                    "estimated_time": 20
                },
                {
                    "step_id": 3,
                    "name": "Remediation",
                    "description": "Remediate compromised accounts",
                    "actions": ["Force Password Reset", "Enable MFA", "Review Permissions"],
                    "automated": True,
                    "estimated_time": 15
                },
                {
                    "step_id": 4,
                    "name": "Prevention",
                    "description": "Implement preventive measures",
                    "actions": ["Update Email Filters", "Security Awareness Training", "Update Policies"],
                    "automated": False,
                    "estimated_time": 30
                }
            ],
            automation_level="semi-automated",
            estimated_duration=70,
            success_criteria=[
                "All compromised accounts secured",
                "Phishing domains blocked",
                "Users notified and trained",
                "Email security enhanced"
            ]
        )
        
        # DDoS Response Playbook
        playbooks["ddos_response"] = Playbook(
            playbook_id="PB_DDOS_001",
            name="DDoS Attack Response",
            description="Response to distributed denial of service attacks",
            threat_types=["DDoS", "DoS", "Network Flooding"],
            priority_levels=[IncidentPriority.HIGH, IncidentPriority.CRITICAL],
            steps=[
                {
                    "step_id": 1,
                    "name": "Detection & Analysis",
                    "description": "Detect and analyze DDoS attack",
                    "actions": ["Monitor Traffic", "Identify Attack Vectors", "Assess Impact"],
                    "automated": True,
                    "estimated_time": 2
                },
                {
                    "step_id": 2,
                    "name": "Immediate Mitigation",
                    "description": "Implement immediate mitigation",
                    "actions": ["Activate DDoS Protection", "Block Source IPs", "Scale Resources"],
                    "automated": True,
                    "estimated_time": 5
                },
                {
                    "step_id": 3,
                    "name": "Traffic Management",
                    "description": "Manage traffic during attack",
                    "actions": ["Rate Limiting", "Traffic Shaping", "Load Balancing"],
                    "automated": True,
                    "estimated_time": 10
                },
                {
                    "step_id": 4,
                    "name": "Post-Attack Analysis",
                    "description": "Analyze attack patterns and improve defenses",
                    "actions": ["Attack Analysis", "Update Rules", "Enhance Monitoring"],
                    "automated": False,
                    "estimated_time": 30
                }
            ],
            automation_level="fully-automated",
            estimated_duration=47,
            success_criteria=[
                "Service availability restored",
                "Attack traffic blocked",
                "Normal operations resumed",
                "Defenses improved"
            ]
        )
        
        # Insider Threat Response Playbook
        playbooks["insider_threat_response"] = Playbook(
            playbook_id="PB_INSIDER_001",
            name="Insider Threat Response",
            description="Response to insider threat incidents",
            threat_types=["Insider Threat", "Privilege Abuse", "Data Theft"],
            priority_levels=[IncidentPriority.HIGH, IncidentPriority.CRITICAL],
            steps=[
                {
                    "step_id": 1,
                    "name": "Initial Assessment",
                    "description": "Assess insider threat indicators",
                    "actions": ["Review User Activity", "Check Access Logs", "Notify HR"],
                    "automated": False,
                    "estimated_time": 15
                },
                {
                    "step_id": 2,
                    "name": "Investigation",
                    "description": "Investigate suspicious activities",
                    "actions": ["Forensic Analysis", "Interview Witnesses", "Collect Evidence"],
                    "automated": False,
                    "estimated_time": 60
                },
                {
                    "step_id": 3,
                    "name": "Containment",
                    "description": "Contain the insider threat",
                    "actions": ["Revoke Access", "Monitor Activities", "Secure Data"],
                    "automated": True,
                    "estimated_time": 10
                },
                {
                    "step_id": 4,
                    "name": "Resolution",
                    "description": "Resolve the incident",
                    "actions": ["Legal Action", "Disciplinary Action", "Policy Updates"],
                    "automated": False,
                    "estimated_time": 120
                }
            ],
            automation_level="manual",
            estimated_duration=205,
            success_criteria=[
                "Threat contained",
                "Evidence preserved",
                "Appropriate actions taken",
                "Policies updated"
            ]
        )
        
        return playbooks
    
    def _initialize_response_team(self) -> Dict[str, Dict[str, Any]]:
        """Initialize incident response team"""
        return {
            "incident_manager": {
                "name": "Sarah Johnson",
                "role": "Incident Manager",
                "email": "sarah.johnson@company.com",
                "phone": "+1-555-0101",
                "availability": "24/7"
            },
            "security_analyst": {
                "name": "Mike Chen",
                "role": "Security Analyst",
                "email": "mike.chen@company.com",
                "phone": "+1-555-0102",
                "availability": "Business Hours"
            },
            "forensic_expert": {
                "name": "Lisa Rodriguez",
                "role": "Forensic Expert",
                "email": "lisa.rodriguez@company.com",
                "phone": "+1-555-0103",
                "availability": "On Call"
            },
            "network_admin": {
                "name": "David Kim",
                "role": "Network Administrator",
                "email": "david.kim@company.com",
                "phone": "+1-555-0104",
                "availability": "Business Hours"
            },
            "legal_counsel": {
                "name": "Jennifer Smith",
                "role": "Legal Counsel",
                "email": "jennifer.smith@company.com",
                "phone": "+1-555-0105",
                "availability": "Business Hours"
            }
        }
    
    def _load_automation_rules(self) -> List[Dict[str, Any]]:
        """Load automation rules for incident response"""
        return [
            {
                "rule_id": "AUTO_001",
                "name": "Critical Malware Auto-Containment",
                "condition": "threat_type == 'Malware' AND severity == 'Critical'",
                "actions": ["Isolate System", "Block IP", "Notify Response Team"],
                "enabled": True
            },
            {
                "rule_id": "AUTO_002",
                "name": "DDoS Auto-Mitigation",
                "condition": "threat_type == 'DDoS' AND traffic_spike > 1000%",
                "actions": ["Activate DDoS Protection", "Scale Resources", "Block Source IPs"],
                "enabled": True
            },
            {
                "rule_id": "AUTO_003",
                "name": "Phishing Auto-Block",
                "condition": "threat_type == 'Phishing' AND confidence > 0.8",
                "actions": ["Block Domain", "Reset Credentials", "Notify Users"],
                "enabled": True
            },
            {
                "rule_id": "AUTO_004",
                "name": "Insider Threat Escalation",
                "condition": "threat_type == 'Insider Threat' AND severity == 'High'",
                "actions": ["Escalate to Management", "Notify HR", "Preserve Evidence"],
                "enabled": True
            }
        ]
    
    def _build_escalation_matrix(self) -> Dict[str, Dict[str, Any]]:
        """Build escalation matrix for different incident types"""
        return {
            "Critical": {
                "immediate_notification": ["incident_manager", "security_analyst"],
                "escalation_time": 0,  # minutes
                "management_notification": True,
                "external_notification": True
            },
            "High": {
                "immediate_notification": ["incident_manager"],
                "escalation_time": 15,  # minutes
                "management_notification": True,
                "external_notification": False
            },
            "Medium": {
                "immediate_notification": ["security_analyst"],
                "escalation_time": 60,  # minutes
                "management_notification": False,
                "external_notification": False
            },
            "Low": {
                "immediate_notification": [],
                "escalation_time": 240,  # minutes
                "management_notification": False,
                "external_notification": False
            }
        }
    
    def create_incident(self, threat_data: Dict[str, Any]) -> Incident:
        """Create new incident from threat detection"""
        incident_id = f"INC_{datetime.now().strftime('%Y%m%d')}_{random.randint(1000, 9999)}"
        
        # Determine priority based on threat severity
        severity_mapping = {
            "Critical": IncidentPriority.CRITICAL,
            "High": IncidentPriority.HIGH,
            "Medium": IncidentPriority.MEDIUM,
            "Low": IncidentPriority.LOW
        }
        
        priority = severity_mapping.get(threat_data.get("severity", "Medium"), IncidentPriority.MEDIUM)
        
        # Create incident
        incident = Incident(
            incident_id=incident_id,
            title=f"{threat_data.get('threat_type', 'Security')} Incident - {incident_id}",
            description=threat_data.get("description", "Security incident detected"),
            priority=priority,
            status=IncidentStatus.NEW,
            created_at=datetime.now(),
            updated_at=datetime.now(),
            assigned_to=None,
            threat_type=threat_data.get("threat_type", "Unknown"),
            affected_assets=threat_data.get("affected_assets", []),
            source_ip=threat_data.get("source_ip", "Unknown"),
            target_ip=threat_data.get("target_ip", "Unknown"),
            indicators=threat_data.get("indicators", []),
            response_actions=[],
            timeline=[],
            resolution_notes=None,
            lessons_learned=None
        )
        
        # Add initial timeline entry
        incident.timeline.append({
            "timestamp": datetime.now(),
            "action": "Incident Created",
            "performed_by": "System",
            "details": "Incident automatically created from threat detection"
        })
        
        # Store incident
        self.active_incidents[incident_id] = incident
        
        return incident
    
    def select_playbook(self, incident: Incident) -> Optional[Playbook]:
        """Select appropriate playbook for incident"""
        threat_type = incident.threat_type.lower()
        
        # Find matching playbook
        for playbook in self.playbooks.values():
            if any(threat.lower() in threat_type for threat in playbook.threat_types):
                if incident.priority in playbook.priority_levels:
                    return playbook
        
        return None
    
    def execute_playbook(self, incident: Incident, playbook: Playbook) -> List[Dict[str, Any]]:
        """Execute incident response playbook"""
        executed_actions = []
        
        # Assign incident to appropriate team member
        assigned_to = self._assign_incident(incident, playbook)
        incident.assigned_to = assigned_to
        incident.status = IncidentStatus.ASSIGNED
        
        # Add assignment to timeline
        incident.timeline.append({
            "timestamp": datetime.now(),
            "action": "Incident Assigned",
            "performed_by": "System",
            "details": f"Assigned to {assigned_to}"
        })
        
        # Execute playbook steps
        for step in playbook.steps:
            step_result = self._execute_step(incident, step, playbook)
            executed_actions.append(step_result)
            
            # Add step to timeline
            incident.timeline.append({
                "timestamp": datetime.now(),
                "action": step["name"],
                "performed_by": assigned_to,
                "details": step["description"],
                "status": step_result["status"]
            })
            
            # Check if incident is resolved
            if step_result["status"] == "completed" and step["step_id"] == len(playbook.steps):
                incident.status = IncidentStatus.RESOLVED
                incident.resolution_notes = step_result.get("notes", "Incident resolved per playbook")
        
        return executed_actions
    
    def _assign_incident(self, incident: Incident, playbook: Playbook) -> str:
        """Assign incident to appropriate team member"""
        if playbook.automation_level == "fully-automated":
            return "Automated System"
        elif incident.priority == IncidentPriority.CRITICAL:
            return self.response_team["incident_manager"]["name"]
        elif incident.threat_type.lower() in ["malware", "ransomware"]:
            return self.response_team["forensic_expert"]["name"]
        elif incident.threat_type.lower() in ["ddos", "network"]:
            return self.response_team["network_admin"]["name"]
        else:
            return self.response_team["security_analyst"]["name"]
    
    def _execute_step(self, incident: Incident, step: Dict[str, Any], playbook: Playbook) -> Dict[str, Any]:
        """Execute individual playbook step"""
        step_result = {
            "step_id": step["step_id"],
            "step_name": step["name"],
            "actions": [],
            "status": "in_progress",
            "start_time": datetime.now(),
            "end_time": None,
            "notes": []
        }
        
        # Execute actions
        for action in step["actions"]:
            action_result = self._execute_action(incident, action, step["automated"])
            step_result["actions"].append(action_result)
        
        # Determine step status
        if all(action["status"] == "completed" for action in step_result["actions"]):
            step_result["status"] = "completed"
        elif any(action["status"] == "failed" for action in step_result["actions"]):
            step_result["status"] = "failed"
        else:
            step_result["status"] = "partial"
        
        step_result["end_time"] = datetime.now()
        return step_result
    
    def _execute_action(self, incident: Incident, action: str, automated: bool) -> Dict[str, Any]:
        """Execute individual response action"""
        action_result = {
            "action": action,
            "status": "pending",
            "timestamp": datetime.now(),
            "details": "",
            "automated": automated
        }
        
        # Simulate action execution
        if automated:
            # Simulate automated action
            time.sleep(0.1)  # Simulate processing time
            success_rate = 0.95  # 95% success rate for automated actions
        else:
            # Simulate manual action
            time.sleep(0.2)  # Simulate processing time
            success_rate = 0.85  # 85% success rate for manual actions
        
        # Determine success/failure
        if random.random() < success_rate:
            action_result["status"] = "completed"
            action_result["details"] = f"Successfully executed {action}"
        else:
            action_result["status"] = "failed"
            action_result["details"] = f"Failed to execute {action}"
        
        return action_result
    
    def send_notifications(self, incident: Incident) -> Dict[str, Any]:
        """Send notifications for incident"""
        notifications = {
            "email_sent": [],
            "sms_sent": [],
            "slack_sent": [],
            "failed": []
        }
        
        # Get escalation matrix for incident priority
        escalation_config = self.escalation_matrix[incident.priority.value]
        
        # Send immediate notifications
        for role in escalation_config["immediate_notification"]:
            if role in self.response_team:
                member = self.response_team[role]
                
                # Simulate email notification
                email_result = self._send_email_notification(incident, member)
                if email_result["success"]:
                    notifications["email_sent"].append(member["email"])
                else:
                    notifications["failed"].append(f"Email to {member['email']}")
                
                # Simulate SMS notification for critical incidents
                if incident.priority == IncidentPriority.CRITICAL:
                    sms_result = self._send_sms_notification(incident, member)
                    if sms_result["success"]:
                        notifications["sms_sent"].append(member["phone"])
                    else:
                        notifications["failed"].append(f"SMS to {member['phone']}")
        
        return notifications
    
    def _send_email_notification(self, incident: Incident, team_member: Dict[str, Any]) -> Dict[str, Any]:
        """Send email notification (simulated)"""
        # Simulate email sending
        time.sleep(0.1)
        
        # Simulate 95% success rate
        success = random.random() < 0.95
        
        return {
            "success": success,
            "message": f"Email notification sent to {team_member['email']}" if success else "Email notification failed"
        }
    
    def _send_sms_notification(self, incident: Incident, team_member: Dict[str, Any]) -> Dict[str, Any]:
        """Send SMS notification (simulated)"""
        # Simulate SMS sending
        time.sleep(0.1)
        
        # Simulate 90% success rate
        success = random.random() < 0.90
        
        return {
            "success": success,
            "message": f"SMS notification sent to {team_member['phone']}" if success else "SMS notification failed"
        }
    
    def generate_incident_report(self, incident: Incident) -> Dict[str, Any]:
        """Generate comprehensive incident report"""
        report = {
            "incident_summary": {
                "incident_id": incident.incident_id,
                "title": incident.title,
                "priority": incident.priority.value,
                "status": incident.status.value,
                "threat_type": incident.threat_type,
                "created_at": incident.created_at.isoformat(),
                "resolved_at": incident.updated_at.isoformat() if incident.status == IncidentStatus.RESOLVED else None,
                "duration_minutes": (incident.updated_at - incident.created_at).total_seconds() / 60
            },
            "technical_details": {
                "source_ip": incident.source_ip,
                "target_ip": incident.target_ip,
                "affected_assets": incident.affected_assets,
                "indicators": incident.indicators
            },
            "response_summary": {
                "assigned_to": incident.assigned_to,
                "actions_taken": len(incident.response_actions),
                "timeline_entries": len(incident.timeline)
            },
            "timeline": [
                {
                    "timestamp": entry["timestamp"].isoformat(),
                    "action": entry["action"],
                    "performed_by": entry["performed_by"],
                    "details": entry["details"]
                }
                for entry in incident.timeline
            ],
            "resolution": {
                "status": incident.status.value,
                "notes": incident.resolution_notes,
                "lessons_learned": incident.lessons_learned
            }
        }
        
        return report
    
    def get_incident_metrics(self) -> Dict[str, Any]:
        """Get incident response metrics"""
        total_incidents = len(self.active_incidents)
        resolved_incidents = len([i for i in self.active_incidents.values() if i.status == IncidentStatus.RESOLVED])
        
        # Calculate average resolution time
        resolution_times = []
        for incident in self.active_incidents.values():
            if incident.status == IncidentStatus.RESOLVED:
                duration = (incident.updated_at - incident.created_at).total_seconds() / 60
                resolution_times.append(duration)
        
        avg_resolution_time = sum(resolution_times) / len(resolution_times) if resolution_times else 0
        
        # Count by priority
        priority_counts = {}
        for priority in IncidentPriority:
            priority_counts[priority.value] = len([
                i for i in self.active_incidents.values() 
                if i.priority == priority
            ])
        
        # Count by threat type
        threat_type_counts = {}
        for incident in self.active_incidents.values():
            threat_type = incident.threat_type
            threat_type_counts[threat_type] = threat_type_counts.get(threat_type, 0) + 1
        
        return {
            "total_incidents": total_incidents,
            "resolved_incidents": resolved_incidents,
            "resolution_rate": (resolved_incidents / total_incidents * 100) if total_incidents > 0 else 0,
            "average_resolution_time_minutes": avg_resolution_time,
            "priority_distribution": priority_counts,
            "threat_type_distribution": threat_type_counts,
            "active_incidents": total_incidents - resolved_incidents
        }

def main():
    """Test the incident response system"""
    engine = IncidentResponseEngine()
    
    # Create sample threat data
    sample_threat = {
        "threat_type": "Malware",
        "severity": "High",
        "description": "Ransomware detected on multiple systems",
        "source_ip": "192.168.1.100",
        "target_ip": "10.0.0.50",
        "affected_assets": ["Web Server 1", "Database Server"],
        "indicators": ["File encryption", "Ransom note", "Network scanning"]
    }
    
    # Create incident
    incident = engine.create_incident(sample_threat)
    print(f"Created incident: {incident.incident_id}")
    
    # Select playbook
    playbook = engine.select_playbook(incident)
    if playbook:
        print(f"Selected playbook: {playbook.name}")
        
        # Execute playbook
        actions = engine.execute_playbook(incident, playbook)
        print(f"Executed {len(actions)} playbook steps")
        
        # Send notifications
        notifications = engine.send_notifications(incident)
        print(f"Notifications sent: {notifications}")
        
        # Generate report
        report = engine.generate_incident_report(incident)
        print(f"Generated incident report for {incident.incident_id}")
    
    # Get metrics
    metrics = engine.get_incident_metrics()
    print(f"Incident metrics: {metrics}")

if __name__ == "__main__":
    main()