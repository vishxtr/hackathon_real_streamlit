#!/usr/bin/env python3
"""
SmartSOC Pro API Server
Comprehensive REST API for the cybersecurity platform
"""

from flask import Flask, request, jsonify, g, send_from_directory, send_file
from flask_cors import CORS
import json
import time
import random
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional
import threading
import asyncio
from functools import wraps
import os

# Import our custom modules
from threat_detection_engine import MLThreatDetector, ThreatIntelligenceEngine
from incident_response_engine import IncidentResponseEngine
from user_management_system import AuthenticationEngine, UserRole, Permission
from threat_intelligence_engine import ThreatIntelligenceEngine as TIEngine

app = Flask(__name__)
CORS(app)

# Initialize engines
threat_detector = MLThreatDetector()
incident_engine = IncidentResponseEngine()
auth_engine = AuthenticationEngine()
ti_engine = TIEngine()

# API Configuration
API_VERSION = "v2.1"
API_PREFIX = f"/api/{API_VERSION}"

def require_auth(f):
    """Authentication decorator"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        # Get session token from header
        session_token = request.headers.get('X-Session-Token')
        if not session_token:
            return jsonify({'error': 'Authentication required'}), 401
        
        # Validate session
        valid, user = auth_engine.validate_session(session_token)
        if not valid or not user:
            return jsonify({'error': 'Invalid session'}), 401
        
        # Add user to request context
        g.current_user = user
        return f(*args, **kwargs)
    
    return decorated_function

def require_permission(permission: Permission):
    """Permission decorator"""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if not auth_engine.check_permission(g.current_user.user_id, permission):
                return jsonify({'error': 'Insufficient permissions'}), 403
            return f(*args, **kwargs)
        return decorated_function
    return decorator

# Authentication Endpoints
@app.route(f'{API_PREFIX}/auth/login', methods=['POST'])
def login():
    """User login endpoint"""
    try:
        data = request.get_json()
        username = data.get('username')
        password = data.get('password')
        mfa_code = data.get('mfa_code')
        
        if not username or not password:
            return jsonify({'error': 'Username and password required'}), 400
        
        # Get client info
        ip_address = request.remote_addr
        user_agent = request.headers.get('User-Agent', '')
        
        # Authenticate
        success, session_id, message = auth_engine.authenticate_user(
            username, password, mfa_code, ip_address, user_agent
        )
        
        if success:
            return jsonify({
                'success': True,
                'session_token': session_id,
                'message': message,
                'user': {
                    'user_id': g.current_user.user_id,
                    'username': g.current_user.username,
                    'email': g.current_user.email,
                    'full_name': g.current_user.full_name,
                    'role': g.current_user.role.value,
                    'permissions': [p.value for p in g.current_user.permissions]
                }
            })
        else:
            return jsonify({'error': message}), 401
            
    except Exception as e:
        return jsonify({'error': f'Login failed: {str(e)}'}), 500

@app.route(f'{API_PREFIX}/auth/logout', methods=['POST'])
@require_auth
def logout():
    """User logout endpoint"""
    try:
        session_token = request.headers.get('X-Session-Token')
        success = auth_engine.logout_user(session_token)
        
        if success:
            return jsonify({'success': True, 'message': 'Logged out successfully'})
        else:
            return jsonify({'error': 'Logout failed'}), 400
            
    except Exception as e:
        return jsonify({'error': f'Logout failed: {str(e)}'}), 500

@app.route(f'{API_PREFIX}/auth/mfa/setup', methods=['GET'])
@require_auth
def get_mfa_qr():
    """Get MFA QR code for setup"""
    try:
        qr_code = auth_engine.generate_mfa_qr_code(g.current_user.user_id)
        return jsonify({
            'success': True,
            'qr_code': qr_code,
            'secret': g.current_user.mfa_secret
        })
    except Exception as e:
        return jsonify({'error': f'MFA setup failed: {str(e)}'}), 500

@app.route(f'{API_PREFIX}/auth/mfa/enable', methods=['POST'])
@require_auth
def enable_mfa():
    """Enable MFA for user"""
    try:
        data = request.get_json()
        mfa_code = data.get('mfa_code')
        
        if not mfa_code:
            return jsonify({'error': 'MFA code required'}), 400
        
        success, message = auth_engine.enable_mfa(g.current_user.user_id, mfa_code)
        
        if success:
            return jsonify({'success': True, 'message': message})
        else:
            return jsonify({'error': message}), 400
            
    except Exception as e:
        return jsonify({'error': f'MFA enable failed: {str(e)}'}), 500

# Dashboard Endpoints
@app.route(f'{API_PREFIX}/dashboard/metrics', methods=['GET'])
@require_auth
@require_permission(Permission.VIEW_DASHBOARD)
def get_dashboard_metrics():
    """Get dashboard metrics"""
    try:
        # Generate realistic metrics
        metrics = {
            'threats': {
                'total_detected': random.randint(150, 300),
                'active_threats': random.randint(5, 25),
                'blocked_threats': random.randint(120, 280),
                'trend': random.choice(['increasing', 'decreasing', 'stable'])
            },
            'incidents': {
                'total_incidents': random.randint(20, 50),
                'resolved_incidents': random.randint(15, 45),
                'active_incidents': random.randint(2, 8),
                'avg_resolution_time': random.randint(30, 120)
            },
            'system': {
                'cpu_usage': round(random.uniform(45, 85), 1),
                'memory_usage': round(random.uniform(60, 90), 1),
                'network_throughput': round(random.uniform(500, 2000), 1),
                'active_connections': random.randint(1500, 5000)
            },
            'security_score': round(random.uniform(75, 95), 1)
        }
        
        return jsonify({
            'success': True,
            'metrics': metrics,
            'timestamp': datetime.now().isoformat()
        })
        
    except Exception as e:
        return jsonify({'error': f'Failed to get metrics: {str(e)}'}), 500

@app.route(f'{API_PREFIX}/dashboard/threats', methods=['GET'])
@require_auth
@require_permission(Permission.VIEW_DASHBOARD)
def get_recent_threats():
    """Get recent threat detections"""
    try:
        # Generate sample threat data
        threats = []
        threat_types = ['Malware', 'Phishing', 'DDoS', 'Insider Threat', 'Ransomware']
        severities = ['Low', 'Medium', 'High', 'Critical']
        
        for i in range(random.randint(10, 25)):
            threat = {
                'threat_id': f'THREAT_{random.randint(1000, 9999)}',
                'timestamp': (datetime.now() - timedelta(hours=random.randint(0, 24))).isoformat(),
                'threat_type': random.choice(threat_types),
                'severity': random.choice(severities),
                'confidence': round(random.uniform(0.6, 0.95), 2),
                'source_ip': f'{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}',
                'target_ip': f'{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}',
                'status': random.choice(['Active', 'Blocked', 'Investigated', 'Contained']),
                'description': f'{random.choice(threat_types)} activity detected'
            }
            threats.append(threat)
        
        return jsonify({
            'success': True,
            'threats': threats,
            'count': len(threats)
        })
        
    except Exception as e:
        return jsonify({'error': f'Failed to get threats: {str(e)}'}), 500

# Threat Detection Endpoints
@app.route(f'{API_PREFIX}/threats/analyze', methods=['POST'])
@require_auth
@require_permission(Permission.MANAGE_INCIDENTS)
def analyze_threat():
    """Analyze threat data"""
    try:
        data = request.get_json()
        
        # Generate threat detection
        detection = threat_detector.generate_threat_detection(data)
        
        return jsonify({
            'success': True,
            'detection': {
                'threat_id': detection.threat_id,
                'attack_type': detection.attack_type.value,
                'severity': detection.severity.value,
                'confidence': detection.confidence,
                'risk_score': detection.risk_score,
                'description': detection.description,
                'indicators': detection.indicators,
                'recommended_actions': detection.recommended_actions,
                'timestamp': detection.timestamp.isoformat()
            }
        })
        
    except Exception as e:
        return jsonify({'error': f'Threat analysis failed: {str(e)}'}), 500

@app.route(f'{API_PREFIX}/threats/feed', methods=['GET'])
@require_auth
@require_permission(Permission.VIEW_THREAT_INTEL)
def get_threat_feed():
    """Get threat intelligence feed"""
    try:
        # Get feed type from query parameters
        feed_type = request.args.get('type', 'all')
        limit = int(request.args.get('limit', 50))
        
        # Generate threat feed data
        feed_data = []
        feed_types = ['malware_hashes', 'suspicious_domains', 'malicious_ips', 'vulnerabilities']
        
        for feed_type_name in feed_types:
            if feed_type == 'all' or feed_type == feed_type_name:
                indicators = ti_engine.fetch_threat_feed(ti_engine.threat_feeds.get(feed_type_name, list(ti_engine.threat_feeds.values())[0]))
                feed_data.extend(indicators[:limit//len(feed_types)])
        
        return jsonify({
            'success': True,
            'feed': feed_data,
            'count': len(feed_data),
            'timestamp': datetime.now().isoformat()
        })
        
    except Exception as e:
        return jsonify({'error': f'Failed to get threat feed: {str(e)}'}), 500

# Incident Management Endpoints
@app.route(f'{API_PREFIX}/incidents', methods=['GET'])
@require_auth
@require_permission(Permission.MANAGE_INCIDENTS)
def get_incidents():
    """Get incidents"""
    try:
        status = request.args.get('status', 'all')
        priority = request.args.get('priority', 'all')
        
        # Get incidents from engine
        incidents = list(incident_engine.active_incidents.values())
        
        # Filter by status
        if status != 'all':
            incidents = [i for i in incidents if i.status.value.lower() == status.lower()]
        
        # Filter by priority
        if priority != 'all':
            incidents = [i for i in incidents if i.priority.value.lower() == priority.lower()]
        
        # Convert to JSON format
        incidents_data = []
        for incident in incidents:
            incidents_data.append({
                'incident_id': incident.incident_id,
                'title': incident.title,
                'description': incident.description,
                'priority': incident.priority.value,
                'status': incident.status.value,
                'threat_type': incident.threat_type,
                'created_at': incident.created_at.isoformat(),
                'updated_at': incident.updated_at.isoformat(),
                'assigned_to': incident.assigned_to,
                'affected_assets': incident.affected_assets,
                'source_ip': incident.source_ip,
                'target_ip': incident.target_ip,
                'indicators': incident.indicators
            })
        
        return jsonify({
            'success': True,
            'incidents': incidents_data,
            'count': len(incidents_data)
        })
        
    except Exception as e:
        return jsonify({'error': f'Failed to get incidents: {str(e)}'}), 500

@app.route(f'{API_PREFIX}/incidents', methods=['POST'])
@require_auth
@require_permission(Permission.MANAGE_INCIDENTS)
def create_incident():
    """Create new incident"""
    try:
        data = request.get_json()
        
        # Create incident from threat data
        incident = incident_engine.create_incident(data)
        
        # Select and execute playbook
        playbook = incident_engine.select_playbook(incident)
        if playbook:
            actions = incident_engine.execute_playbook(incident, playbook)
            
            # Send notifications
            notifications = incident_engine.send_notifications(incident)
        
        return jsonify({
            'success': True,
            'incident': {
                'incident_id': incident.incident_id,
                'title': incident.title,
                'priority': incident.priority.value,
                'status': incident.status.value,
                'created_at': incident.created_at.isoformat()
            },
            'playbook_executed': playbook.name if playbook else None,
            'actions_taken': len(actions) if playbook else 0
        })
        
    except Exception as e:
        return jsonify({'error': f'Failed to create incident: {str(e)}'}), 500

@app.route(f'{API_PREFIX}/incidents/<incident_id>', methods=['GET'])
@require_auth
@require_permission(Permission.MANAGE_INCIDENTS)
def get_incident_details(incident_id):
    """Get incident details"""
    try:
        incident = incident_engine.active_incidents.get(incident_id)
        if not incident:
            return jsonify({'error': 'Incident not found'}), 404
        
        # Generate incident report
        report = incident_engine.generate_incident_report(incident)
        
        return jsonify({
            'success': True,
            'incident': report
        })
        
    except Exception as e:
        return jsonify({'error': f'Failed to get incident details: {str(e)}'}), 500

@app.route(f'{API_PREFIX}/incidents/<incident_id>/timeline', methods=['GET'])
@require_auth
@require_permission(Permission.MANAGE_INCIDENTS)
def get_incident_timeline(incident_id):
    """Get incident timeline"""
    try:
        incident = incident_engine.active_incidents.get(incident_id)
        if not incident:
            return jsonify({'error': 'Incident not found'}), 404
        
        timeline_data = []
        for entry in incident.timeline:
            timeline_data.append({
                'timestamp': entry['timestamp'].isoformat(),
                'action': entry['action'],
                'performed_by': entry['performed_by'],
                'details': entry['details']
            })
        
        return jsonify({
            'success': True,
            'timeline': timeline_data
        })
        
    except Exception as e:
        return jsonify({'error': f'Failed to get incident timeline: {str(e)}'}), 500

# User Management Endpoints
@app.route(f'{API_PREFIX}/users', methods=['GET'])
@require_auth
@require_permission(Permission.MANAGE_USERS)
def get_users():
    """Get all users"""
    try:
        users_data = []
        for user in auth_engine.users.values():
            users_data.append({
                'user_id': user.user_id,
                'username': user.username,
                'email': user.email,
                'full_name': user.full_name,
                'role': user.role.value,
                'status': user.status.value,
                'created_at': user.created_at.isoformat(),
                'last_login': user.last_login.isoformat() if user.last_login else None,
                'mfa_enabled': user.mfa_enabled
            })
        
        return jsonify({
            'success': True,
            'users': users_data,
            'count': len(users_data)
        })
        
    except Exception as e:
        return jsonify({'error': f'Failed to get users: {str(e)}'}), 500

@app.route(f'{API_PREFIX}/users', methods=['POST'])
@require_auth
@require_permission(Permission.MANAGE_USERS)
def create_user():
    """Create new user"""
    try:
        data = request.get_json()
        
        success, message = auth_engine.create_user(
            username=data['username'],
            email=data['email'],
            full_name=data['full_name'],
            role=UserRole(data['role']),
            password=data['password'],
            created_by=g.current_user.user_id
        )
        
        if success:
            return jsonify({'success': True, 'message': message})
        else:
            return jsonify({'error': message}), 400
            
    except Exception as e:
        return jsonify({'error': f'Failed to create user: {str(e)}'}), 500

@app.route(f'{API_PREFIX}/users/<user_id>/profile', methods=['PUT'])
@require_auth
def update_user_profile(user_id):
    """Update user profile"""
    try:
        # Check if user can update their own profile or has manage users permission
        if user_id != g.current_user.user_id and not auth_engine.check_permission(g.current_user.user_id, Permission.MANAGE_USERS):
            return jsonify({'error': 'Insufficient permissions'}), 403
        
        data = request.get_json()
        success, message = auth_engine.update_user_profile(user_id, data)
        
        if success:
            return jsonify({'success': True, 'message': message})
        else:
            return jsonify({'error': message}), 400
            
    except Exception as e:
        return jsonify({'error': f'Failed to update profile: {str(e)}'}), 500

# Analytics Endpoints
@app.route(f'{API_PREFIX}/analytics/threats', methods=['GET'])
@require_auth
@require_permission(Permission.VIEW_DASHBOARD)
def get_threat_analytics():
    """Get threat analytics"""
    try:
        # Generate analytics data
        analytics = {
            'threat_distribution': {
                'Malware': random.randint(20, 50),
                'Phishing': random.randint(15, 40),
                'DDoS': random.randint(5, 15),
                'Insider Threat': random.randint(3, 10),
                'Ransomware': random.randint(2, 8)
            },
            'severity_distribution': {
                'Critical': random.randint(2, 8),
                'High': random.randint(10, 25),
                'Medium': random.randint(20, 40),
                'Low': random.randint(30, 60)
            },
            'timeline_data': []
        }
        
        # Generate timeline data for last 7 days
        for i in range(7):
            date = datetime.now() - timedelta(days=6-i)
            analytics['timeline_data'].append({
                'date': date.strftime('%Y-%m-%d'),
                'threats': random.randint(10, 30),
                'incidents': random.randint(2, 8)
            })
        
        return jsonify({
            'success': True,
            'analytics': analytics
        })
        
    except Exception as e:
        return jsonify({'error': f'Failed to get threat analytics: {str(e)}'}), 500

@app.route(f'{API_PREFIX}/analytics/incidents', methods=['GET'])
@require_auth
@require_permission(Permission.MANAGE_INCIDENTS)
def get_incident_analytics():
    """Get incident analytics"""
    try:
        metrics = incident_engine.get_incident_metrics()
        
        return jsonify({
            'success': True,
            'analytics': metrics
        })
        
    except Exception as e:
        return jsonify({'error': f'Failed to get incident analytics: {str(e)}'}), 500

# System Status Endpoints
@app.route(f'{API_PREFIX}/system/status', methods=['GET'])
@require_auth
@require_permission(Permission.VIEW_DASHBOARD)
def get_system_status():
    """Get system status"""
    try:
        status = {
            'overall_status': 'operational',
            'components': {
                'threat_detection': {
                    'status': 'operational',
                    'uptime': '99.9%',
                    'last_update': datetime.now().isoformat()
                },
                'incident_response': {
                    'status': 'operational',
                    'active_incidents': len(incident_engine.active_incidents),
                    'response_time': '2.5 minutes'
                },
                'threat_intelligence': {
                    'status': 'operational',
                    'active_feeds': len([f for f in ti_engine.threat_feeds.values() if f.enabled]),
                    'last_update': datetime.now().isoformat()
                },
                'user_management': {
                    'status': 'operational',
                    'active_users': len([u for u in auth_engine.users.values() if u.status.value == 'active']),
                    'active_sessions': len(auth_engine.get_active_sessions())
                }
            },
            'timestamp': datetime.now().isoformat()
        }
        
        return jsonify({
            'success': True,
            'status': status
        })
        
    except Exception as e:
        return jsonify({'error': f'Failed to get system status: {str(e)}'}), 500

@app.route(f'{API_PREFIX}/system/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'version': API_VERSION,
        'timestamp': datetime.now().isoformat(),
        'uptime': '99.9%'
    })

# Static File Routes
@app.route('/')
def index():
    """Serve login page as the default page"""
    return send_file('login.html')

@app.route('/<path:filename>')
def serve_static(filename):
    """Serve static HTML files"""
    if os.path.exists(filename):
        return send_file(filename)
    return jsonify({'error': 'File not found'}), 404

# Error Handlers
@app.errorhandler(404)
def not_found(error):
    return jsonify({'error': 'Endpoint not found'}), 404

@app.errorhandler(405)
def method_not_allowed(error):
    return jsonify({'error': 'Method not allowed'}), 405

@app.errorhandler(500)
def internal_error(error):
    return jsonify({'error': 'Internal server error'}), 500

# Background Tasks
def background_threat_monitoring():
    """Background threat monitoring task"""
    while True:
        try:
            # Simulate threat detection
            sample_data = {
                'source_ip': f'{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}',
                'target_ip': f'{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}',
                'network_data': {
                    'packet_sizes': [64, 1500, 64, 1500],
                    'connections_per_minute': random.randint(50, 200),
                    'ports': [80, 443, 22],
                    'payload': 'GET /suspicious/path HTTP/1.1'
                }
            }
            
            # Detect threat
            detection = threat_detector.generate_threat_detection(sample_data)
            
            # Create incident if high severity
            if detection.severity.value in ['High', 'Critical']:
                incident = incident_engine.create_incident({
                    'threat_type': detection.attack_type.value,
                    'severity': detection.severity.value,
                    'description': detection.description,
                    'source_ip': detection.source_ip,
                    'target_ip': detection.target_ip,
                    'indicators': detection.indicators
                })
                
                # Execute playbook
                playbook = incident_engine.select_playbook(incident)
                if playbook:
                    incident_engine.execute_playbook(incident, playbook)
            
            time.sleep(30)  # Check every 30 seconds
            
        except Exception as e:
            print(f"Background monitoring error: {e}")
            time.sleep(60)

def start_background_tasks():
    """Start background monitoring tasks"""
    threat_thread = threading.Thread(target=background_threat_monitoring, daemon=True)
    threat_thread.start()

if __name__ == '__main__':
    # Create default admin user
    auth_engine.create_user(
        username="admin",
        email="admin@smartsoc.com",
        full_name="System Administrator",
        role=UserRole.ADMIN,
        password="Admin123!@#",
        created_by="system"
    )
    
    # Start background tasks
    start_background_tasks()
    
    print("🚀 Starting SmartSOC Pro API Server")
    print(f"📊 API Version: {API_VERSION}")
    print("🔐 Authentication: Enabled")
    print("🛡️ Security Features: Active")
    print("📡 Background Monitoring: Running")
    print("🌐 Server: http://localhost:5000")
    
    app.run(host='0.0.0.0', port=5000, debug=True)