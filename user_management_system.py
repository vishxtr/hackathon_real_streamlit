#!/usr/bin/env python3
"""
Advanced User Management and Authentication System
Enterprise-grade security with role-based access control
"""

import hashlib
import secrets
import time
import json
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass, asdict
from enum import Enum
import jwt
import bcrypt
import pyotp
import qrcode
from io import BytesIO
import base64

class UserRole(Enum):
    ADMIN = "admin"
    SECURITY_ANALYST = "security_analyst"
    INCIDENT_RESPONDER = "incident_responder"
    THREAT_INTEL_ANALYST = "threat_intel_analyst"
    SOC_MANAGER = "soc_manager"
    READ_ONLY = "read_only"

class UserStatus(Enum):
    ACTIVE = "active"
    INACTIVE = "inactive"
    SUSPENDED = "suspended"
    PENDING_ACTIVATION = "pending_activation"

class Permission(Enum):
    VIEW_DASHBOARD = "view_dashboard"
    MANAGE_INCIDENTS = "manage_incidents"
    VIEW_THREAT_INTEL = "view_threat_intel"
    MANAGE_USERS = "manage_users"
    CONFIGURE_SYSTEM = "configure_system"
    EXPORT_DATA = "export_data"
    ACCESS_API = "access_api"
    MANAGE_PLAYBOOKS = "manage_playbooks"
    VIEW_LOGS = "view_logs"
    MANAGE_FEEDS = "manage_feeds"

@dataclass
class User:
    """User data structure"""
    user_id: str
    username: str
    email: str
    full_name: str
    role: UserRole
    status: UserStatus
    created_at: datetime
    last_login: Optional[datetime]
    password_hash: str
    mfa_secret: Optional[str]
    mfa_enabled: bool
    failed_login_attempts: int
    locked_until: Optional[datetime]
    permissions: List[Permission]
    profile_data: Dict[str, Any]

@dataclass
class Session:
    """User session data structure"""
    session_id: str
    user_id: str
    created_at: datetime
    expires_at: datetime
    ip_address: str
    user_agent: str
    is_active: bool
    last_activity: datetime

@dataclass
class AuditLog:
    """Audit log entry"""
    log_id: str
    user_id: str
    action: str
    resource: str
    timestamp: datetime
    ip_address: str
    user_agent: str
    success: bool
    details: Dict[str, Any]

class AuthenticationEngine:
    """Advanced authentication and user management system"""
    
    def __init__(self):
        self.users = {}
        self.sessions = {}
        self.audit_logs = []
        self.role_permissions = self._initialize_role_permissions()
        self.jwt_secret = self._generate_jwt_secret()
        self.password_policy = self._get_password_policy()
        self.login_attempts = {}
        self.blocked_ips = set()
        
    def _initialize_role_permissions(self) -> Dict[UserRole, List[Permission]]:
        """Initialize role-based permissions"""
        return {
            UserRole.ADMIN: [
                Permission.VIEW_DASHBOARD,
                Permission.MANAGE_INCIDENTS,
                Permission.VIEW_THREAT_INTEL,
                Permission.MANAGE_USERS,
                Permission.CONFIGURE_SYSTEM,
                Permission.EXPORT_DATA,
                Permission.ACCESS_API,
                Permission.MANAGE_PLAYBOOKS,
                Permission.VIEW_LOGS,
                Permission.MANAGE_FEEDS
            ],
            UserRole.SOC_MANAGER: [
                Permission.VIEW_DASHBOARD,
                Permission.MANAGE_INCIDENTS,
                Permission.VIEW_THREAT_INTEL,
                Permission.EXPORT_DATA,
                Permission.ACCESS_API,
                Permission.MANAGE_PLAYBOOKS,
                Permission.VIEW_LOGS
            ],
            UserRole.SECURITY_ANALYST: [
                Permission.VIEW_DASHBOARD,
                Permission.MANAGE_INCIDENTS,
                Permission.VIEW_THREAT_INTEL,
                Permission.EXPORT_DATA,
                Permission.ACCESS_API,
                Permission.VIEW_LOGS
            ],
            UserRole.INCIDENT_RESPONDER: [
                Permission.VIEW_DASHBOARD,
                Permission.MANAGE_INCIDENTS,
                Permission.VIEW_LOGS
            ],
            UserRole.THREAT_INTEL_ANALYST: [
                Permission.VIEW_DASHBOARD,
                Permission.VIEW_THREAT_INTEL,
                Permission.MANAGE_FEEDS,
                Permission.VIEW_LOGS
            ],
            UserRole.READ_ONLY: [
                Permission.VIEW_DASHBOARD,
                Permission.VIEW_THREAT_INTEL,
                Permission.VIEW_LOGS
            ]
        }
    
    def _generate_jwt_secret(self) -> str:
        """Generate JWT secret key"""
        return secrets.token_urlsafe(32)
    
    def _get_password_policy(self) -> Dict[str, Any]:
        """Get password policy requirements"""
        return {
            "min_length": 12,
            "require_uppercase": True,
            "require_lowercase": True,
            "require_numbers": True,
            "require_special_chars": True,
            "max_age_days": 90,
            "history_count": 5,
            "lockout_attempts": 5,
            "lockout_duration_minutes": 30
        }
    
    def create_user(self, username: str, email: str, full_name: str, 
                   role: UserRole, password: str, created_by: str) -> Tuple[bool, str]:
        """Create new user account"""
        try:
            # Validate input
            if not self._validate_username(username):
                return False, "Invalid username format"
            
            if not self._validate_email(email):
                return False, "Invalid email format"
            
            if not self._validate_password(password):
                return False, "Password does not meet policy requirements"
            
            # Check if user already exists
            if self._user_exists(username, email):
                return False, "User already exists"
            
            # Generate user ID
            user_id = self._generate_user_id()
            
            # Hash password
            password_hash = self._hash_password(password)
            
            # Generate MFA secret
            mfa_secret = pyotp.random_base32()
            
            # Create user
            user = User(
                user_id=user_id,
                username=username,
                email=email,
                full_name=full_name,
                role=role,
                status=UserStatus.PENDING_ACTIVATION,
                created_at=datetime.now(),
                last_login=None,
                password_hash=password_hash,
                mfa_secret=mfa_secret,
                mfa_enabled=False,
                failed_login_attempts=0,
                locked_until=None,
                permissions=self.role_permissions[role],
                profile_data={
                    "department": "",
                    "phone": "",
                    "timezone": "UTC",
                    "preferences": {
                        "theme": "dark",
                        "notifications": True,
                        "dashboard_layout": "default"
                    }
                }
            )
            
            # Store user
            self.users[user_id] = user
            
            # Log creation
            self._log_audit_event(
                user_id=created_by,
                action="create_user",
                resource=f"user:{user_id}",
                success=True,
                details={"new_user": username, "role": role.value}
            )
            
            return True, f"User {username} created successfully"
            
        except Exception as e:
            self._log_audit_event(
                user_id=created_by,
                action="create_user",
                resource="user:unknown",
                success=False,
                details={"error": str(e)}
            )
            return False, f"Error creating user: {str(e)}"
    
    def authenticate_user(self, username: str, password: str, 
                         mfa_code: Optional[str], ip_address: str, 
                         user_agent: str) -> Tuple[bool, Optional[str], Optional[str]]:
        """Authenticate user with MFA"""
        try:
            # Check IP blocking
            if ip_address in self.blocked_ips:
                return False, None, "IP address is blocked"
            
            # Find user
            user = self._find_user_by_username(username)
            if not user:
                self._log_failed_login(username, ip_address, user_agent, "User not found")
                return False, None, "Invalid credentials"
            
            # Check account status
            if user.status != UserStatus.ACTIVE:
                self._log_failed_login(username, ip_address, user_agent, "Account not active")
                return False, None, "Account is not active"
            
            # Check account lockout
            if user.locked_until and user.locked_until > datetime.now():
                self._log_failed_login(username, ip_address, user_agent, "Account locked")
                return False, None, "Account is temporarily locked"
            
            # Verify password
            if not self._verify_password(password, user.password_hash):
                self._handle_failed_login(user, ip_address, user_agent)
                return False, None, "Invalid credentials"
            
            # Verify MFA if enabled
            if user.mfa_enabled:
                if not mfa_code:
                    return False, None, "MFA code required"
                
                if not self._verify_mfa_code(mfa_code, user.mfa_secret):
                    self._log_failed_login(username, ip_address, user_agent, "Invalid MFA code")
                    return False, None, "Invalid MFA code"
            
            # Reset failed login attempts
            user.failed_login_attempts = 0
            user.locked_until = None
            user.last_login = datetime.now()
            
            # Create session
            session_id = self._create_session(user.user_id, ip_address, user_agent)
            
            # Log successful login
            self._log_audit_event(
                user_id=user.user_id,
                action="login",
                resource="system",
                success=True,
                details={"ip_address": ip_address, "user_agent": user_agent}
            )
            
            return True, session_id, "Authentication successful"
            
        except Exception as e:
            self._log_failed_login(username, ip_address, user_agent, f"Error: {str(e)}")
            return False, None, f"Authentication error: {str(e)}"
    
    def _validate_username(self, username: str) -> bool:
        """Validate username format"""
        if len(username) < 3 or len(username) > 30:
            return False
        
        if not username.replace("_", "").replace("-", "").isalnum():
            return False
        
        return True
    
    def _validate_email(self, email: str) -> bool:
        """Validate email format"""
        import re
        pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        return re.match(pattern, email) is not None
    
    def _validate_password(self, password: str) -> bool:
        """Validate password against policy"""
        policy = self.password_policy
        
        if len(password) < policy["min_length"]:
            return False
        
        if policy["require_uppercase"] and not any(c.isupper() for c in password):
            return False
        
        if policy["require_lowercase"] and not any(c.islower() for c in password):
            return False
        
        if policy["require_numbers"] and not any(c.isdigit() for c in password):
            return False
        
        if policy["require_special_chars"] and not any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in password):
            return False
        
        return True
    
    def _user_exists(self, username: str, email: str) -> bool:
        """Check if user already exists"""
        for user in self.users.values():
            if user.username == username or user.email == email:
                return True
        return False
    
    def _generate_user_id(self) -> str:
        """Generate unique user ID"""
        return f"USER_{secrets.token_urlsafe(8)}"
    
    def _hash_password(self, password: str) -> str:
        """Hash password using bcrypt"""
        salt = bcrypt.gensalt()
        return bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')
    
    def _verify_password(self, password: str, password_hash: str) -> bool:
        """Verify password against hash"""
        return bcrypt.checkpw(password.encode('utf-8'), password_hash.encode('utf-8'))
    
    def _find_user_by_username(self, username: str) -> Optional[User]:
        """Find user by username"""
        for user in self.users.values():
            if user.username == username:
                return user
        return None
    
    def _verify_mfa_code(self, code: str, secret: str) -> bool:
        """Verify MFA TOTP code"""
        totp = pyotp.TOTP(secret)
        return totp.verify(code, valid_window=1)
    
    def _handle_failed_login(self, user: User, ip_address: str, user_agent: str):
        """Handle failed login attempt"""
        user.failed_login_attempts += 1
        
        # Check if account should be locked
        if user.failed_login_attempts >= self.password_policy["lockout_attempts"]:
            lockout_duration = timedelta(minutes=self.password_policy["lockout_duration_minutes"])
            user.locked_until = datetime.now() + lockout_duration
            
            # Log account lockout
            self._log_audit_event(
                user_id=user.user_id,
                action="account_locked",
                resource="account",
                success=False,
                details={
                    "reason": "too_many_failed_attempts",
                    "ip_address": ip_address,
                    "attempts": user.failed_login_attempts
                }
            )
        
        # Track login attempts by IP
        if ip_address not in self.login_attempts:
            self.login_attempts[ip_address] = []
        
        self.login_attempts[ip_address].append(datetime.now())
        
        # Block IP if too many attempts
        recent_attempts = [
            attempt for attempt in self.login_attempts[ip_address]
            if attempt > datetime.now() - timedelta(minutes=15)
        ]
        
        if len(recent_attempts) >= 10:
            self.blocked_ips.add(ip_address)
            self._log_audit_event(
                user_id="system",
                action="ip_blocked",
                resource=f"ip:{ip_address}",
                success=False,
                details={"reason": "too_many_failed_attempts", "attempts": len(recent_attempts)}
            )
    
    def _log_failed_login(self, username: str, ip_address: str, user_agent: str, reason: str):
        """Log failed login attempt"""
        self._log_audit_event(
            user_id="unknown",
            action="login_failed",
            resource="system",
            success=False,
            details={
                "username": username,
                "ip_address": ip_address,
                "user_agent": user_agent,
                "reason": reason
            }
        )
    
    def _create_session(self, user_id: str, ip_address: str, user_agent: str) -> str:
        """Create user session"""
        session_id = secrets.token_urlsafe(32)
        expires_at = datetime.now() + timedelta(hours=8)
        
        session = Session(
            session_id=session_id,
            user_id=user_id,
            created_at=datetime.now(),
            expires_at=expires_at,
            ip_address=ip_address,
            user_agent=user_agent,
            is_active=True,
            last_activity=datetime.now()
        )
        
        self.sessions[session_id] = session
        return session_id
    
    def validate_session(self, session_id: str) -> Tuple[bool, Optional[User]]:
        """Validate user session"""
        if session_id not in self.sessions:
            return False, None
        
        session = self.sessions[session_id]
        
        # Check if session is expired
        if session.expires_at < datetime.now():
            self.sessions.pop(session_id, None)
            return False, None
        
        # Check if session is active
        if not session.is_active:
            return False, None
        
        # Update last activity
        session.last_activity = datetime.now()
        
        # Get user
        user = self.users.get(session.user_id)
        if not user or user.status != UserStatus.ACTIVE:
            return False, None
        
        return True, user
    
    def logout_user(self, session_id: str) -> bool:
        """Logout user and invalidate session"""
        if session_id in self.sessions:
            session = self.sessions[session_id]
            session.is_active = False
            
            # Log logout
            self._log_audit_event(
                user_id=session.user_id,
                action="logout",
                resource="system",
                success=True,
                details={"session_id": session_id}
            )
            
            return True
        
        return False
    
    def enable_mfa(self, user_id: str, mfa_code: str) -> Tuple[bool, str]:
        """Enable MFA for user"""
        user = self.users.get(user_id)
        if not user:
            return False, "User not found"
        
        if not self._verify_mfa_code(mfa_code, user.mfa_secret):
            return False, "Invalid MFA code"
        
        user.mfa_enabled = True
        
        self._log_audit_event(
            user_id=user_id,
            action="enable_mfa",
            resource="account",
            success=True,
            details={}
        )
        
        return True, "MFA enabled successfully"
    
    def disable_mfa(self, user_id: str, password: str) -> Tuple[bool, str]:
        """Disable MFA for user"""
        user = self.users.get(user_id)
        if not user:
            return False, "User not found"
        
        if not self._verify_password(password, user.password_hash):
            return False, "Invalid password"
        
        user.mfa_enabled = False
        
        self._log_audit_event(
            user_id=user_id,
            action="disable_mfa",
            resource="account",
            success=True,
            details={}
        )
        
        return True, "MFA disabled successfully"
    
    def generate_mfa_qr_code(self, user_id: str) -> str:
        """Generate QR code for MFA setup"""
        user = self.users.get(user_id)
        if not user:
            return ""
        
        # Generate TOTP URI
        totp_uri = pyotp.totp.TOTP(user.mfa_secret).provisioning_uri(
            name=user.email,
            issuer_name="SmartSOC Pro"
        )
        
        # Generate QR code
        qr = qrcode.QRCode(version=1, box_size=10, border=5)
        qr.add_data(totp_uri)
        qr.make(fit=True)
        
        # Convert to base64
        img = qr.make_image(fill_color="black", back_color="white")
        buffer = BytesIO()
        img.save(buffer, format='PNG')
        img_str = base64.b64encode(buffer.getvalue()).decode()
        
        return f"data:image/png;base64,{img_str}"
    
    def change_password(self, user_id: str, current_password: str, 
                       new_password: str) -> Tuple[bool, str]:
        """Change user password"""
        user = self.users.get(user_id)
        if not user:
            return False, "User not found"
        
        # Verify current password
        if not self._verify_password(current_password, user.password_hash):
            return False, "Current password is incorrect"
        
        # Validate new password
        if not self._validate_password(new_password):
            return False, "New password does not meet policy requirements"
        
        # Hash new password
        new_password_hash = self._hash_password(new_password)
        user.password_hash = new_password_hash
        
        # Reset failed login attempts
        user.failed_login_attempts = 0
        user.locked_until = None
        
        # Log password change
        self._log_audit_event(
            user_id=user_id,
            action="change_password",
            resource="account",
            success=True,
            details={}
        )
        
        return True, "Password changed successfully"
    
    def reset_password(self, email: str) -> Tuple[bool, str]:
        """Reset user password"""
        user = self._find_user_by_email(email)
        if not user:
            return False, "User not found"
        
        # Generate temporary password
        temp_password = secrets.token_urlsafe(12)
        user.password_hash = self._hash_password(temp_password)
        user.status = UserStatus.PENDING_ACTIVATION
        
        # Log password reset
        self._log_audit_event(
            user_id=user.user_id,
            action="reset_password",
            resource="account",
            success=True,
            details={"email": email}
        )
        
        # In a real system, you would send this via email
        return True, f"Temporary password: {temp_password}"
    
    def _find_user_by_email(self, email: str) -> Optional[User]:
        """Find user by email"""
        for user in self.users.values():
            if user.email == email:
                return user
        return None
    
    def update_user_profile(self, user_id: str, profile_data: Dict[str, Any]) -> Tuple[bool, str]:
        """Update user profile"""
        user = self.users.get(user_id)
        if not user:
            return False, "User not found"
        
        # Update profile data
        user.profile_data.update(profile_data)
        
        # Log profile update
        self._log_audit_event(
            user_id=user_id,
            action="update_profile",
            resource="account",
            success=True,
            details={"updated_fields": list(profile_data.keys())}
        )
        
        return True, "Profile updated successfully"
    
    def check_permission(self, user_id: str, permission: Permission) -> bool:
        """Check if user has specific permission"""
        user = self.users.get(user_id)
        if not user:
            return False
        
        return permission in user.permissions
    
    def get_user_permissions(self, user_id: str) -> List[Permission]:
        """Get user permissions"""
        user = self.users.get(user_id)
        if not user:
            return []
        
        return user.permissions
    
    def _log_audit_event(self, user_id: str, action: str, resource: str, 
                        success: bool, details: Dict[str, Any]):
        """Log audit event"""
        log_entry = AuditLog(
            log_id=f"LOG_{secrets.token_urlsafe(8)}",
            user_id=user_id,
            action=action,
            resource=resource,
            timestamp=datetime.now(),
            ip_address="127.0.0.1",  # In real system, get from request
            user_agent="SmartSOC Pro",  # In real system, get from request
            success=success,
            details=details
        )
        
        self.audit_logs.append(log_entry)
    
    def get_audit_logs(self, user_id: Optional[str] = None, 
                      action: Optional[str] = None,
                      start_date: Optional[datetime] = None,
                      end_date: Optional[datetime] = None) -> List[AuditLog]:
        """Get audit logs with filters"""
        logs = self.audit_logs
        
        if user_id:
            logs = [log for log in logs if log.user_id == user_id]
        
        if action:
            logs = [log for log in logs if log.action == action]
        
        if start_date:
            logs = [log for log in logs if log.timestamp >= start_date]
        
        if end_date:
            logs = [log for log in logs if log.timestamp <= end_date]
        
        return sorted(logs, key=lambda x: x.timestamp, reverse=True)
    
    def get_active_sessions(self) -> List[Session]:
        """Get all active sessions"""
        return [
            session for session in self.sessions.values()
            if session.is_active and session.expires_at > datetime.now()
        ]
    
    def terminate_session(self, session_id: str, terminated_by: str) -> bool:
        """Terminate user session"""
        if session_id in self.sessions:
            session = self.sessions[session_id]
            session.is_active = False
            
            # Log session termination
            self._log_audit_event(
                user_id=terminated_by,
                action="terminate_session",
                resource=f"session:{session_id}",
                success=True,
                details={"target_user": session.user_id}
            )
            
            return True
        
        return False
    
    def get_user_statistics(self) -> Dict[str, Any]:
        """Get user management statistics"""
        total_users = len(self.users)
        active_users = len([u for u in self.users.values() if u.status == UserStatus.ACTIVE])
        mfa_enabled = len([u for u in self.users.values() if u.mfa_enabled])
        active_sessions = len(self.get_active_sessions())
        
        # Role distribution
        role_counts = {}
        for user in self.users.values():
            role_counts[user.role.value] = role_counts.get(user.role.value, 0) + 1
        
        return {
            "total_users": total_users,
            "active_users": active_users,
            "inactive_users": total_users - active_users,
            "mfa_enabled": mfa_enabled,
            "mfa_adoption_rate": (mfa_enabled / total_users * 100) if total_users > 0 else 0,
            "active_sessions": active_sessions,
            "role_distribution": role_counts,
            "blocked_ips": len(self.blocked_ips),
            "failed_login_attempts": sum(u.failed_login_attempts for u in self.users.values())
        }

def main():
    """Test the authentication system"""
    auth = AuthenticationEngine()
    
    # Create admin user
    success, message = auth.create_user(
        username="admin",
        email="admin@smartsoc.com",
        full_name="System Administrator",
        role=UserRole.ADMIN,
        password="Admin123!@#",
        created_by="system"
    )
    print(f"Create admin user: {success} - {message}")
    
    # Create security analyst user
    success, message = auth.create_user(
        username="analyst1",
        email="analyst1@smartsoc.com",
        full_name="Security Analyst",
        role=UserRole.SECURITY_ANALYST,
        password="Analyst123!@#",
        created_by="admin"
    )
    print(f"Create analyst user: {success} - {message}")
    
    # Authenticate user
    success, session_id, message = auth.authenticate_user(
        username="admin",
        password="Admin123!@#",
        mfa_code=None,
        ip_address="192.168.1.100",
        user_agent="Mozilla/5.0"
    )
    print(f"Authentication: {success} - {message}")
    
    if success:
        # Validate session
        valid, user = auth.validate_session(session_id)
        print(f"Session validation: {valid} - {user.username if user else 'None'}")
        
        # Check permissions
        has_permission = auth.check_permission(user.user_id, Permission.MANAGE_USERS)
        print(f"Has manage users permission: {has_permission}")
        
        # Generate MFA QR code
        qr_code = auth.generate_mfa_qr_code(user.user_id)
        print(f"MFA QR code generated: {len(qr_code) > 0}")
    
    # Get statistics
    stats = auth.get_user_statistics()
    print(f"User statistics: {stats}")
    
    # Get audit logs
    logs = auth.get_audit_logs()
    print(f"Audit logs: {len(logs)} entries")

if __name__ == "__main__":
    main()