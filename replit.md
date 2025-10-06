# SmartSOC Pro - Security Operations Center

## Project Overview
SmartSOC Pro is a comprehensive Security Operations Center (SOC) platform featuring advanced threat detection, incident response automation, and real-time security monitoring. This project has been configured to run seamlessly in the Replit environment.

## Quick Start

### Login Credentials
The login page automatically fills in the default credentials:
- **Username**: admin
- **Password**: admin123
- **MFA Code** (if requested): 123456

Simply click "Sign In" to access the dashboard.

### Accessing the Application
The application is configured to run automatically. Just click the webview or visit the URL shown in the Replit interface to access the login page.

## Project Structure

### Main Components
- **api_server.py** - Main Flask API server that serves both the API endpoints and static HTML files
- **login.html** - Login page with auto-filled credentials
- **index.html** - Main dashboard interface
- **threat_detection_engine.py** - AI-powered threat detection
- **incident_response_engine.py** - Automated incident response
- **user_management_system.py** - User authentication and authorization

### Frontend Pages
- `login.html` - Authentication page (default landing page)
- `index.html` - Main dashboard with real-time metrics
- `threats.html` - Threat monitoring interface
- `incidents.html` - Incident management
- `intelligence.html` - Threat intelligence feeds
- `analytics.html` - Analytics and reporting
- `users.html` - User management
- `settings.html` - System settings

## Technical Details

### Server Configuration
- **Host**: 0.0.0.0 (accessible from Replit proxy)
- **Port**: 5000
- **Framework**: Flask with CORS enabled
- **API Version**: v2.1

### API Endpoints
All API endpoints are prefixed with `/api/v2.1/`:
- `/auth/login` - User authentication
- `/dashboard/metrics` - Real-time dashboard metrics
- `/threats/analyze` - Threat analysis
- `/incidents` - Incident management
- `/users` - User management

### Deployment
The project is configured for Replit's autoscale deployment using Gunicorn as the production WSGI server.

## Features

### Auto-Fill Login
The login page automatically fills in the default admin credentials for quick access during demos and testing.

### Real-Time Monitoring
- Live threat detection
- System health monitoring
- Automated incident response
- Real-time notifications

### Security Features
- Multi-factor authentication (2FA)
- Role-based access control
- Session management
- Audit logging

## Development

### Running Locally
The server starts automatically with the Replit workflow. To restart manually:
```bash
python api_server.py
```

### Dependencies
All required Python packages are installed automatically. Key dependencies:
- Flask 2.3.3
- Streamlit 1.28.0
- scikit-learn 1.3.0
- pandas 2.1.0

## Notes
- The project uses simulated data for demonstration purposes
- Background monitoring tasks run automatically when the server starts
- The application creates a default admin user on startup
