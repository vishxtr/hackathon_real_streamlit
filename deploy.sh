#!/bin/bash
"""
SmartSOC Pro - Complete Deployment Script
Automated deployment for the cybersecurity platform
"""

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Configuration
PROJECT_NAME="smartsoc-pro"
PYTHON_VERSION="3.8"
API_PORT=5000
FRONTEND_PORT=8080
DATABASE_URL="sqlite:///smartsoc.db"

# Function to print colored output
print_status() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

print_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Function to check if command exists
command_exists() {
    command -v "$1" >/dev/null 2>&1
}

# Function to check Python version
check_python_version() {
    if command_exists python3; then
        PYTHON_VER=$(python3 -c 'import sys; print(".".join(map(str, sys.version_info[:2])))')
        if [[ $(echo "$PYTHON_VER >= $PYTHON_VERSION" | bc -l) -eq 1 ]]; then
            print_success "Python $PYTHON_VER found"
            return 0
        else
            print_error "Python $PYTHON_VERSION or higher required. Found: $PYTHON_VER"
            return 1
        fi
    else
        print_error "Python3 not found"
        return 1
    fi
}

# Function to install system dependencies
install_system_dependencies() {
    print_status "Installing system dependencies..."
    
    if [[ "$OSTYPE" == "linux-gnu"* ]]; then
        # Ubuntu/Debian
        if command_exists apt-get; then
            sudo apt-get update
            sudo apt-get install -y python3 python3-pip python3-venv python3-dev \
                build-essential libssl-dev libffi-dev libxml2-dev libxslt1-dev \
                zlib1g-dev libjpeg-dev libpng-dev libfreetype6-dev \
                curl wget git bc
        # CentOS/RHEL
        elif command_exists yum; then
            sudo yum update -y
            sudo yum install -y python3 python3-pip python3-devel \
                gcc gcc-c++ openssl-devel libffi-devel libxml2-devel \
                libxslt-devel zlib-devel libjpeg-devel libpng-devel \
                freetype-devel curl wget git bc
        # Arch Linux
        elif command_exists pacman; then
            sudo pacman -Syu --noconfirm
            sudo pacman -S --noconfirm python python-pip \
                base-devel openssl libffi libxml2 libxslt \
                zlib libjpeg-turbo libpng freetype2 \
                curl wget git bc
        else
            print_error "Unsupported Linux distribution"
            exit 1
        fi
    elif [[ "$OSTYPE" == "darwin"* ]]; then
        # macOS
        if command_exists brew; then
            brew update
            brew install python3 openssl libffi libxml2 libxslt \
                zlib libjpeg libpng freetype curl wget git bc
        else
            print_error "Homebrew not found. Please install Homebrew first."
            exit 1
        fi
    else
        print_error "Unsupported operating system: $OSTYPE"
        exit 1
    fi
    
    print_success "System dependencies installed"
}

# Function to create virtual environment
create_virtual_environment() {
    print_status "Creating virtual environment..."
    
    if [ -d "venv" ]; then
        print_warning "Virtual environment already exists. Removing..."
        rm -rf venv
    fi
    
    python3 -m venv venv
    source venv/bin/activate
    
    # Upgrade pip
    pip install --upgrade pip setuptools wheel
    
    print_success "Virtual environment created"
}

# Function to install Python dependencies
install_python_dependencies() {
    print_status "Installing Python dependencies..."
    
    source venv/bin/activate
    
    # Create requirements.txt if it doesn't exist
    cat > requirements.txt << EOF
# Core Framework
Flask==2.3.3
Flask-CORS==4.0.0
Werkzeug==2.3.7

# Data Processing
pandas==2.1.0
numpy==1.24.0
scikit-learn==1.3.0

# Authentication & Security
PyJWT==2.8.0
bcrypt==4.0.1
pyotp==2.9.0
qrcode==7.4.2

# HTTP Requests
requests==2.31.0

# Data Visualization
plotly==5.17.0

# Streamlit (for dashboard)
streamlit==1.28.0

# Development Tools
pytest==7.4.0
pytest-cov==4.1.0
black==23.7.0
flake8==6.0.0

# Production Server
gunicorn==21.2.0
EOF

    pip install -r requirements.txt
    
    print_success "Python dependencies installed"
}

# Function to create project structure
create_project_structure() {
    print_status "Creating project structure..."
    
    mkdir -p {logs,data,config,static,templates}
    mkdir -p {backup,scripts,tests}
    
    # Create configuration files
    cat > config/config.py << EOF
import os

class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'dev-secret-key-change-in-production'
    DATABASE_URL = os.environ.get('DATABASE_URL') or 'sqlite:///smartsoc.db'
    API_VERSION = 'v2.1'
    DEBUG = os.environ.get('FLASK_DEBUG', 'False').lower() == 'true'
    
    # Security settings
    JWT_SECRET_KEY = os.environ.get('JWT_SECRET_KEY') or 'jwt-secret-key'
    JWT_ACCESS_TOKEN_EXPIRES = 3600  # 1 hour
    
    # Threat detection settings
    THREAT_DETECTION_ENABLED = True
    AUTO_RESPONSE_ENABLED = True
    
    # Logging
    LOG_LEVEL = os.environ.get('LOG_LEVEL', 'INFO')
    LOG_FILE = 'logs/smartsoc.log'
    
    # API settings
    API_RATE_LIMIT = '1000 per hour'
    CORS_ORIGINS = ['http://localhost:3000', 'http://localhost:8080']
EOF

    # Create environment file
    cat > .env << EOF
# SmartSOC Pro Environment Configuration
FLASK_APP=api_server.py
FLASK_ENV=production
SECRET_KEY=$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')
JWT_SECRET_KEY=$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')
DATABASE_URL=sqlite:///smartsoc.db
LOG_LEVEL=INFO

# API Configuration
API_PORT=5000
FRONTEND_PORT=8080

# Security Settings
ENABLE_MFA=true
PASSWORD_MIN_LENGTH=12
SESSION_TIMEOUT=3600

# Threat Detection
THREAT_DETECTION_ENABLED=true
AUTO_RESPONSE_ENABLED=true
THREAT_FEED_UPDATE_INTERVAL=300

# Notification Settings
EMAIL_NOTIFICATIONS=true
SMS_NOTIFICATIONS=false
SLACK_NOTIFICATIONS=false
EOF

    print_success "Project structure created"
}

# Function to create systemd service
create_systemd_service() {
    print_status "Creating systemd service..."
    
    cat > smartsoc-pro.service << EOF
[Unit]
Description=SmartSOC Pro Security Operations Center
After=network.target

[Service]
Type=simple
User=www-data
Group=www-data
WorkingDirectory=$(pwd)
Environment=PATH=$(pwd)/venv/bin
EnvironmentFile=$(pwd)/.env
ExecStart=$(pwd)/venv/bin/gunicorn --bind 0.0.0.0:5000 --workers 4 api_server:app
ExecReload=/bin/kill -s HUP \$MAINPID
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF

    print_success "Systemd service created"
}

# Function to create startup script
create_startup_script() {
    print_status "Creating startup script..."
    
    cat > start_smartsoc.sh << 'EOF'
#!/bin/bash
# SmartSOC Pro Startup Script

set -e

# Colors
GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m'

echo -e "${BLUE}🛡️  Starting SmartSOC Pro Security Operations Center${NC}"

# Check if virtual environment exists
if [ ! -d "venv" ]; then
    echo "Virtual environment not found. Please run deploy.sh first."
    exit 1
fi

# Activate virtual environment
source venv/bin/activate

# Check if API server is already running
if pgrep -f "api_server.py" > /dev/null; then
    echo "API server is already running. Stopping..."
    pkill -f "api_server.py"
    sleep 2
fi

# Start API server in background
echo -e "${GREEN}🚀 Starting API server...${NC}"
nohup python api_server.py > logs/api.log 2>&1 &
API_PID=$!

# Wait for API server to start
sleep 5

# Check if API server started successfully
if ! pgrep -f "api_server.py" > /dev/null; then
    echo "Failed to start API server. Check logs/api.log for details."
    exit 1
fi

echo -e "${GREEN}✅ API server started successfully (PID: $API_PID)${NC}"
echo -e "${BLUE}📊 Dashboard: http://localhost:5000${NC}"
echo -e "${BLUE}🔗 API: http://localhost:5000/api/v2.1${NC}"
echo -e "${BLUE}📋 Frontend: Open frontend.html in your browser${NC}"

# Save PID for stop script
echo $API_PID > smartsoc.pid

echo -e "${GREEN}🎉 SmartSOC Pro is now running!${NC}"
EOF

    chmod +x start_smartsoc.sh
    
    cat > stop_smartsoc.sh << 'EOF'
#!/bin/bash
# SmartSOC Pro Stop Script

echo "🛑 Stopping SmartSOC Pro..."

# Stop API server
if [ -f "smartsoc.pid" ]; then
    PID=$(cat smartsoc.pid)
    if kill -0 $PID 2>/dev/null; then
        kill $PID
        echo "✅ API server stopped (PID: $PID)"
    else
        echo "⚠️  API server was not running"
    fi
    rm -f smartsoc.pid
else
    # Try to find and kill by process name
    if pgrep -f "api_server.py" > /dev/null; then
        pkill -f "api_server.py"
        echo "✅ API server stopped"
    else
        echo "⚠️  API server was not running"
    fi
fi

echo "🎉 SmartSOC Pro stopped successfully"
EOF

    chmod +x stop_smartsoc.sh
    
    print_success "Startup scripts created"
}

# Function to create monitoring script
create_monitoring_script() {
    print_status "Creating monitoring script..."
    
    cat > monitor_smartsoc.sh << 'EOF'
#!/bin/bash
# SmartSOC Pro Monitoring Script

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

echo -e "${BLUE}📊 SmartSOC Pro System Monitor${NC}"
echo "=================================="

# Check API server status
if pgrep -f "api_server.py" > /dev/null; then
    echo -e "${GREEN}✅ API Server: Running${NC}"
    
    # Get API server PID and memory usage
    PID=$(pgrep -f "api_server.py")
    MEMORY=$(ps -o pid,rss,pcpu,cmd -p $PID --no-headers | awk '{print $2/1024 " MB"}')
    CPU=$(ps -o pid,rss,pcpu,cmd -p $PID --no-headers | awk '{print $3 "%"}')
    
    echo "   PID: $PID"
    echo "   Memory: $MEMORY"
    echo "   CPU: $CPU"
else
    echo -e "${RED}❌ API Server: Not Running${NC}"
fi

# Check disk usage
DISK_USAGE=$(df -h . | awk 'NR==2 {print $5}' | sed 's/%//')
if [ $DISK_USAGE -gt 80 ]; then
    echo -e "${RED}⚠️  Disk Usage: ${DISK_USAGE}% (High)${NC}"
elif [ $DISK_USAGE -gt 60 ]; then
    echo -e "${YELLOW}⚠️  Disk Usage: ${DISK_USAGE}% (Medium)${NC}"
else
    echo -e "${GREEN}✅ Disk Usage: ${DISK_USAGE}%${NC}"
fi

# Check memory usage
MEMORY_USAGE=$(free | awk 'NR==2{printf "%.1f", $3*100/$2}')
if (( $(echo "$MEMORY_USAGE > 80" | bc -l) )); then
    echo -e "${RED}⚠️  Memory Usage: ${MEMORY_USAGE}% (High)${NC}"
elif (( $(echo "$MEMORY_USAGE > 60" | bc -l) )); then
    echo -e "${YELLOW}⚠️  Memory Usage: ${MEMORY_USAGE}% (Medium)${NC}"
else
    echo -e "${GREEN}✅ Memory Usage: ${MEMORY_USAGE}%${NC}"
fi

# Check log file size
if [ -f "logs/api.log" ]; then
    LOG_SIZE=$(du -h logs/api.log | cut -f1)
    echo -e "${BLUE}📋 Log File Size: $LOG_SIZE${NC}"
fi

# Check recent errors in logs
if [ -f "logs/api.log" ]; then
    ERROR_COUNT=$(tail -n 100 logs/api.log | grep -i error | wc -l)
    if [ $ERROR_COUNT -gt 0 ]; then
        echo -e "${YELLOW}⚠️  Recent Errors: $ERROR_COUNT${NC}"
    else
        echo -e "${GREEN}✅ No Recent Errors${NC}"
    fi
fi

echo "=================================="
echo -e "${BLUE}🕐 Last Updated: $(date)${NC}"
EOF

    chmod +x monitor_smartsoc.sh
    
    print_success "Monitoring script created"
}

# Function to create backup script
create_backup_script() {
    print_status "Creating backup script..."
    
    cat > backup_smartsoc.sh << 'EOF'
#!/bin/bash
# SmartSOC Pro Backup Script

BACKUP_DIR="backup"
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
BACKUP_FILE="smartsoc_backup_${TIMESTAMP}.tar.gz"

echo "📦 Creating backup: $BACKUP_FILE"

# Create backup directory if it doesn't exist
mkdir -p $BACKUP_DIR

# Create backup
tar -czf "$BACKUP_DIR/$BACKUP_FILE" \
    --exclude=venv \
    --exclude=__pycache__ \
    --exclude=*.pyc \
    --exclude=.git \
    --exclude=logs \
    --exclude=backup \
    .

echo "✅ Backup created: $BACKUP_DIR/$BACKUP_FILE"

# Keep only last 7 backups
cd $BACKUP_DIR
ls -t smartsoc_backup_*.tar.gz | tail -n +8 | xargs -r rm
cd ..

echo "🧹 Old backups cleaned up"
EOF

    chmod +x backup_smartsoc.sh
    
    print_success "Backup script created"
}

# Function to run tests
run_tests() {
    print_status "Running tests..."
    
    source venv/bin/activate
    
    # Run Python tests
    if [ -d "tests" ]; then
        python -m pytest tests/ -v --cov=. --cov-report=html
        print_success "Tests completed"
    else
        print_warning "No tests directory found"
    fi
}

# Function to create documentation
create_documentation() {
    print_status "Creating documentation..."
    
    cat > README.md << 'EOF'
# SmartSOC Pro - Security Operations Center

A comprehensive, enterprise-grade cybersecurity platform with advanced threat detection, incident response automation, and real-time monitoring capabilities.

## 🚀 Features

### Core Capabilities
- **Real-time Threat Detection**: AI-powered ML models for detecting malware, phishing, DDoS, and insider threats
- **Incident Response Automation**: Automated playbooks with customizable response workflows
- **Threat Intelligence**: Real-time threat feeds from multiple sources with correlation analysis
- **User Management**: Role-based access control with MFA support
- **Analytics Dashboard**: Comprehensive metrics and visualization

### Security Features
- **Multi-factor Authentication**: TOTP-based MFA with QR code setup
- **Session Management**: Secure session handling with automatic timeout
- **Audit Logging**: Comprehensive audit trail for all user actions
- **Password Policy**: Enforced password complexity and rotation
- **IP Blocking**: Automatic IP blocking for failed login attempts

### Technical Features
- **RESTful API**: Complete REST API with authentication and rate limiting
- **Real-time Updates**: WebSocket-based real-time threat monitoring
- **Scalable Architecture**: Microservices-ready design
- **Database Support**: SQLite, PostgreSQL, and MySQL support
- **Docker Ready**: Containerized deployment options

## 📋 Requirements

- Python 3.8 or higher
- 4GB RAM minimum (8GB recommended)
- 10GB disk space
- Network access for threat intelligence feeds

## 🛠️ Installation

### Quick Start
```bash
# Clone the repository
git clone https://github.com/your-org/smartsoc-pro.git
cd smartsoc-pro

# Run deployment script
chmod +x deploy.sh
./deploy.sh

# Start the system
./start_smartsoc.sh
```

### Manual Installation
```bash
# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Configure environment
cp .env.example .env
# Edit .env with your configuration

# Start the system
python api_server.py
```

## 🔧 Configuration

### Environment Variables
- `SECRET_KEY`: Flask secret key for sessions
- `JWT_SECRET_KEY`: JWT token signing key
- `DATABASE_URL`: Database connection string
- `LOG_LEVEL`: Logging level (DEBUG, INFO, WARNING, ERROR)
- `THREAT_DETECTION_ENABLED`: Enable/disable threat detection
- `AUTO_RESPONSE_ENABLED`: Enable/disable automated responses

### API Configuration
- Default API port: 5000
- Default frontend port: 8080
- Rate limiting: 1000 requests per hour per IP
- CORS enabled for localhost origins

## 📊 Usage

### Web Interface
1. Open `frontend.html` in your browser
2. Login with default credentials:
   - Username: `admin`
   - Password: `Admin123!@#`
3. Explore the dashboard and features

### API Usage
```bash
# Login
curl -X POST http://localhost:5000/api/v2.1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username": "admin", "password": "Admin123!@#"}'

# Get dashboard metrics
curl -X GET http://localhost:5000/api/v2.1/dashboard/metrics \
  -H "X-Session-Token: YOUR_SESSION_TOKEN"
```

### Command Line Tools
```bash
# Start system
./start_smartsoc.sh

# Stop system
./stop_smartsoc.sh

# Monitor system
./monitor_smartsoc.sh

# Create backup
./backup_smartsoc.sh
```

## 🔒 Security

### Default Security Settings
- Password minimum length: 12 characters
- Session timeout: 1 hour
- Failed login lockout: 5 attempts
- IP blocking: 10 failed attempts in 15 minutes
- MFA required for admin accounts

### Security Best Practices
1. Change default passwords immediately
2. Enable MFA for all user accounts
3. Regularly update threat intelligence feeds
4. Monitor audit logs for suspicious activity
5. Keep the system updated with latest patches

## 📈 Monitoring

### System Metrics
- CPU and memory usage
- Network throughput
- Active connections
- Threat detection rate
- Incident response time

### Log Files
- `logs/api.log`: API server logs
- `logs/threats.log`: Threat detection logs
- `logs/incidents.log`: Incident response logs
- `logs/audit.log`: User activity logs

## 🚨 Incident Response

### Automated Playbooks
- **Malware Response**: Isolate systems, scan for threats, restore from backup
- **Phishing Response**: Block domains, reset credentials, notify users
- **DDoS Response**: Activate protection, scale resources, block source IPs
- **Insider Threat**: Revoke access, preserve evidence, notify HR

### Manual Response
1. Access incident details through the dashboard
2. Review threat indicators and timeline
3. Execute recommended actions
4. Update incident status and notes
5. Generate incident report

## 🔧 Troubleshooting

### Common Issues

#### API Server Won't Start
```bash
# Check logs
tail -f logs/api.log

# Check port availability
netstat -tlnp | grep 5000

# Restart with debug mode
FLASK_DEBUG=true python api_server.py
```

#### Authentication Issues
```bash
# Reset admin password
python -c "from user_management_system import AuthenticationEngine; auth = AuthenticationEngine(); print('Reset password:', auth.reset_password('admin@smartsoc.com'))"

# Check user status
python -c "from user_management_system import AuthenticationEngine; auth = AuthenticationEngine(); print('Users:', auth.get_user_statistics())"
```

#### Performance Issues
```bash
# Monitor system resources
./monitor_smartsoc.sh

# Check database size
ls -lh smartsoc.db

# Clear old logs
find logs/ -name "*.log" -mtime +7 -delete
```

## 📞 Support

### Documentation
- API Documentation: `http://localhost:5000/api/v2.1/docs`
- System Status: `http://localhost:5000/api/v2.1/system/status`
- Health Check: `http://localhost:5000/api/v2.1/system/health`

### Logs and Debugging
- Enable debug mode: `FLASK_DEBUG=true`
- Increase log level: `LOG_LEVEL=DEBUG`
- Monitor real-time logs: `tail -f logs/api.log`

## 🔄 Updates

### Updating the System
```bash
# Create backup
./backup_smartsoc.sh

# Stop system
./stop_smartsoc.sh

# Update code
git pull origin main

# Update dependencies
source venv/bin/activate
pip install -r requirements.txt

# Restart system
./start_smartsoc.sh
```

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests
5. Submit a pull request

## 📧 Contact

- Project Lead: security@smartsoc.com
- Technical Support: support@smartsoc.com
- Security Issues: security@smartsoc.com

---

**⚠️ Important Security Notice**: This is a demonstration system. For production use, ensure all default passwords are changed and security configurations are properly hardened.
EOF

    print_success "Documentation created"
}

# Function to create Docker configuration
create_docker_config() {
    print_status "Creating Docker configuration..."
    
    cat > Dockerfile << 'EOF'
FROM python:3.9-slim

# Set working directory
WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    build-essential \
    libssl-dev \
    libffi-dev \
    libxml2-dev \
    libxslt1-dev \
    zlib1g-dev \
    libjpeg-dev \
    libpng-dev \
    libfreetype6-dev \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements and install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY . .

# Create necessary directories
RUN mkdir -p logs data backup

# Set environment variables
ENV FLASK_APP=api_server.py
ENV FLASK_ENV=production
ENV PYTHONPATH=/app

# Expose port
EXPOSE 5000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:5000/api/v2.1/system/health || exit 1

# Start command
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "4", "api_server:app"]
EOF

    cat > docker-compose.yml << 'EOF'
version: '3.8'

services:
  smartsoc-api:
    build: .
    ports:
      - "5000:5000"
    environment:
      - FLASK_ENV=production
      - DATABASE_URL=sqlite:///data/smartsoc.db
      - SECRET_KEY=${SECRET_KEY}
      - JWT_SECRET_KEY=${JWT_SECRET_KEY}
    volumes:
      - ./data:/app/data
      - ./logs:/app/logs
      - ./backup:/app/backup
    restart: unless-stopped
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:5000/api/v2.1/system/health"]
      interval: 30s
      timeout: 10s
      retries: 3

  smartsoc-frontend:
    image: nginx:alpine
    ports:
      - "8080:80"
    volumes:
      - ./frontend.html:/usr/share/nginx/html/index.html
      - ./static:/usr/share/nginx/html/static
    depends_on:
      - smartsoc-api
    restart: unless-stopped
EOF

    cat > .dockerignore << 'EOF'
venv/
__pycache__/
*.pyc
*.pyo
*.pyd
.Python
env/
.env
.venv
pip-log.txt
pip-delete-this-directory.txt
.tox/
.coverage
.coverage.*
.cache
nosetests.xml
coverage.xml
*.cover
*.log
.git/
.mypy_cache/
.pytest_cache/
.hypothesis/
EOF

    print_success "Docker configuration created"
}

# Main deployment function
main() {
    echo -e "${BLUE}"
    echo "🛡️  SmartSOC Pro - Security Operations Center"
    echo "=============================================="
    echo "Complete Deployment Script"
    echo -e "${NC}"
    
    # Check prerequisites
    print_status "Checking prerequisites..."
    
    if ! check_python_version; then
        print_error "Python version check failed"
        exit 1
    fi
    
    # Install system dependencies
    install_system_dependencies
    
    # Create virtual environment
    create_virtual_environment
    
    # Install Python dependencies
    install_python_dependencies
    
    # Create project structure
    create_project_structure
    
    # Create systemd service
    create_systemd_service
    
    # Create startup scripts
    create_startup_script
    
    # Create monitoring script
    create_monitoring_script
    
    # Create backup script
    create_backup_script
    
    # Create Docker configuration
    create_docker_config
    
    # Create documentation
    create_documentation
    
    # Run tests
    run_tests
    
    print_success "Deployment completed successfully!"
    echo ""
    echo -e "${GREEN}🎉 SmartSOC Pro is ready to use!${NC}"
    echo ""
    echo -e "${BLUE}Next steps:${NC}"
    echo "1. Start the system: ./start_smartsoc.sh"
    echo "2. Open frontend.html in your browser"
    echo "3. Login with admin/Admin123!@#"
    echo "4. Configure your environment in .env"
    echo ""
    echo -e "${BLUE}Useful commands:${NC}"
    echo "- Monitor system: ./monitor_smartsoc.sh"
    echo "- Create backup: ./backup_smartsoc.sh"
    echo "- Stop system: ./stop_smartsoc.sh"
    echo ""
    echo -e "${YELLOW}⚠️  Remember to change default passwords in production!${NC}"
}

# Run main function
main "$@"