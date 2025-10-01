#!/usr/bin/env python3
"""
Advanced SOC Dashboard - Real-time Security Operations Center
Professional-grade cybersecurity monitoring and incident response system
"""

import streamlit as st
import pandas as pd
import numpy as np
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import time
import random
import json
from datetime import datetime, timedelta
import asyncio
import threading
from typing import Dict, List, Any, Optional
import requests
import base64
from io import BytesIO

# Configure Streamlit page
st.set_page_config(
    page_title="SmartSOC Pro - Security Operations Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS for professional appearance
st.markdown("""
<style>
    .main-header {
        background: linear-gradient(90deg, #1e3c72 0%, #2a5298 100%);
        padding: 1rem;
        border-radius: 10px;
        color: white;
        text-align: center;
        margin-bottom: 2rem;
    }
    .metric-card {
        background: white;
        padding: 1rem;
        border-radius: 8px;
        box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        border-left: 4px solid #2a5298;
    }
    .alert-high {
        background: linear-gradient(90deg, #ff6b6b, #ee5a52);
        color: white;
        padding: 0.5rem;
        border-radius: 5px;
        margin: 0.2rem 0;
    }
    .alert-medium {
        background: linear-gradient(90deg, #feca57, #ff9ff3);
        color: white;
        padding: 0.5rem;
        border-radius: 5px;
        margin: 0.2rem 0;
    }
    .alert-low {
        background: linear-gradient(90deg, #48dbfb, #0abde3);
        color: white;
        padding: 0.5rem;
        border-radius: 5px;
        margin: 0.2rem 0;
    }
    .status-online {
        color: #2ed573;
        font-weight: bold;
    }
    .status-offline {
        color: #ff4757;
        font-weight: bold;
    }
    .threat-indicator {
        animation: pulse 2s infinite;
    }
    @keyframes pulse {
        0% { opacity: 1; }
        50% { opacity: 0.5; }
        100% { opacity: 1; }
    }
</style>
""", unsafe_allow_html=True)

class SOCDashboard:
    """Advanced SOC Dashboard with real-time monitoring capabilities"""
    
    def __init__(self):
        self.threat_levels = ["Low", "Medium", "High", "Critical"]
        self.attack_types = [
            "Malware", "Phishing", "DDoS", "Insider Threat", "Ransomware",
            "Data Exfiltration", "SQL Injection", "XSS", "Brute Force", "APT"
        ]
        self.assets = [
            "Web Servers", "Database Servers", "Email Servers", "File Servers",
            "Network Infrastructure", "Cloud Services", "IoT Devices", "Mobile Devices"
        ]
        self.geo_locations = [
            "United States", "China", "Russia", "North Korea", "Iran",
            "Germany", "United Kingdom", "France", "Japan", "Brazil"
        ]
        
    def generate_realistic_threat_data(self) -> Dict[str, Any]:
        """Generate realistic threat intelligence data"""
        current_time = datetime.now()
        
        # Generate recent threats (last 24 hours)
        recent_threats = []
        for _ in range(random.randint(15, 25)):
            threat_time = current_time - timedelta(
                hours=random.randint(0, 24),
                minutes=random.randint(0, 59)
            )
            recent_threats.append({
                "timestamp": threat_time.strftime("%Y-%m-%d %H:%M:%S"),
                "threat_type": random.choice(self.attack_types),
                "severity": random.choice(self.threat_levels),
                "source_ip": f"{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}",
                "target_asset": random.choice(self.assets),
                "country": random.choice(self.geo_locations),
                "status": random.choice(["Blocked", "Investigated", "Contained", "Active"]),
                "confidence": round(random.uniform(0.7, 0.95), 2)
            })
        
        # Generate threat trends (last 7 days)
        threat_trends = []
        for i in range(7):
            date = current_time - timedelta(days=6-i)
            threat_trends.append({
                "date": date.strftime("%Y-%m-%d"),
                "malware": random.randint(5, 20),
                "phishing": random.randint(10, 30),
                "ddos": random.randint(2, 8),
                "insider": random.randint(1, 5),
                "ransomware": random.randint(0, 3)
            })
        
        # Generate asset security scores
        asset_scores = []
        for asset in self.assets:
            asset_scores.append({
                "asset": asset,
                "security_score": random.randint(75, 95),
                "vulnerabilities": random.randint(0, 5),
                "last_scan": (current_time - timedelta(days=random.randint(0, 7))).strftime("%Y-%m-%d"),
                "status": random.choice(["Secure", "At Risk", "Critical"])
            })
        
        return {
            "recent_threats": recent_threats,
            "threat_trends": threat_trends,
            "asset_scores": asset_scores,
            "total_threats": len(recent_threats),
            "active_threats": len([t for t in recent_threats if t["status"] == "Active"]),
            "blocked_threats": len([t for t in recent_threats if t["status"] == "Blocked"])
        }
    
    def generate_system_metrics(self) -> Dict[str, Any]:
        """Generate realistic system performance metrics"""
        return {
            "cpu_usage": round(random.uniform(45, 85), 1),
            "memory_usage": round(random.uniform(60, 90), 1),
            "network_throughput": round(random.uniform(500, 2000), 1),
            "disk_usage": round(random.uniform(40, 80), 1),
            "active_connections": random.randint(1500, 5000),
            "packets_per_second": random.randint(10000, 50000),
            "firewall_rules": random.randint(500, 2000),
            "ids_alerts": random.randint(50, 200)
        }
    
    def create_threat_timeline(self, threats: List[Dict]) -> go.Figure:
        """Create interactive threat timeline"""
        df = pd.DataFrame(threats)
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        
        # Color mapping for severity
        color_map = {
            "Low": "#2ed573",
            "Medium": "#feca57", 
            "High": "#ff6b6b",
            "Critical": "#ff4757"
        }
        
        fig = px.scatter(
            df, 
            x='timestamp', 
            y='threat_type',
            color='severity',
            size='confidence',
            hover_data=['source_ip', 'target_asset', 'country', 'status'],
            color_discrete_map=color_map,
            title="Real-time Threat Timeline"
        )
        
        fig.update_layout(
            height=400,
            showlegend=True,
            xaxis_title="Time",
            yaxis_title="Threat Type"
        )
        
        return fig
    
    def create_threat_distribution(self, threats: List[Dict]) -> go.Figure:
        """Create threat type distribution chart"""
        df = pd.DataFrame(threats)
        threat_counts = df['threat_type'].value_counts()
        
        fig = px.pie(
            values=threat_counts.values,
            names=threat_counts.index,
            title="Threat Distribution by Type",
            color_discrete_sequence=px.colors.qualitative.Set3
        )
        
        fig.update_traces(textposition='inside', textinfo='percent+label')
        return fig
    
    def create_geographic_threat_map(self, threats: List[Dict]) -> go.Figure:
        """Create geographic threat distribution map"""
        df = pd.DataFrame(threats)
        country_counts = df['country'].value_counts()
        
        # Sample coordinates for countries
        country_coords = {
            "United States": {"lat": 39.8283, "lon": -98.5795},
            "China": {"lat": 35.8617, "lon": 104.1954},
            "Russia": {"lat": 61.5240, "lon": 105.3188},
            "North Korea": {"lat": 40.3399, "lon": 127.5101},
            "Iran": {"lat": 32.4279, "lon": 53.6880},
            "Germany": {"lat": 51.1657, "lon": 10.4515},
            "United Kingdom": {"lat": 55.3781, "lon": -3.4360},
            "France": {"lat": 46.2276, "lon": 2.2137},
            "Japan": {"lat": 36.2048, "lon": 138.2529},
            "Brazil": {"lat": -14.2350, "lon": -51.9253}
        }
        
        fig = go.Figure()
        
        for country, count in country_counts.items():
            if country in country_coords:
                fig.add_trace(go.Scattergeo(
                    lon=[country_coords[country]["lon"]],
                    lat=[country_coords[country]["lat"]],
                    text=[f"{country}<br>Threats: {count}"],
                    mode='markers',
                    marker=dict(
                        size=count * 2,
                        color='red',
                        opacity=0.7
                    ),
                    name=country
                ))
        
        fig.update_layout(
            title="Geographic Threat Distribution",
            geo=dict(
                scope='world',
                showland=True,
                landcolor='rgb(243, 243, 243)',
                countrycolor='rgb(204, 204, 204)',
                showlakes=True,
                lakecolor='rgb(255, 255, 255)',
                showocean=True,
                oceancolor='rgb(230, 245, 255)'
            ),
            height=400
        )
        
        return fig
    
    def create_performance_dashboard(self, metrics: Dict[str, Any]) -> None:
        """Create system performance monitoring dashboard"""
        col1, col2, col3, col4 = st.columns(4)
        
        with col1:
            st.metric(
                label="CPU Usage",
                value=f"{metrics['cpu_usage']}%",
                delta=f"{random.uniform(-5, 5):.1f}%"
            )
        
        with col2:
            st.metric(
                label="Memory Usage", 
                value=f"{metrics['memory_usage']}%",
                delta=f"{random.uniform(-3, 3):.1f}%"
            )
        
        with col3:
            st.metric(
                label="Network Throughput",
                value=f"{metrics['network_throughput']} Mbps",
                delta=f"{random.uniform(-50, 50):.1f} Mbps"
            )
        
        with col4:
            st.metric(
                label="Active Connections",
                value=f"{metrics['active_connections']:,}",
                delta=f"{random.randint(-100, 100)}"
            )
    
    def create_alert_panel(self, threats: List[Dict]) -> None:
        """Create real-time alert panel"""
        st.subheader("🚨 Active Security Alerts")
        
        # Filter active threats
        active_threats = [t for t in threats if t["status"] == "Active"]
        
        if active_threats:
            for threat in active_threats[:5]:  # Show top 5 active threats
                severity_class = f"alert-{threat['severity'].lower()}"
                st.markdown(f"""
                <div class="{severity_class}">
                    <strong>{threat['severity']}</strong> - {threat['threat_type']}<br>
                    Source: {threat['source_ip']} | Target: {threat['target_asset']}<br>
                    Confidence: {threat['confidence']} | Time: {threat['timestamp']}
                </div>
                """, unsafe_allow_html=True)
        else:
            st.success("✅ No active threats detected")
    
    def create_asset_security_overview(self, assets: List[Dict]) -> None:
        """Create asset security overview"""
        st.subheader("🛡️ Asset Security Overview")
        
        df = pd.DataFrame(assets)
        
        # Create security score chart
        fig = px.bar(
            df,
            x='asset',
            y='security_score',
            color='status',
            title="Security Scores by Asset",
            color_discrete_map={
                "Secure": "#2ed573",
                "At Risk": "#feca57", 
                "Critical": "#ff6b6b"
            }
        )
        
        fig.update_layout(height=300, xaxis_tickangle=-45)
        st.plotly_chart(fig, use_container_width=True)
        
        # Asset details table
        st.subheader("Asset Details")
        st.dataframe(df, use_container_width=True)
    
    def run_dashboard(self):
        """Main dashboard execution"""
        # Header
        st.markdown("""
        <div class="main-header">
            <h1>🛡️ SmartSOC Pro - Security Operations Center</h1>
            <p>Advanced Threat Detection & Incident Response Platform</p>
        </div>
        """, unsafe_allow_html=True)
        
        # Auto-refresh toggle
        auto_refresh = st.sidebar.checkbox("🔄 Auto-refresh (30s)", value=True)
        
        if auto_refresh:
            # Auto-refresh every 30 seconds
            time.sleep(30)
            st.rerun()
        
        # Generate data
        threat_data = self.generate_realistic_threat_data()
        system_metrics = self.generate_system_metrics()
        
        # Sidebar controls
        st.sidebar.header("🎛️ SOC Controls")
        
        # Threat level filter
        selected_severity = st.sidebar.multiselect(
            "Filter by Severity",
            options=self.threat_levels,
            default=self.threat_levels
        )
        
        # Time range filter
        time_range = st.sidebar.selectbox(
            "Time Range",
            options=["Last Hour", "Last 24 Hours", "Last 7 Days", "Last 30 Days"],
            index=1
        )
        
        # Main dashboard content
        col1, col2, col3 = st.columns(3)
        
        with col1:
            st.metric(
                label="Total Threats Detected",
                value=threat_data["total_threats"],
                delta=f"+{random.randint(1, 5)}"
            )
        
        with col2:
            st.metric(
                label="Active Threats",
                value=threat_data["active_threats"],
                delta=f"{random.randint(-2, 3)}"
            )
        
        with col3:
            st.metric(
                label="Threats Blocked",
                value=threat_data["blocked_threats"],
                delta=f"+{random.randint(1, 3)}"
            )
        
        # System performance metrics
        st.subheader("📊 System Performance")
        self.create_performance_dashboard(system_metrics)
        
        # Alert panel
        self.create_alert_panel(threat_data["recent_threats"])
        
        # Charts section
        col1, col2 = st.columns(2)
        
        with col1:
            # Threat timeline
            timeline_fig = self.create_threat_timeline(threat_data["recent_threats"])
            st.plotly_chart(timeline_fig, use_container_width=True)
            
            # Geographic threat map
            geo_fig = self.create_geographic_threat_map(threat_data["recent_threats"])
            st.plotly_chart(geo_fig, use_container_width=True)
        
        with col2:
            # Threat distribution
            dist_fig = self.create_threat_distribution(threat_data["recent_threats"])
            st.plotly_chart(dist_fig, use_container_width=True)
            
            # Asset security overview
            self.create_asset_security_overview(threat_data["asset_scores"])
        
        # Recent threats table
        st.subheader("📋 Recent Threat Activity")
        threats_df = pd.DataFrame(threat_data["recent_threats"])
        st.dataframe(threats_df, use_container_width=True)
        
        # Footer
        st.markdown("---")
        st.markdown("""
        <div style="text-align: center; color: #666; padding: 1rem;">
            SmartSOC Pro v2.1 | Last Updated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | 
            System Status: <span class="status-online">ONLINE</span>
        </div>
        """.format(datetime=datetime), unsafe_allow_html=True)

def main():
    """Main application entry point"""
    dashboard = SOCDashboard()
    dashboard.run_dashboard()

if __name__ == "__main__":
    main()