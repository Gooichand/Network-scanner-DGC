"""
CVE Vulnerability Detection Module
Detects known vulnerabilities based on service versions
"""

import re
import json
import requests
from datetime import datetime, timedelta

class CVEDetector:
    """Detect CVE vulnerabilities from service banners"""
    
    def __init__(self, cache_file="cve_cache.json"):
        self.cache_file = cache_file
        self.cache = self._load_cache()
        self.nvd_api_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        
        # Known vulnerable versions database (offline fallback)
        self.known_vulnerabilities = {
            'openssh': {
                '7.4': [{'cve': 'CVE-2018-15473', 'severity': 'MEDIUM', 'score': 5.3, 
                        'description': 'Username enumeration vulnerability'}],
                '7.7': [{'cve': 'CVE-2019-6109', 'severity': 'MEDIUM', 'score': 6.8,
                        'description': 'Missing character encoding'}],
                '8.5': [{'cve': 'CVE-2021-41617', 'severity': 'HIGH', 'score': 7.0,
                        'description': 'Privilege escalation vulnerability'}],
            },
            'apache': {
                '2.4.49': [{'cve': 'CVE-2021-41773', 'severity': 'CRITICAL', 'score': 9.8,
                           'description': 'Path traversal and RCE vulnerability'}],
                '2.4.50': [{'cve': 'CVE-2021-42013', 'severity': 'CRITICAL', 'score': 9.8,
                           'description': 'Path traversal and RCE vulnerability'}],
            },
            'nginx': {
                '1.20.0': [{'cve': 'CVE-2021-23017', 'severity': 'HIGH', 'score': 8.1,
                           'description': 'DNS resolver off-by-one heap write'}],
            },
            'mysql': {
                '5.7.0': [{'cve': 'CVE-2021-2154', 'severity': 'MEDIUM', 'score': 4.9,
                          'description': 'Denial of service vulnerability'}],
            },
            'microsoft-iis': {
                '10.0': [{'cve': 'CVE-2022-21907', 'severity': 'CRITICAL', 'score': 9.8,
                         'description': 'HTTP Protocol Stack RCE'}],
            },
            'proftpd': {
                '1.3.5': [{'cve': 'CVE-2015-3306', 'severity': 'CRITICAL', 'score': 10.0,
                          'description': 'Remote code execution via mod_copy'}],
            },
            'vsftpd': {
                '2.3.4': [{'cve': 'CVE-2011-2523', 'severity': 'CRITICAL', 'score': 10.0,
                          'description': 'Backdoor in vsftpd'}],
            },
        }
    
    def _load_cache(self):
        """Load CVE cache from file"""
        try:
            with open(self.cache_file, 'r') as f:
                cache = json.load(f)
                # Check if cache is older than 7 days
                cache_date = datetime.fromisoformat(cache.get('timestamp', '2000-01-01'))
                if datetime.now() - cache_date > timedelta(days=7):
                    return {'timestamp': datetime.now().isoformat(), 'data': {}}
                return cache
        except (FileNotFoundError, json.JSONDecodeError):
            return {'timestamp': datetime.now().isoformat(), 'data': {}}
    
    def _save_cache(self):
        """Save CVE cache to file"""
        try:
            with open(self.cache_file, 'w') as f:
                json.dump(self.cache, f, indent=2)
        except Exception:
            pass
    
    def detect_vulnerabilities(self, service, banner, port=None):
        """
        Detect vulnerabilities from service banner
        Returns list of CVE dictionaries
        """
        if not banner:
            return []
        
        vulnerabilities = []
        
        # Extract service name and version
        service_info = self._parse_banner(service, banner)
        if not service_info:
            return []
        
        service_name = service_info.get('name', '').lower()
        version = service_info.get('version', '')
        
        # Check offline database first
        offline_vulns = self._check_offline_db(service_name, version)
        vulnerabilities.extend(offline_vulns)
        
        # Add port-specific vulnerabilities
        port_vulns = self._check_port_vulnerabilities(port, service_name)
        vulnerabilities.extend(port_vulns)
        
        return vulnerabilities
    
    def _parse_banner(self, service, banner):
        """Parse service name and version from banner"""
        banner_lower = banner.lower()
        
        # Common patterns for service detection
        patterns = {
            'openssh': r'openssh[_\s]*([\d.]+\w*)',
            'apache': r'apache[/\s]*([\d.]+)',
            'nginx': r'nginx[/\s]*([\d.]+)',
            'microsoft-iis': r'microsoft-iis[/\s]*([\d.]+)',
            'mysql': r'mysql[_\s]*([\d.]+)',
            'mariadb': r'mariadb[_\s]*([\d.]+)',
            'postgresql': r'postgresql[_\s]*([\d.]+)',
            'proftpd': r'proftpd[_\s]*([\d.]+)',
            'vsftpd': r'vsftpd[_\s]*([\d.]+)',
            'pure-ftpd': r'pure-ftpd[_\s]*([\d.]+)',
            'postfix': r'postfix[_\s]*([\d.]+)',
            'exim': r'exim[_\s]*([\d.]+)',
            'dovecot': r'dovecot[_\s]*([\d.]+)',
            'redis': r'redis[_\s]*([\d.]+)',
            'mongodb': r'mongodb[_\s]*([\d.]+)',
        }
        
        for service_name, pattern in patterns.items():
            match = re.search(pattern, banner_lower)
            if match:
                return {
                    'name': service_name,
                    'version': match.group(1),
                    'full_banner': banner
                }
        
        # Fallback: try to extract any version number
        version_match = re.search(r'([\d]+\.[\d]+\.?[\d]*)', banner)
        if version_match:
            return {
                'name': service.lower(),
                'version': version_match.group(1),
                'full_banner': banner
            }
        
        return None
    
    def _check_offline_db(self, service_name, version):
        """Check offline vulnerability database"""
        vulnerabilities = []
        
        if service_name in self.known_vulnerabilities:
            service_vulns = self.known_vulnerabilities[service_name]
            
            # Exact version match
            if version in service_vulns:
                vulnerabilities.extend(service_vulns[version])
            
            # Check version ranges (simplified)
            for vuln_version, vulns in service_vulns.items():
                if self._version_affected(version, vuln_version):
                    vulnerabilities.extend(vulns)
        
        return vulnerabilities
    
    def _version_affected(self, current_version, vulnerable_version):
        """Check if current version is affected by vulnerability"""
        try:
            current_parts = [int(x) for x in current_version.split('.')[:3]]
            vuln_parts = [int(x) for x in vulnerable_version.split('.')[:3]]
            
            # Pad with zeros
            while len(current_parts) < 3:
                current_parts.append(0)
            while len(vuln_parts) < 3:
                vuln_parts.append(0)
            
            # Check if versions match (simplified comparison)
            return current_parts == vuln_parts
        except (ValueError, AttributeError):
            return False
    
    def _check_port_vulnerabilities(self, port, service_name):
        """Check for port-specific vulnerabilities"""
        vulnerabilities = []
        
        # Common vulnerable services by port
        port_vulns = {
            21: {'service': 'FTP', 'risk': 'Unencrypted file transfer protocol'},
            23: {'service': 'Telnet', 'risk': 'Unencrypted remote access protocol'},
            25: {'service': 'SMTP', 'risk': 'Open relay potential'},
            69: {'service': 'TFTP', 'risk': 'Unauthenticated file transfer'},
            135: {'service': 'RPC', 'risk': 'Windows RPC vulnerabilities'},
            139: {'service': 'NetBIOS', 'risk': 'Information disclosure'},
            445: {'service': 'SMB', 'risk': 'EternalBlue and SMB vulnerabilities'},
            1433: {'service': 'MSSQL', 'risk': 'SQL injection potential'},
            3389: {'service': 'RDP', 'risk': 'BlueKeep and RDP vulnerabilities'},
            5900: {'service': 'VNC', 'risk': 'Weak authentication'},
        }
        
        if port in port_vulns:
            vuln_info = port_vulns[port]
            vulnerabilities.append({
                'cve': 'N/A',
                'severity': 'INFO',
                'score': 0.0,
                'description': f"{vuln_info['service']}: {vuln_info['risk']}"
            })
        
        return vulnerabilities
    
    def get_severity_color(self, severity):
        """Get color code for severity level"""
        colors = {
            'CRITICAL': '#d32f2f',
            'HIGH': '#f57c00',
            'MEDIUM': '#fbc02d',
            'LOW': '#388e3c',
            'INFO': '#1976d2'
        }
        return colors.get(severity, '#757575')
    
    def format_vulnerability_report(self, vulnerabilities):
        """Format vulnerabilities for display"""
        if not vulnerabilities:
            return "No known vulnerabilities detected"
        
        report = []
        for vuln in vulnerabilities:
            cve = vuln.get('cve', 'N/A')
            severity = vuln.get('severity', 'UNKNOWN')
            score = vuln.get('score', 0.0)
            desc = vuln.get('description', 'No description')
            
            report.append(f"[{severity}] {cve} (CVSS: {score})")
            report.append(f"  └─ {desc}")
        
        return "\n".join(report)


# Singleton instance
_cve_detector = None

def get_cve_detector():
    """Get or create CVE detector instance"""
    global _cve_detector
    if _cve_detector is None:
        _cve_detector = CVEDetector()
    return _cve_detector
