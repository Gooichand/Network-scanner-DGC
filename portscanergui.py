import socket
import threading
import time
import queue
import sys
import subprocess
import platform
import csv
import json
import ipaddress
import re
import sqlite3
import os
from datetime import datetime
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

# Import enhanced features
try:
    from cve_detector import CVEDetector
    CVE_AVAILABLE = True
except ImportError:
    CVE_AVAILABLE = False

try:
    from ssl_analyzer import SSLAnalyzer
    SSL_AVAILABLE = True
except ImportError:
    SSL_AVAILABLE = False

try:
    from pdf_report import PDFReportGenerator
    PDF_AVAILABLE = True
except ImportError:
    PDF_AVAILABLE = False

try:
    from scan_scheduler import ScanScheduler
    SCHEDULER_AVAILABLE = True
except ImportError:
    SCHEDULER_AVAILABLE = False

try:
    from network_visualizer import NetworkVisualizer
    VISUALIZER_AVAILABLE = True
except ImportError:
    VISUALIZER_AVAILABLE = False

try:
    from service_enumerator import ServiceEnumerator
    ENUMERATOR_AVAILABLE = True
except ImportError:
    ENUMERATOR_AVAILABLE = False

COMMON_PORTS = {
    20: 'FTP-Data', 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 
    53: 'DNS', 67: 'DHCP', 68: 'DHCP', 69: 'TFTP', 80: 'HTTP',
    110: 'POP3', 119: 'NNTP', 123: 'NTP', 135: 'RPC', 137: 'NetBIOS-NS',
    138: 'NetBIOS-DGM', 139: 'NetBIOS-SSN', 143: 'IMAP', 161: 'SNMP', 162: 'SNMP-Trap',
    389: 'LDAP', 443: 'HTTPS', 445: 'SMB', 465: 'SMTPS', 514: 'Syslog',
    587: 'SMTP-Submission', 636: 'LDAPS', 993: 'IMAPS', 995: 'POP3S',
    1433: 'MS-SQL', 1521: 'Oracle', 1723: 'PPTP', 3306: 'MySQL', 3389: 'RDP',
    5060: 'SIP', 5061: 'SIP-TLS', 5432: 'PostgreSQL', 5900: 'VNC', 6379: 'Redis',
    8000: 'HTTP-Alt', 8080: 'HTTP-Proxy', 8443: 'HTTPS-Alt', 8888: 'HTTP-Alt',
    9000: 'HTTP-Alt', 9090: 'HTTP-Alt', 9200: 'Elasticsearch', 9300: 'Elasticsearch',
    27017: 'MongoDB', 11211: 'Memcached', 50000: 'SAP', 50070: 'Hadoop'
}

SCAN_PROFILES = {
    'Quick': {'ports': '1-1024', 'udp': False, 'banner': True, 'os': True, 'ping': True, 'timing': 'normal'},
    'Full': {'ports': '1-65535', 'udp': False, 'banner': True, 'os': True, 'ping': True, 'timing': 'normal'},
    'Intense': {'ports': '1-1024', 'udp': True, 'banner': True, 'os': True, 'ping': True, 'timing': 'aggressive'},
    'Stealth': {'ports': '1-1024', 'udp': False, 'banner': True, 'os': True, 'ping': False, 'timing': 'sneaky'},
    'Web': {'ports': '80,443,8080,8443,8000,8888,9000,9090', 'udp': False, 'banner': True, 'os': True, 'ping': True, 'timing': 'normal'},
    'Database': {'ports': '1433,3306,5432,1521,27017,6379,11211', 'udp': False, 'banner': True, 'os': True, 'ping': True, 'timing': 'normal'},
    'Mail': {'ports': '25,110,143,993,995,587,465', 'udp': False, 'banner': True, 'os': True, 'ping': True, 'timing': 'normal'},
    'Custom': {'ports': '', 'udp': False, 'banner': True, 'os': True, 'ping': True, 'timing': 'normal'}
}

TIMING_PROFILES = {
    'paranoid': {'timeout': 10.0, 'delay': 1.0, 'max_workers': 1},
    'sneaky': {'timeout': 5.0, 'delay': 0.5, 'max_workers': 5},
    'polite': {'timeout': 3.0, 'delay': 0.1, 'max_workers': 10},
    'normal': {'timeout': 3.0, 'delay': 0.01, 'max_workers': 50},
    'aggressive': {'timeout': 1.0, 'delay': 0.001, 'max_workers': 100},
    'insane': {'timeout': 0.5, 'delay': 0.0, 'max_workers': 200}
}


class TargetParser:
    """Advanced target parsing for CIDR, ranges, and multiple targets"""
    
    @staticmethod
    def parse_targets(target_string):
        """Parse various target formats"""
        targets = []
        
        for target in target_string.split(','):
            target = target.strip()
            if not target:
                continue
                
            try:
                # CIDR notation (192.168.1.0/24)
                if '/' in target:
                    network = ipaddress.ip_network(target, strict=False)
                    targets.extend([str(ip) for ip in network.hosts()])
                
                # IP range (192.168.1.1-254)
                elif '-' in target and '.' in target:
                    targets.extend(TargetParser._parse_ip_range(target))
                
                # Single IP or hostname
                else:
                    targets.append(target)
                    
            except Exception:
                # If parsing fails, treat as hostname
                targets.append(target)
        
        return list(set(targets))  # Remove duplicates
    
    @staticmethod
    def _parse_ip_range(range_str):
        """Parse IP range like 192.168.1.1-254"""
        if range_str.count('-') != 1:
            return [range_str]
        
        start_ip, end_part = range_str.split('-')
        start_ip = start_ip.strip()
        end_part = end_part.strip()
        
        try:
            # Full IP range (192.168.1.1-192.168.1.254)
            if '.' in end_part:
                start = ipaddress.ip_address(start_ip)
                end = ipaddress.ip_address(end_part)
                return [str(ipaddress.ip_address(ip)) for ip in range(int(start), int(end) + 1)]
            
            # Last octet range (192.168.1.1-254)
            else:
                base_ip = '.'.join(start_ip.split('.')[:-1])
                start_octet = int(start_ip.split('.')[-1])
                end_octet = int(end_part)
                return [f"{base_ip}.{i}" for i in range(start_octet, end_octet + 1)]
                
        except Exception:
            return [range_str]
    
    @staticmethod
    def load_targets_from_file(filepath):
        """Load targets from file"""
        targets = []
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        targets.extend(TargetParser.parse_targets(line))
        except Exception as e:
            raise Exception(f"Error reading file: {e}")
        return targets
class ScanDatabase:
    """Database management for scan history and results"""
    
    def __init__(self, db_path="scan_history.db"):
        self.db_path = db_path
        self._init_database()
    
    def _init_database(self):
        """Initialize database tables"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Scans table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    target TEXT NOT NULL,
                    profile TEXT NOT NULL,
                    total_ports INTEGER NOT NULL,
                    open_ports INTEGER NOT NULL,
                    scan_duration REAL NOT NULL,
                    notes TEXT
                )
            ''')
            
            # Results table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER NOT NULL,
                    port INTEGER NOT NULL,
                    protocol TEXT NOT NULL,
                    service TEXT NOT NULL,
                    status TEXT NOT NULL,
                    banner TEXT,
                    os_guess TEXT,
                    FOREIGN KEY (scan_id) REFERENCES scans (id)
                )
            ''')
            
            conn.commit()
            conn.close()
        except Exception as e:
            print(f"Database initialization error: {e}")
    
    def save_scan(self, target, profile, results, duration, notes=""):
        """Save scan results to database"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Insert scan record
            cursor.execute('''
                INSERT INTO scans (timestamp, target, profile, total_ports, open_ports, scan_duration, notes)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (
                datetime.now().isoformat(),
                target,
                profile,
                len(results),
                len([r for r in results if r['status'] in ('open', 'open|filtered')]),
                duration,
                notes
            ))
            
            scan_id = cursor.lastrowid
            
            # Insert results
            for result in results:
                cursor.execute('''
                    INSERT INTO results (scan_id, port, protocol, service, status, banner, os_guess)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                ''', (
                    scan_id,
                    result['port'],
                    result['proto'],
                    result['service'],
                    result['status'],
                    result.get('banner', ''),
                    result.get('os_guess', '')
                ))
            
            conn.commit()
            conn.close()
            return scan_id
        except Exception as e:
            print(f"Database save error: {e}")
            return None
    
    def get_scan_history(self, limit=50):
        """Get scan history"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT id, timestamp, target, profile, total_ports, open_ports, scan_duration, notes
            FROM scans ORDER BY timestamp DESC LIMIT ?
        ''', (limit,))
        
        scans = cursor.fetchall()
        conn.close()
        return scans
    
    def get_scan_results(self, scan_id):
        """Get results for specific scan"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT port, protocol, service, status, banner, os_guess
            FROM results WHERE scan_id = ? ORDER BY port
        ''', (scan_id,))
        
        results = cursor.fetchall()
        conn.close()
        return results
    
    def delete_scan(self, scan_id):
        """Delete scan and its results"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('DELETE FROM results WHERE scan_id = ?', (scan_id,))
        cursor.execute('DELETE FROM scans WHERE id = ?', (scan_id,))
        
        conn.commit()
        conn.close()


class PortScanner:
    def __init__(self, target, ports, timeout=3.0, max_workers=50,
                 udp_mode=False, banner_grab=False, ping_first=True, os_detect=False, timing='normal'):
        self.target       = target
        self.ports        = ports
        self.udp_mode     = udp_mode
        self.banner_grab  = banner_grab
        self.ping_first   = ping_first
        self.os_detect    = os_detect
        self._stop        = threading.Event()
        self.total        = len(ports)
        self._scanned     = 0
        self.open_ports   = []
        self._lock        = threading.Lock()
        self.q            = queue.Queue()
        self.os_guess     = None
        
        # Apply timing profile
        timing_config = TIMING_PROFILES.get(timing, TIMING_PROFILES['normal'])
        self.timeout = timing_config['timeout']
        self.max_workers = timing_config['max_workers']
        self.scan_delay = timing_config['delay']
        
        # Validate target
        if not target or not target.strip():
            raise ValueError("Target cannot be empty")
        
        # Validate ports
        if not ports:
            raise ValueError("Port list cannot be empty")
        
        for port in ports:
            if not (0 <= port <= 65535):
                raise ValueError(f"Invalid port number: {port}")

    def stop(self):
        self._stop.set()

    def resolve(self):
        """Enhanced DNS resolution with multiple attempts"""
        try:
            # Try standard resolution first
            ip = socket.gethostbyname(self.target)
            
            # Validate IP address format
            parts = ip.split('.')
            if len(parts) == 4 and all(0 <= int(part) <= 255 for part in parts):
                return ip
            else:
                raise socket.gaierror("Invalid IP address format")
                
        except socket.gaierror:
            # Try alternative resolution methods
            try:
                result = socket.getaddrinfo(self.target, None, socket.AF_INET)
                if result:
                    return result[0][4][0]
            except:
                pass
            
            # If target looks like an IP, validate and return it
            if self._is_valid_ip(self.target):
                return self.target
            
            raise socket.gaierror(f"Cannot resolve hostname: {self.target}")
    
    def _is_valid_ip(self, ip):
        """Validate IP address format"""
        try:
            parts = ip.split('.')
            return len(parts) == 4 and all(0 <= int(part) <= 255 for part in parts)
        except:
            return False

    def _ping(self):
        """Enhanced ping with detailed OS detection"""
        try:
            # Method 1: Standard ICMP ping with detailed OS fingerprinting
            param = '-n' if platform.system().lower() == 'windows' else '-c'
            cmd = ['ping', param, '1', '-W', '1000', self.target]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            
            if result.returncode == 0:
                # Extract TTL for detailed OS detection
                output_text = result.stdout.lower()
                for line in output_text.split('\n'):
                    if 'ttl=' in line or 'ttl:' in line:
                        try:
                            # Extract TTL value more reliably
                            ttl_match = re.search(r'ttl[=:]\s*(\d+)', line)
                            if ttl_match:
                                ttl = int(ttl_match.group(1))
                                # Detailed OS detection based on TTL
                                if ttl == 64:
                                    return True, 'Linux (Ubuntu/Debian)'
                                elif ttl == 63:
                                    return True, 'Linux (CentOS/RHEL)'
                                elif ttl <= 64:
                                    return True, 'Linux/Unix System'
                                elif ttl == 128:
                                    return True, 'Windows 10/11'
                                elif ttl == 127:
                                    return True, 'Windows Server'
                                elif ttl <= 128:
                                    return True, 'Windows System'
                                elif ttl == 255:
                                    return True, 'Cisco Router/Switch'
                                elif ttl == 254:
                                    return True, 'Network Device'
                                elif ttl <= 255:
                                    return True, 'Network Equipment'
                        except:
                            pass
                
                # If TTL extraction fails, try other methods
                if 'reply from' in output_text or 'bytes from' in output_text:
                    return True, 'Host Online'
            
            # Method 2: Advanced TCP fingerprinting
            os_detected = self._advanced_os_detection()
            if os_detected:
                return True, os_detected
            
            return False, None
            
        except Exception:
            return True, 'Host Online'
    
    def _advanced_os_detection(self):
        """Advanced OS detection through service fingerprinting"""
        # Windows-specific ports and services
        windows_ports = {
            135: 'Windows RPC',
            139: 'Windows NetBIOS', 
            445: 'Windows SMB',
            3389: 'Windows RDP'
        }
        
        # Linux-specific ports
        linux_ports = {
            22: 'Linux SSH',
            25: 'Linux SMTP',
            80: 'Linux Apache',
            443: 'Linux HTTPS'
        }
        
        # Test Windows ports
        for port, service in windows_ports.items():
            if self._quick_port_test(port):
                if port == 135:
                    return 'Windows Server'
                elif port == 3389:
                    return 'Windows (RDP Enabled)'
                else:
                    return 'Windows System'
        
        # Test Linux ports
        for port, service in linux_ports.items():
            if self._quick_port_test(port):
                if port == 22:
                    return 'Linux (SSH Server)'
                else:
                    return 'Linux System'
        
        return None
    
    def _quick_port_test(self, port):
        """Quick test if port is open"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex((self.target, port))
            sock.close()
            return result == 0
        except:
            return False

    def _detect_os_from_port(self, port):
        """Detect OS based on commonly open ports"""
        # Windows-specific ports
        if port in [135, 139, 445, 3389, 1433, 5985, 5986]:
            if port == 135:
                return 'Windows (RPC Service)'
            elif port == 139:
                return 'Windows (NetBIOS)'
            elif port == 445:
                return 'Windows (SMB/CIFS)'
            elif port == 3389:
                return 'Windows (Remote Desktop)'
            elif port == 1433:
                return 'Windows (SQL Server)'
            else:
                return 'Windows System'
        
        # Linux-specific ports
        elif port in [22, 111, 2049, 6000]:
            if port == 22:
                return 'Linux/Unix (SSH)'
            elif port == 111:
                return 'Linux/Unix (RPC)'
            elif port == 2049:
                return 'Linux/Unix (NFS)'
            elif port == 6000:
                return 'Linux/Unix (X11)'
            else:
                return 'Linux/Unix System'
        
        # Network device ports
        elif port in [161, 162, 514, 623]:
            return 'Network Device'
        
        return None

    def _detect_service_from_banner(self, port, banner):
        """Detect REAL service from banner text"""
        if not banner:
            return COMMON_PORTS.get(port, f'TCP-{port}')
        
        banner_lower = banner.lower()
        
        # Web Servers
        if 'apache' in banner_lower:
            if 'ubuntu' in banner_lower:
                return 'Apache/Ubuntu'
            elif 'debian' in banner_lower:
                return 'Apache/Debian'
            elif 'centos' in banner_lower:
                return 'Apache/CentOS'
            else:
                return 'Apache HTTP Server'
        elif 'nginx' in banner_lower:
            return 'Nginx Web Server'
        elif 'microsoft-iis' in banner_lower:
            return 'Microsoft IIS'
        elif 'lighttpd' in banner_lower:
            return 'Lighttpd'
        elif 'http' in banner_lower and port in [80, 8080, 8000, 8888]:
            return 'HTTP Server'
        
        # SSH
        elif 'openssh' in banner_lower:
            # Extract version
            if 'openssh_' in banner_lower:
                version = banner_lower.split('openssh_')[1].split()[0]
                return f'OpenSSH {version}'
            return 'OpenSSH'
        elif 'ssh-2.0' in banner_lower or 'ssh-1.99' in banner_lower:
            return 'SSH Server'
        
        # FTP
        elif 'ftp' in banner_lower:
            if 'proftpd' in banner_lower:
                return 'ProFTPD'
            elif 'vsftpd' in banner_lower:
                return 'vsftpd'
            elif 'filezilla' in banner_lower:
                return 'FileZilla FTP'
            elif 'microsoft ftp' in banner_lower:
                return 'Microsoft FTP'
            else:
                return 'FTP Server'
        
        # SMTP
        elif 'smtp' in banner_lower or port == 25:
            if 'postfix' in banner_lower:
                return 'Postfix SMTP'
            elif 'sendmail' in banner_lower:
                return 'Sendmail'
            elif 'exim' in banner_lower:
                return 'Exim'
            elif 'microsoft' in banner_lower:
                return 'Microsoft Exchange'
            else:
                return 'SMTP Server'
        
        # Databases
        elif 'mysql' in banner_lower:
            return 'MySQL Database'
        elif 'mariadb' in banner_lower:
            return 'MariaDB Database'
        elif 'postgresql' in banner_lower:
            return 'PostgreSQL Database'
        elif 'microsoft sql server' in banner_lower:
            return 'MS SQL Server'
        elif 'oracle' in banner_lower:
            return 'Oracle Database'
        elif 'mongodb' in banner_lower:
            return 'MongoDB'
        elif 'redis' in banner_lower:
            return 'Redis Cache'
        
        # DNS
        elif port == 53 or 'dns' in banner_lower:
            if 'bind' in banner_lower:
                return 'BIND DNS'
            return 'DNS Server'
        
        # RDP
        elif port == 3389:
            return 'Microsoft RDP'
        
        # SMB
        elif port == 445 or 'smb' in banner_lower:
            return 'SMB/CIFS'
        
        # VNC
        elif 'vnc' in banner_lower or 'rfb' in banner_lower:
            return 'VNC Server'
        
        # Telnet
        elif port == 23:
            return 'Telnet'
        
        # Default to port-based service
        return COMMON_PORTS.get(port, f'TCP-{port}')
    
    def _detect_os_from_banner(self, port, banner):
        """Detect specific OS from service banners - ENHANCED"""
        if not banner:
            return None
            
        banner_lower = banner.lower()
        
        # Specific Windows versions
        if 'microsoft-iis/10.0' in banner_lower:
            return 'Windows Server 2016/2019/2022'
        elif 'microsoft-iis/8.5' in banner_lower:
            return 'Windows Server 2012 R2'
        elif 'microsoft-iis/8.0' in banner_lower:
            return 'Windows Server 2012'
        elif 'microsoft-iis/7.5' in banner_lower:
            return 'Windows Server 2008 R2'
        elif 'microsoft-iis' in banner_lower:
            return 'Windows Server (IIS)'
        elif 'microsoft-httpapi/2.0' in banner_lower:
            return 'Windows 10/11 or Server 2016+'
        elif 'windows' in banner_lower and 'server' in banner_lower:
            return 'Windows Server'
        elif 'microsoft' in banner_lower or 'windows' in banner_lower:
            return 'Windows'
        
        # Specific Linux distributions from SSH
        elif 'ubuntu' in banner_lower:
            # Try to extract version
            if '22.04' in banner_lower or 'jammy' in banner_lower:
                return 'Ubuntu 22.04 LTS (Jammy)'
            elif '20.04' in banner_lower or 'focal' in banner_lower:
                return 'Ubuntu 20.04 LTS (Focal)'
            elif '18.04' in banner_lower or 'bionic' in banner_lower:
                return 'Ubuntu 18.04 LTS (Bionic)'
            else:
                return 'Ubuntu Linux'
        elif 'debian' in banner_lower:
            if 'debian-11' in banner_lower or 'bullseye' in banner_lower:
                return 'Debian 11 (Bullseye)'
            elif 'debian-10' in banner_lower or 'buster' in banner_lower:
                return 'Debian 10 (Buster)'
            elif 'debian-12' in banner_lower or 'bookworm' in banner_lower:
                return 'Debian 12 (Bookworm)'
            else:
                return 'Debian Linux'
        elif 'centos' in banner_lower:
            if 'centos-8' in banner_lower or 'el8' in banner_lower:
                return 'CentOS 8'
            elif 'centos-7' in banner_lower or 'el7' in banner_lower:
                return 'CentOS 7'
            else:
                return 'CentOS Linux'
        elif 'red hat' in banner_lower or 'redhat' in banner_lower or 'rhel' in banner_lower:
            return 'Red Hat Enterprise Linux'
        elif 'fedora' in banner_lower:
            return 'Fedora Linux'
        elif 'openssh' in banner_lower:
            if 'ubuntu' in banner_lower:
                return 'Ubuntu Linux'
            elif 'debian' in banner_lower:
                return 'Debian Linux'
            else:
                return 'Linux/Unix'
        elif 'apache' in banner_lower:
            if 'ubuntu' in banner_lower:
                return 'Ubuntu Linux'
            elif 'debian' in banner_lower:
                return 'Debian Linux'
            elif 'centos' in banner_lower:
                return 'CentOS Linux'
            else:
                return 'Linux'
        elif 'nginx' in banner_lower:
            if 'ubuntu' in banner_lower:
                return 'Ubuntu Linux'
            else:
                return 'Linux'
        elif 'linux' in banner_lower:
            return 'Linux'
        elif 'unix' in banner_lower:
            return 'Unix'
        
        # Network devices
        elif 'cisco' in banner_lower:
            return 'Cisco IOS'
        elif 'juniper' in banner_lower or 'junos' in banner_lower:
            return 'Juniper JunOS'
        elif 'fortinet' in banner_lower or 'fortigate' in banner_lower:
            return 'FortiGate OS'
        elif 'palo alto' in banner_lower:
            return 'Palo Alto PAN-OS'
        
        # Database systems with OS hints
        elif 'mysql' in banner_lower:
            if 'ubuntu' in banner_lower:
                return 'Ubuntu Linux'
            elif 'debian' in banner_lower:
                return 'Debian Linux'
            else:
                return 'Linux'
        elif 'postgresql' in banner_lower:
            return 'Linux'
        elif 'microsoft sql server' in banner_lower:
            return 'Windows Server'
        
        return None

    def _get_tcp_probe(self, port):
        """Get appropriate TCP probe for specific ports - IMPROVED for better banner grabbing"""
        try:
            target_bytes = self.target.encode() if isinstance(self.target, str) else b'localhost'
        except:
            target_bytes = b'localhost'
        
        probes = {
            21: b'USER anonymous\r\n',  # FTP - better probe
            22: b'',  # SSH - just connect, server sends banner first
            23: b'\r\n',  # Telnet
            25: b'EHLO scanner.local\r\n',  # SMTP - better probe
            53: b'\x00\x1e\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07example\x03com\x00\x00\x01\x00\x01',  # DNS
            80: b'GET / HTTP/1.1\r\nHost: ' + target_bytes + b'\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n',  # HTTP
            110: b'USER test\r\n',  # POP3
            143: b'A001 CAPABILITY\r\n',  # IMAP
            443: b'GET / HTTP/1.1\r\nHost: ' + target_bytes + b'\r\nConnection: close\r\n\r\n',  # HTTPS
            587: b'EHLO scanner.local\r\n',  # SMTP Submission
            993: b'A001 CAPABILITY\r\n',  # IMAPS
            995: b'USER test\r\n',  # POP3S
            3306: b'',  # MySQL - server sends banner first
            3389: b'\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00',  # RDP
            5432: b'',  # PostgreSQL - server sends banner first
            5900: b'RFB 003.008\n',  # VNC
            6379: b'INFO\r\n',  # Redis
            8080: b'GET / HTTP/1.1\r\nHost: ' + target_bytes + b'\r\nConnection: close\r\n\r\n',  # HTTP-Alt
            8443: b'GET / HTTP/1.1\r\nHost: ' + target_bytes + b'\r\nConnection: close\r\n\r\n',  # HTTPS-Alt
            27017: b'',  # MongoDB - server sends banner first
        }
        return probes.get(port, b'')
    
    def _get_udp_probe(self, port):
        """Get appropriate UDP probe for specific ports"""
        probes = {
            53: b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01',  # DNS
            67: b'\x01\x01\x06\x00\x12\x34\x56\x78\x00\x00\x00\x00\x00\x00\x00\x00',  # DHCP
            123: b'\x1b\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00',  # NTP
            161: b'\x30\x26\x02\x01\x01\x04\x06\x70\x75\x62\x6c\x69\x63\xa0\x19\x02\x04\x12\x34\x56\x78',  # SNMP
            514: b'<14>test message',  # Syslog
        }
        return probes.get(port, b'\x00\x00\x00\x00')

    def _scan(self, port):
        """Scan a single port with improved reliability and REAL service detection"""
        if self._stop.is_set():
            return
            
        result = {
            'port': port,
            'proto': 'UDP' if self.udp_mode else 'TCP',
            'service': 'Unknown',
            'status': 'closed',
            'banner': '',
            'os_guess': self.os_guess if self.os_guess else ''
        }
        
        try:
            if self.udp_mode:
                # UDP scanning - send probe and analyze response
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(self.timeout)
                
                try:
                    # Send UDP probe
                    probe_data = self._get_udp_probe(port)
                    sock.sendto(probe_data, (self.target, port))
                    
                    # Try to receive response
                    try:
                        data, addr = sock.recvfrom(4096)
                        result['status'] = 'open'
                        result['service'] = COMMON_PORTS.get(port, f'UDP-{port}')
                        if data:
                            banner_text = data.decode('utf-8', errors='ignore')[:100].strip()
                            result['banner'] = banner_text if banner_text else 'UDP Service Responded'
                    except socket.timeout:
                        # No response - could be open|filtered
                        result['status'] = 'open|filtered'
                        result['service'] = COMMON_PORTS.get(port, f'UDP-{port}')
                    except ConnectionResetError:
                        # ICMP port unreachable - port is closed
                        result['status'] = 'closed'
                        
                except Exception:
                    result['status'] = 'filtered'
                finally:
                    sock.close()
                    
            else:
                # TCP scanning - ALWAYS grab banner for accurate service detection
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(self.timeout)
                
                try:
                    # Attempt connection
                    connect_result = sock.connect_ex((self.target, port))
                    
                    if connect_result == 0:
                        result['status'] = 'open'
                        
                        # Get service name from port
                        result['service'] = COMMON_PORTS.get(port, f'TCP-{port}')
                        
                        # ALWAYS try to grab banner for open ports
                        try:
                            # Send appropriate probe based on port
                            probe = self._get_tcp_probe(port)
                            sock.send(probe)
                            
                            # Receive banner with timeout
                            sock.settimeout(2.0)
                            banner_data = sock.recv(4096)
                            
                            if banner_data:
                                banner_text = banner_data.decode('utf-8', errors='ignore').strip()
                                
                                # Clean up banner text
                                banner_text = banner_text.replace('\r\n', ' ').replace('\n', ' ').replace('\r', ' ')
                                banner_text = ' '.join(banner_text.split())  # Remove extra spaces
                                
                                if banner_text:
                                    result['banner'] = banner_text[:200]  # Increased length
                                    
                                    # Detect REAL service from banner
                                    detected_service = self._detect_service_from_banner(port, banner_text)
                                    if detected_service:
                                        result['service'] = detected_service
                                    
                                    # Try to detect OS from banner
                                    if self.os_detect:
                                        os_from_banner = self._detect_os_from_banner(port, banner_text)
                                        if os_from_banner:
                                            result['os_guess'] = os_from_banner
                                            self.os_guess = os_from_banner
                                else:
                                    result['banner'] = f'{result["service"]} Service'
                            else:
                                # No banner but port is open
                                result['banner'] = f'{result["service"]} (No Banner)'
                                
                        except socket.timeout:
                            # Timeout on banner grab but port is open
                            result['banner'] = f'{result["service"]} (Timeout)'
                        except Exception as e:
                            # Error on banner grab but port is open
                            result['banner'] = f'{result["service"]} (No Response)'
                        
                        # If no banner but OS detection enabled, try port-based detection
                        if self.os_detect and not result['os_guess']:
                            port_os = self._detect_os_from_port(port)
                            if port_os:
                                result['os_guess'] = port_os
                                self.os_guess = port_os
                            
                    elif connect_result in [10061, 111]:  # Connection refused
                        result['status'] = 'closed'
                    elif connect_result in [10060, 110]:  # Timeout
                        result['status'] = 'filtered'
                    else:
                        result['status'] = 'closed'
                        
                except socket.timeout:
                    result['status'] = 'filtered'
                except Exception:
                    result['status'] = 'closed'
                finally:
                    try:
                        sock.close()
                    except:
                        pass
            
                        # Only report open or open|filtered ports
            if result['status'] in ('open', 'open|filtered'):
                # Ensure OS guess is properly set
                if not result['os_guess'] and self.os_guess:
                    result['os_guess'] = self.os_guess
                
                # Run advanced analysis if enabled (will be set by GUI)
                if hasattr(self, 'run_cve_detection') and self.run_cve_detection:
                    result['cve_vulns'] = self._run_cve_analysis(port, result.get('service', ''), result.get('banner', ''))
                    result['cve_count'] = len(result.get('cve_vulns', []))
                
                if hasattr(self, 'run_ssl_analysis') and self.run_ssl_analysis and port in [443, 8443, 993, 995, 465, 636]:
                    result['ssl_info'] = self._run_ssl_analysis(self.target, port)
                    result['ssl_grade'] = result.get('ssl_info', {}).get('grade', '')
                
                if hasattr(self, 'run_service_enum') and self.run_service_enum:
                    result['enum_data'] = self._run_service_enumeration(self.target, port, result.get('service', ''))
                    result['enum_findings'] = len(result.get('enum_data', {}).get('findings', []))
                    
                with self._lock:
                    self.open_ports.append(result)
                self.q.put(('open', result, None))
                
        except Exception as e:
            # Log error but continue scanning
            pass
        finally:
            # Update progress
            with self._lock:
                self._scanned += 1
                done = self._scanned
            self.q.put(('progress', done, self.total))
            if done >= self.total:
                self.q.put(('done', None, None))

    def run(self):
        """Enhanced scanner execution with better thread management"""
        try:
            # Host discovery phase
            if self.ping_first:
                alive, os_hint = self._ping()
                if self.os_detect and os_hint:
                    self.os_guess = os_hint
                    self.q.put(('os', os_hint, None))
                
                # Continue scanning regardless of ping result
                if not alive:
                    self.q.put(('info', 'Host may be behind firewall - continuing scan', None))
            
            # Port scanning phase with optimized threading
            max_threads = min(self.max_workers, len(self.ports), 50)  # Cap at 50 for stability
            semaphore = threading.Semaphore(max_threads)
            threads = []
            
            # Start scanning threads
            for port in self.ports:
                if self._stop.is_set():
                    break
                    
                # Wait for available thread slot
                semaphore.acquire()
                
                # Create and start worker thread
                thread = threading.Thread(
                    target=self._scan_worker,
                    args=(port, semaphore),
                    daemon=True
                )
                thread.start()
                threads.append(thread)
                
                # Small delay based on timing profile
                if hasattr(self, 'scan_delay') and self.scan_delay > 0:
                    time.sleep(self.scan_delay)
            
            # Monitor thread completion
            self._monitor_threads(threads)
            
        except Exception as e:
            self.q.put(('error', f'Scanner error: {e}', None))
        finally:
            # Ensure scan completion is always signaled
            if not self._stop.is_set():
                self.q.put(('done', None, None))
    
    def _monitor_threads(self, threads):
        """Monitor thread completion and handle cleanup"""
        max_wait_time = 60  # Increased to 60 seconds
        start_wait = time.time()
        
        while threads and not self._stop.is_set():
            # Remove completed threads
            threads = [t for t in threads if t.is_alive()]
            
            # Check if all scanning is complete
            with self._lock:
                if self._scanned >= self.total:
                    break
            
            # Check for timeout
            if time.time() - start_wait > max_wait_time:
                break
            
            time.sleep(0.1)
        
        # Wait for remaining threads with timeout
        for thread in threads:
            if thread.is_alive():
                try:
                    thread.join(timeout=1.0)
                except:
                    pass
        
        # Ensure scan completion is signaled
        if not self._stop.is_set():
            self.q.put(('done', None, None))
    
    def _scan_worker(self, port, sem):
        """Worker thread for scanning a single port"""
        try:
            self._scan(port)
        finally:
            sem.release()
    
    def _run_cve_analysis(self, port, service, banner):
        """Run CVE vulnerability detection"""
        try:
            from cve_detector import CVEDetector
            detector = CVEDetector()
            vulns = detector.detect_vulnerabilities(service, banner, port)
            return vulns
        except Exception as e:
            return []
    
    def _run_ssl_analysis(self, hostname, port):
        """Run SSL/TLS certificate analysis"""
        try:
            from ssl_analyzer import SSLAnalyzer
            analyzer = SSLAnalyzer()
            result = analyzer.analyze_certificate(hostname, port)
            return result
        except Exception as e:
            return {}
    
    def _run_service_enumeration(self, ip, port, service):
        """Run service-specific enumeration"""
        try:
            from service_enumerator import ServiceEnumerator
            enumerator = ServiceEnumerator()
            result = enumerator.enumerate_service(ip, port, service)
            return result
        except Exception as e:
            return {}


# ─────────────────────────────────────────────
#  Theme  —  Red & White  (matches web project)
# ─────────────────────────────────────────────
class Theme:
    # ── brand reds ────────────────────────────
    RED        = '#d32f2f'   # --primary-red
    RED_DARK   = '#c41c3b'   # --primary-red-dark
    RED_DEEP   = '#8b0000'   # --text-primary
    RED_MID    = '#b22222'   # --text-secondary
    RED_BRIGHT = '#dc143c'   # --text-muted

    # ── light surfaces ────────────────────────
    WHITE      = '#ffffff'
    BLUSH      = '#ffebee'   # --primary-red-light
    BLUSH_DARK = '#ffcdd2'   # --border-light

    # ── dark mode ─────────────────────────────
    D_BG     = '#1a0a0a'
    D_CARD   = '#2a1010'
    D_SURF   = '#3a1515'
    D_BORDER = '#7a2020'
    D_ENTRY  = '#220d0d'
    D_FG     = '#fff0f0'
    D_DIM    = '#c08080'

    def __init__(self, root):
        self.root  = root
        self.style = ttk.Style(root)
        self._mode = 'light'

    def apply(self, mode='light'):
        self._mode = mode
        p = self._palette(mode)
        self.root.configure(bg=p['bg'])
        s = self.style

        s.configure('BG.TFrame',   background=p['bg'])
        s.configure('Card.TFrame', background=p['card'])

        s.configure('Card.TLabelframe',
                    background=p['card'], 
                    foreground='#ffffff',  # White text for better visibility
                    font=('Segoe UI', 10, 'bold'),  # Smaller font
                    relief='raised', 
                    borderwidth=1)
        s.configure('Card.TLabelframe.Label',
                    background='#b71c1c',  # Dark red background
                    foreground='#ffffff',  # White text
                    font=('Segoe UI', 10, 'bold'),
                    padding=(8, 4))  # Reduced padding

        s.configure('Card.TLabel',
                    background=p['card'], foreground=p['fg'],
                    font=('Segoe UI', 9))
        s.configure('BG.TLabel',
                    background=p['bg'], foreground=p['fg'],
                    font=('Segoe UI', 9))
        s.configure('Dim.TLabel',
                    background=p['card'], foreground=p['dim'],
                    font=('Segoe UI', 8))
        s.configure('Title.TLabel',
                    background=p['bg'], foreground=self.RED_DEEP,
                    font=('Segoe UI', 15, 'bold'))
        s.configure('Sub.TLabel',
                    background=p['bg'], foreground=self.RED_MID,
                    font=('Segoe UI', 8))

        s.configure('E.TEntry',
                    fieldbackground=p['entry'], foreground=p['fg'],
                    insertcolor=self.RED,
                    bordercolor=p['border'],
                    lightcolor=p['border'], darkcolor=p['border'])

        s.configure('E.TCombobox',
                    fieldbackground=p['entry'], foreground=p['fg'],
                    selectbackground=self.RED, selectforeground='#ffffff',
                    bordercolor=p['border'])
        s.map('E.TCombobox',
              fieldbackground=[('readonly', p['entry'])],
              foreground=[('readonly', p['fg'])])

        s.configure('E.TCheckbutton',
                    background=p['card'], foreground=p['fg'],
                    font=('Segoe UI', 9))
        s.map('E.TCheckbutton',
              background=[('active', p['surf'])],
              foreground=[('active', self.RED)],
              indicatorcolor=[('selected', self.RED), ('active', self.RED_DARK)])

        # Primary button — solid red, white text
        s.configure('Primary.TButton',
                    background=self.RED, foreground='#ffffff',
                    font=('Segoe UI', 11, 'bold'),
                    relief='flat', padding=(18, 8))
        s.map('Primary.TButton',
              background=[('active', self.RED_DARK), ('pressed', self.RED_DEEP),
                          ('disabled', p['surf'])],
              foreground=[('disabled', p['dim'])])

        # Secondary button — blush bg, red text
        s.configure('Secondary.TButton',
                    background=p['surf'], foreground=self.RED,
                    font=('Segoe UI', 10, 'bold'),
                    relief='flat', padding=(14, 7))
        s.map('Secondary.TButton',
              background=[('active', self.BLUSH_DARK), ('pressed', self.RED_DEEP),
                          ('disabled', p['card'])],
              foreground=[('active', self.RED_DEEP), ('disabled', p['dim'])])

        s.configure('Horizontal.TProgressbar',
                    background=self.RED, troughcolor=p['surf'],
                    bordercolor=p['border'], thickness=14)

        return p

    def _palette(self, mode):
        if mode == 'dark':
            return dict(bg=self.D_BG, card=self.D_CARD, surf=self.D_SURF,
                        border=self.D_BORDER, entry=self.D_ENTRY,
                        fg=self.D_FG, dim=self.D_DIM)
        # light — exact web project palette
        return dict(bg=self.WHITE, card=self.BLUSH,
                    surf=self.BLUSH_DARK, border=self.BLUSH_DARK,
                    entry=self.WHITE, fg=self.RED_DEEP, dim=self.RED_MID)

    @property
    def mode(self): return self._mode


# ─────────────────────────────────────────────
#  GUI
# ─────────────────────────────────────────────
class ScannerGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        try:
            self.title('NETWORK PORT SCANNER-DGC')
            self.geometry('1200x800')
            self.minsize(1100, 700)
            self.resizable(True, True)

            self.scanner        = None
            self.scanner_thread = None
            self.start_time     = None
            self._scan_done     = False
            self._poll_ms       = 100
            self.history        = []
            self.current_tree   = None
            self.scan_queue     = []
            self.current_targets = []
            self.os_guess       = None
            
            # Initialize database with error handling
            try:
                self.database = ScanDatabase()
            except Exception as e:
                print(f"Database init warning: {e}")
                self.database = None

            self.theme     = Theme(self)
            self._mode_var = tk.StringVar(value='light')

            self.var_target  = tk.StringVar()
            self.var_ports   = tk.StringVar(value='1-1024')
            self.var_profile = tk.StringVar(value='Quick')
            self.var_timing  = tk.StringVar(value='normal')
            self.var_udp     = tk.BooleanVar(value=False)
            self.var_banner  = tk.BooleanVar(value=True)
            self.var_os      = tk.BooleanVar(value=True)
            self.var_ping    = tk.BooleanVar(value=True)
            self.var_stealth = tk.BooleanVar(value=False)
            self.var_cve = tk.BooleanVar(value=False)
            self.var_ssl = tk.BooleanVar(value=False)
            self.var_enum = tk.BooleanVar(value=False)
            self.var_status  = tk.StringVar(value='Ready')
            self.var_elapsed = tk.StringVar(value='00:00')
            
            # Initialize enhanced features with error handling
            try:
                self.cve_detector = CVEDetector() if CVE_AVAILABLE else None
            except:
                self.cve_detector = None
            try:
                self.ssl_analyzer = SSLAnalyzer() if SSL_AVAILABLE else None
            except:
                self.ssl_analyzer = None
            try:
                self.service_enum = ServiceEnumerator() if ENUMERATOR_AVAILABLE else None
            except:
                self.service_enum = None
            try:
                self.scheduler = ScanScheduler() if SCHEDULER_AVAILABLE else None
            except:
                self.scheduler = None
            try:
                self.visualizer = NetworkVisualizer() if VISUALIZER_AVAILABLE else None
            except:
                self.visualizer = None

            self._build()
            self._theme('light')
            
            # Bind close event
            self.protocol("WM_DELETE_WINDOW", self._on_close)
        except Exception as e:
            print(f"GUI initialization error: {e}")
            import traceback
            traceback.print_exc()
            raise

    # ── theme ──────────────────────────────────────────────────
    def _theme(self, mode):
        p = self.theme.apply(mode)
        self._root_frm.configure(bg=p['bg'])
        # Treeview styling with better visibility
        s = self.theme.style
        s.configure('Treeview', 
                    background=p['entry'], 
                    foreground=p['fg'],
                    fieldbackground=p['entry'], 
                    borderwidth=1, 
                    relief='solid',
                    rowheight=22)  # Reduced row height
        s.configure('Treeview.Heading', 
                    background='#b71c1c',  # Darker red for better contrast
                    foreground='#ffffff',
                    font=('Segoe UI', 9, 'bold'),  # Smaller font
                    relief='raised',
                    borderwidth=2,
                    padding=(6, 4))  # Reduced padding
        s.map('Treeview.Heading', 
              background=[('active', '#8b0000')],  # Even darker on hover
              foreground=[('active', '#ffffff')],
              relief=[('active', 'raised')])
        s.map('Treeview', 
              background=[('selected', Theme.RED)],
              foreground=[('selected', '#ffffff')])
        
        # Notebook tab styling for better visibility
        s.configure('TNotebook', background=p['card'], borderwidth=0)
        s.configure('TNotebook.Tab', 
                    background='#b71c1c',  # Dark red background
                    foreground='#ffffff',  # White text
                    font=('Segoe UI', 9, 'bold'),  # Smaller font
                    padding=(12, 6),  # Reduced padding
                    borderwidth=1,
                    relief='raised')
        s.map('TNotebook.Tab',
              background=[('selected', '#8b0000'),  # Darker when selected
                         ('active', '#d32f2f')],  # Lighter on hover
              foreground=[('selected', '#ffffff'),
                         ('active', '#ffffff')],
              relief=[('selected', 'sunken')])
        # recolor tk.Buttons only if they exist
        btn_surf   = Theme.BLUSH_DARK if mode == 'light' else Theme.D_SURF
        btn_surf_fg = Theme.RED_DEEP  if mode == 'light' else Theme.D_FG
        if hasattr(self, 'btn_start'):
            self.btn_start.configure(bg=Theme.RED, fg='#ffffff',
                                     activebackground=Theme.RED_DARK)
        if hasattr(self, 'btn_stop'):
            self.btn_stop.configure(bg=btn_surf, fg=btn_surf_fg,
                                    activebackground=Theme.RED, activeforeground='#ffffff')
        if hasattr(self, 'btn_clear'):
            self.btn_clear.configure(bg=btn_surf, fg=btn_surf_fg,
                                     activebackground=Theme.RED, activeforeground='#ffffff')
        if hasattr(self, 'btn_export_csv'):
            self.btn_export_csv.configure(bg=btn_surf, fg=btn_surf_fg,
                                          activebackground=Theme.RED, activeforeground='#ffffff')
        if hasattr(self, 'btn_export_html'):
            self.btn_export_html.configure(bg=btn_surf, fg=btn_surf_fg,
                                           activebackground=Theme.RED, activeforeground='#ffffff')

    def _toggle_theme(self):
        new = 'light' if self._mode_var.get() == 'dark' else 'dark'
        self._mode_var.set(new)
        self._theme(new)

    # ── build ──────────────────────────────────────────────────
    def _build(self):
        self._root_frm = tk.Frame(self, bg=Theme.WHITE)
        self._root_frm.pack(fill='both', expand=True, padx=16, pady=12)

        self._build_header()
        self._build_target_row()
        self._build_options_row()
        self._build_advanced_features()
        self._build_action_bar()
        self._build_status_bar()
        self._build_results()

    # ── header ─────────────────────────────────────────────────
    def _build_header(self):
        frm = ttk.Frame(self._root_frm, style='BG.TFrame')
        frm.pack(fill='x', pady=(0, 10))

        ttk.Label(frm, text='⬡  NETWORK PORT SCANNER-DGC',
                  style='Title.TLabel').pack(side='left')

        right = ttk.Frame(frm, style='BG.TFrame')
        right.pack(side='right')
        ttk.Button(right, text='🌗  Theme',
                   command=self._toggle_theme,
                   style='Secondary.TButton').pack(side='left')

    # ── target + ports row ─────────────────────────────────────
    def _build_target_row(self):
        frm = ttk.LabelFrame(self._root_frm, text='  🎯  Target & Ports  ',
                             style='Card.TLabelframe')
        frm.pack(fill='x', pady=(0, 6))

        inner = ttk.Frame(frm, style='Card.TFrame')
        inner.pack(fill='x', padx=14, pady=10)

        # Target
        ttk.Label(inner, text='Target', style='Card.TLabel').grid(
            row=0, column=0, sticky='w', pady=(0, 4))
        self.ent_target = ttk.Entry(inner, textvariable=self.var_target,
                                    width=38, style='E.TEntry',
                                    font=('Segoe UI', 10))
        self.ent_target.grid(row=1, column=0, sticky='ew', padx=(0, 20))
        ttk.Label(inner, text='IP address or hostname  (e.g. 192.168.1.1)',
                  style='Dim.TLabel').grid(row=2, column=0, sticky='w', pady=(2, 0))

        # Ports
        ttk.Label(inner, text='Ports', style='Card.TLabel').grid(
            row=0, column=1, sticky='w', pady=(0, 4))
        self.ent_ports = ttk.Entry(inner, textvariable=self.var_ports,
                                   width=22, style='E.TEntry',
                                   font=('Segoe UI', 10))
        self.ent_ports.grid(row=1, column=1, sticky='ew', padx=(0, 20))
        ttk.Label(inner, text='e.g.  22,80,443  or  1-1024',
                  style='Dim.TLabel').grid(row=2, column=1, sticky='w', pady=(2, 0))

        # Profile
        ttk.Label(inner, text='Profile', style='Card.TLabel').grid(
            row=0, column=2, sticky='w', pady=(0, 4))
        self.cmb = ttk.Combobox(inner, textvariable=self.var_profile,
                                values=list(SCAN_PROFILES.keys()),
                                state='readonly', width=10, style='E.TCombobox',
                                font=('Segoe UI', 10))
        self.cmb.grid(row=1, column=2, sticky='w')
        self.cmb.bind('<<ComboboxSelected>>', self._on_profile)

        inner.grid_columnconfigure(0, weight=3)
        inner.grid_columnconfigure(1, weight=2)
        inner.grid_columnconfigure(2, weight=1)

    # ── options row ────────────────────────────────────────────
    def _build_options_row(self):
        frm = ttk.LabelFrame(self._root_frm, text='  ⚙️  Basic Scan Options  ',
                             style='Card.TLabelframe')
        frm.pack(fill='x', pady=(0, 6))

        inner = ttk.Frame(frm, style='Card.TFrame')
        inner.pack(fill='x', padx=14, pady=8)

        checks = [
            ('🔌  UDP Scan',          self.var_udp),
            ('🏷️  Banner Grab',       self.var_banner),
            ('🖥️  OS Detection',      self.var_os),
            ('📡  Ping First',        self.var_ping),
            ('🥷  Stealth Mode',      self.var_stealth),
        ]
        for i, (label, var) in enumerate(checks):
            ttk.Checkbutton(inner, text=label, variable=var,
                            style='E.TCheckbutton').grid(
                row=0, column=i, padx=(0, 20), sticky='w')

        ttk.Label(inner,
                  text='Basic scanning options  •  Enable advanced features below',
                  style='Dim.TLabel').grid(row=1, column=0, columnspan=5,
                                           sticky='w', pady=(6, 0))
    
    # ── advanced features row ──────────────────────────────────
    def _build_advanced_features(self):
        frm = ttk.LabelFrame(self._root_frm, text='  🔥  Advanced Security Features  ',
                             style='Card.TLabelframe')
        frm.pack(fill='x', pady=(0, 6))

        inner = ttk.Frame(frm, style='Card.TFrame')
        inner.pack(fill='x', padx=14, pady=8)

        # Row 1: High-priority features
        checks = [
            ('🔍  CVE Detection', self.var_cve, CVE_AVAILABLE),
            ('🔒  SSL/TLS Analysis', self.var_ssl, SSL_AVAILABLE),
            ('🔎  Service Enumeration', self.var_enum, ENUMERATOR_AVAILABLE),
        ]
        for i, (label, var, available) in enumerate(checks):
            state = 'normal' if available else 'disabled'
            cb = ttk.Checkbutton(inner, text=label, variable=var,
                                style='E.TCheckbutton', state=state)
            cb.grid(row=0, column=i, padx=(0, 20), sticky='w')
            if not available:
                var.set(False)

        ttk.Label(inner,
                  text='🔥 Find vulnerabilities, analyze certificates, enumerate services',
                  style='Dim.TLabel').grid(row=1, column=0, columnspan=3,
                                           sticky='w', pady=(6, 0))

    # ── action bar ─────────────────────────────────────────────
    def _build_action_bar(self):
        # Main action bar
        frm = ttk.Frame(self._root_frm, style='BG.TFrame')
        frm.pack(fill='x', pady=(0, 4))

        # Left side - Control buttons
        left_frame = ttk.Frame(frm, style='BG.TFrame')
        left_frame.pack(side='left')
        
        self.btn_start = tk.Button(
            left_frame, text='▶ START SCAN',
            command=self._start,
            bg=Theme.RED, fg='#ffffff',
            activebackground=Theme.RED_DARK, activeforeground='#ffffff',
            disabledforeground='#ffcdd2',
            font=('Segoe UI', 10, 'bold'),
            relief='flat', bd=0, padx=18, pady=8, cursor='hand2')
        self.btn_start.pack(side='left', padx=(0, 6))

        self.btn_stop = tk.Button(
            left_frame, text='⏹ Stop',
            command=self._stop,
            bg=Theme.BLUSH_DARK, fg=Theme.RED_DEEP,
            activebackground=Theme.RED, activeforeground='#ffffff',
            font=('Segoe UI', 9, 'bold'),
            relief='flat', bd=0, padx=14, pady=8, cursor='hand2',
            state='disabled')
        self.btn_stop.pack(side='left', padx=(0, 6))

        self.btn_clear = tk.Button(
            left_frame, text='🗑 Clear',
            command=self._clear,
            bg=Theme.BLUSH_DARK, fg=Theme.RED_DEEP,
            activebackground=Theme.RED, activeforeground='#ffffff',
            font=('Segoe UI', 9, 'bold'),
            relief='flat', bd=0, padx=14, pady=8, cursor='hand2')
        self.btn_clear.pack(side='left')
        
        # Export buttons row
        export_frm = ttk.Frame(self._root_frm, style='BG.TFrame')
        export_frm.pack(fill='x', pady=(0, 8))
        
        ttk.Label(export_frm, text='Export:', style='BG.TLabel', font=('Segoe UI', 9, 'bold')).pack(side='left', padx=(0, 10))

        self.btn_export_csv = tk.Button(
            export_frm, text='📊 CSV',
            command=self._export_csv,
            bg=Theme.BLUSH_DARK, fg=Theme.RED_DEEP,
            activebackground=Theme.RED, activeforeground='#ffffff',
            font=('Segoe UI', 9, 'bold'),
            relief='flat', bd=0, padx=12, pady=6, cursor='hand2',
            state='disabled')
        self.btn_export_csv.pack(side='left', padx=(0, 6))

        self.btn_export_json = tk.Button(
            export_frm, text='💾 JSON',
            command=self._export_json,
            bg=Theme.BLUSH_DARK, fg=Theme.RED_DEEP,
            activebackground=Theme.RED, activeforeground='#ffffff',
            font=('Segoe UI', 9, 'bold'),
            relief='flat', bd=0, padx=12, pady=6, cursor='hand2',
            state='disabled')
        self.btn_export_json.pack(side='left', padx=(0, 6))
        
        self.btn_export_html = tk.Button(
            export_frm, text='🌐 HTML',
            command=self._export_html,
            bg=Theme.BLUSH_DARK, fg=Theme.RED_DEEP,
            activebackground=Theme.RED, activeforeground='#ffffff',
            font=('Segoe UI', 9, 'bold'),
            relief='flat', bd=0, padx=12, pady=6, cursor='hand2',
            state='disabled')
        self.btn_export_html.pack(side='left', padx=(0, 6))
        
        self.btn_export_pdf = tk.Button(
            export_frm, text='📄 PDF',
            command=self._export_pdf,
            bg=Theme.BLUSH_DARK, fg=Theme.RED_DEEP,
            activebackground=Theme.RED, activeforeground='#ffffff',
            font=('Segoe UI', 9, 'bold'),
            relief='flat', bd=0, padx=12, pady=6, cursor='hand2',
            state='disabled')
        self.btn_export_pdf.pack(side='left', padx=(0, 6))
        
        ttk.Label(export_frm, text='  |  Tools:', style='BG.TLabel', font=('Segoe UI', 9, 'bold')).pack(side='left', padx=(10, 10))
        
        self.btn_schedule = tk.Button(
            export_frm, text='⏰ Schedule',
            command=self._schedule_scan,
            bg=Theme.BLUSH_DARK, fg=Theme.RED_DEEP,
            activebackground=Theme.RED, activeforeground='#ffffff',
            font=('Segoe UI', 9, 'bold'),
            relief='flat', bd=0, padx=12, pady=6, cursor='hand2',
            state='normal' if SCHEDULER_AVAILABLE else 'disabled')
        self.btn_schedule.pack(side='left', padx=(0, 6))
        
        self.btn_visualize = tk.Button(
            export_frm, text='🌐 Visualize',
            command=self._visualize_network,
            bg=Theme.BLUSH_DARK, fg=Theme.RED_DEEP,
            activebackground=Theme.RED, activeforeground='#ffffff',
            font=('Segoe UI', 9, 'bold'),
            relief='flat', bd=0, padx=12, pady=6, cursor='hand2',
            state='disabled')
        self.btn_visualize.pack(side='left')

    # ── status bar ─────────────────────────────────────────────
    def _build_status_bar(self):
        frm = ttk.Frame(self._root_frm, style='BG.TFrame')
        frm.pack(fill='x', pady=(0, 6))

        # status pill left
        self.lbl_status = ttk.Label(frm, textvariable=self.var_status,
                                    style='BG.TLabel',
                                    font=('Segoe UI', 9, 'bold'))
        self.lbl_status.pack(side='left', padx=(0, 12))

        # elapsed right
        ttk.Label(frm, textvariable=self.var_elapsed,
                  style='BG.TLabel').pack(side='right')

        # progress full width below
        self.progress = ttk.Progressbar(self._root_frm, orient='horizontal',
                                        mode='determinate',
                                        style='Horizontal.TProgressbar')
        self.progress.pack(fill='x', pady=(0, 6))

    # ── results pane ───────────────────────────────────────────
    def _build_results(self):
        frm = ttk.LabelFrame(self._root_frm, text='  📋  Scan Results  ',
                             style='Card.TLabelframe')
        frm.pack(fill='both', expand=True)

        # Phase 3: Notebook with tabs
        self.notebook = ttk.Notebook(frm)
        self.notebook.pack(fill='both', expand=True, padx=6, pady=6)

        # Current scan tab
        self._create_scan_tab('Current Scan')

    def _create_scan_tab(self, title):
        """Create a new tab with treeview"""
        tab_frame = ttk.Frame(self.notebook, style='Card.TFrame')
        self.notebook.add(tab_frame, text=title)

        # Treeview with columns: Port, IP, URL, Service, Status, Banner, OS
        columns = ('Port', 'IP', 'URL', 'Service', 'Status', 'Banner', 'OS')
        tree = ttk.Treeview(tab_frame, columns=columns, show='headings', height=15)

        # Configure columns with better visibility
        tree.heading('Port', text='Port', command=lambda: self._sort_tree(tree, 'Port', False))
        tree.heading('IP', text='IP Address', command=lambda: self._sort_tree(tree, 'IP', False))
        tree.heading('URL', text='Access URL', command=lambda: self._sort_tree(tree, 'URL', False))
        tree.heading('Service', text='Service', command=lambda: self._sort_tree(tree, 'Service', False))
        tree.heading('Status', text='Status', command=lambda: self._sort_tree(tree, 'Status', False))
        tree.heading('Banner', text='Banner Info', command=lambda: self._sort_tree(tree, 'Banner', False))
        tree.heading('OS', text='Operating System', command=lambda: self._sort_tree(tree, 'OS', False))

        tree.column('Port', width=70, anchor='center', minwidth=50)
        tree.column('IP', width=120, anchor='center', minwidth=100)
        tree.column('URL', width=200, anchor='w', minwidth=150)
        tree.column('Service', width=100, anchor='w', minwidth=80)
        tree.column('Status', width=100, anchor='center', minwidth=80)
        tree.column('Banner', width=200, anchor='w', minwidth=150)
        tree.column('OS', width=180, anchor='w', minwidth=120)

        tree.pack(fill='both', expand=True, side='left')
        
        # Make URLs clickable and show details on double-click
        tree.bind('<Double-1>', lambda event: self._on_result_double_click(event, tree))
        tree.bind('<Button-1>', lambda event: self._on_tree_click(event, tree))

        # Scrollbar
        scrollbar = ttk.Scrollbar(tab_frame, orient='vertical', command=tree.yview)
        scrollbar.pack(side='right', fill='y')
        tree.configure(yscrollcommand=scrollbar.set)

        # Set current_tree for the first tab
        if title == 'Current Scan':
            self.current_tree = tree

        return tree

    def _sort_tree(self, tree, col, reverse):
        """Sort treeview by column"""
        items = [(tree.set(child, col), child) for child in tree.get_children('')]
        if col == 'Port':
            items.sort(key=lambda x: int(x[0]) if x[0].isdigit() else 0, reverse=reverse)
        else:
            items.sort(reverse=reverse)
        for index, (_, child) in enumerate(items):
            tree.move(child, '', index)
        tree.heading(col, command=lambda: self._sort_tree(tree, col, not reverse))

    # ── profile ────────────────────────────────────────────────
    def _import_targets(self):
        """Import targets from file"""
        filepath = filedialog.askopenfilename(
            title='Import Targets - NETWORK PORT SCANNER-DGC',
            filetypes=[('Text files', '*.txt'), ('All files', '*.*')]
        )
        if filepath:
            try:
                targets = TargetParser.load_targets_from_file(filepath)
                self.var_target.set(', '.join(targets[:10]))  # Show first 10
                if len(targets) > 10:
                    messagebox.showinfo('Targets Loaded', 
                                       f'Loaded {len(targets)} targets. Showing first 10 in field.')
                else:
                    messagebox.showinfo('Targets Loaded', f'Loaded {len(targets)} targets.')
            except Exception as e:
                messagebox.showerror('Import Error', str(e))
    def _generate_url(self, ip, port, service):
        """Generate accessible URL for open ports - FIXED"""
        service_lower = service.lower()
        
        # HTTP services - ALWAYS use http:// or https://
        if port == 80 or 'http' in service_lower and 'https' not in service_lower:
            return f'http://{ip}'
        elif port == 443 or 'https' in service_lower or 'ssl' in service_lower or 'tls' in service_lower:
            return f'https://{ip}'
        elif port == 8080:
            return f'http://{ip}:8080'
        elif port == 8000:
            return f'http://{ip}:8000'
        elif port == 8888:
            return f'http://{ip}:8888'
        elif port == 8443:
            return f'https://{ip}:8443'
        elif port == 9000:
            return f'http://{ip}:9000'
        elif port == 9090:
            return f'http://{ip}:9090'
        
        # FTP services
        elif port == 21 or 'ftp' in service_lower:
            return f'ftp://{ip}'
        
        # SSH services
        elif port == 22 or 'ssh' in service_lower:
            return f'ssh://{ip}'
        
        # Telnet services
        elif port == 23 or 'telnet' in service_lower:
            return f'telnet://{ip}'
        
        # SMTP services
        elif port == 25 or 'smtp' in service_lower:
            return f'smtp://{ip}'
        elif port == 587:
            return f'smtp://{ip}:587'
        
        # RDP services
        elif port == 3389 or 'rdp' in service_lower:
            return f'rdp://{ip}'
        
        # VNC services
        elif port == 5900 or 'vnc' in service_lower:
            return f'vnc://{ip}'
        
        # Database services
        elif port == 3306 or 'mysql' in service_lower:
            return f'mysql://{ip}:3306'
        elif port == 5432 or 'postgresql' in service_lower:
            return f'postgresql://{ip}:5432'
        elif port == 1433 or 'mssql' in service_lower or 'sql server' in service_lower:
            return f'mssql://{ip}:1433'
        elif port == 27017 or 'mongodb' in service_lower:
            return f'mongodb://{ip}:27017'
        elif port == 6379 or 'redis' in service_lower:
            return f'redis://{ip}:6379'
        
        # Generic TCP connection
        else:
            return f'http://{ip}:{port}'

    def _get_resolved_ip(self):
        """Get the resolved IP address for the current target"""
        if hasattr(self.scanner, 'target'):
            try:
                return socket.gethostbyname(self.scanner.target)
            except:
                return self.scanner.target
        return self.var_target.get().strip()

    def _on_url_click(self, event, tree):
        """Handle URL clicks in treeview"""
        try:
            item = tree.selection()[0]
            values = tree.item(item, 'values')
            if len(values) >= 3:  # URL is in column 2 (index 2)
                url = values[2]
                if url and url.startswith(('http://', 'https://', 'ftp://', 'ssh://', 'rdp://', 'vnc://')):
                    import webbrowser
                    webbrowser.open(url)
                    messagebox.showinfo('URL Opened', f'Opening URL in browser:\n{url}')
                elif url and url.startswith(('tcp://', 'mysql://', 'postgresql://', 'mssql://', 'mongodb://', 'redis://')):
                    messagebox.showinfo('Service URL', f'Service URL copied to clipboard:\n{url}\n\nUse appropriate client to connect.')
                    # Copy to clipboard
                    self.clipboard_clear()
                    self.clipboard_append(url)
        except (IndexError, tk.TclError):
            pass
    
    def _on_tree_click(self, event, tree):
        """Handle single clicks to show URL info"""
        try:
            region = tree.identify_region(event.x, event.y)
            if region == 'cell':
                column = tree.identify_column(event.x)
                if column == '#3':  # URL column
                    item = tree.identify_row(event.y)
                    if item:
                        values = tree.item(item, 'values')
                        if len(values) >= 3:
                            url = values[2]
                            if url:
                                tree.configure(cursor='hand2')
                                return
            tree.configure(cursor='')
        except (IndexError, tk.TclError):
            tree.configure(cursor='')
    
    def _on_result_double_click(self, event, tree):
        """Handle double-click to show detailed analysis"""
        try:
            item = tree.selection()[0]
            values = tree.item(item, 'values')
            if len(values) < 1:
                return
            
            port = int(values[0])
            
            # Find the result data
            result_data = None
            if self.scanner and self.scanner.open_ports:
                for result in self.scanner.open_ports:
                    if result['port'] == port:
                        result_data = result
                        break
            
            if not result_data:
                return
            
            # Check if URL column was clicked
            column = tree.identify_column(event.x)
            if column == '#3':  # URL column
                url = values[2]
                if url and url.startswith(('http://', 'https://', 'ftp://', 'ssh://')):
                    import webbrowser
                    webbrowser.open(url)
                    return
            
            # Show detailed analysis dialog
            self._show_analysis_dialog(result_data)
            
        except (IndexError, tk.TclError, ValueError):
            pass
    
    def _show_analysis_dialog(self, result):
        """Show detailed analysis dialog for a port"""
        dialog = tk.Toplevel(self)
        dialog.title(f"Port {result['port']} - Detailed Analysis")
        dialog.geometry('700x600')
        dialog.resizable(True, True)
        
        # Create notebook for tabs
        notebook = ttk.Notebook(dialog)
        notebook.pack(fill='both', expand=True, padx=10, pady=10)
        
        # Basic Info Tab
        basic_frame = ttk.Frame(notebook)
        notebook.add(basic_frame, text='Basic Info')
        
        basic_text = tk.Text(basic_frame, wrap='word', font=('Consolas', 10))
        basic_text.pack(fill='both', expand=True, padx=5, pady=5)
        
        basic_info = f"""Port: {result['port']}
Protocol: {result['proto']}
Service: {result['service']}
Status: {result['status']}
Banner: {result.get('banner', 'N/A')}
OS Guess: {result.get('os_guess', 'Unknown')}
"""
        basic_text.insert('1.0', basic_info)
        basic_text.config(state='disabled')
        
        # CVE Tab
        if result.get('cve_vulns'):
            cve_frame = ttk.Frame(notebook)
            notebook.add(cve_frame, text=f'CVE ({len(result["cve_vulns"])})')
            
            cve_text = tk.Text(cve_frame, wrap='word', font=('Consolas', 9))
            cve_text.pack(fill='both', expand=True, padx=5, pady=5)
            
            cve_info = "CVE VULNERABILITIES DETECTED\n" + "="*50 + "\n\n"
            for vuln in result['cve_vulns']:
                cve_info += f"CVE: {vuln.get('cve', 'N/A')}\n"
                cve_info += f"Severity: {vuln.get('severity', 'UNKNOWN')}\n"
                cve_info += f"CVSS Score: {vuln.get('score', 0.0)}\n"
                cve_info += f"Description: {vuln.get('description', 'No description')}\n"
                cve_info += "\n" + "-"*50 + "\n\n"
            
            cve_text.insert('1.0', cve_info)
            cve_text.config(state='disabled')
        
        # SSL Tab
        if result.get('ssl_info'):
            ssl_frame = ttk.Frame(notebook)
            notebook.add(ssl_frame, text=f'SSL/TLS ({result.get("ssl_grade", "F")})')
            
            ssl_text = tk.Text(ssl_frame, wrap='word', font=('Consolas', 9))
            ssl_text.pack(fill='both', expand=True, padx=5, pady=5)
            
            ssl_info = result['ssl_info']
            ssl_report = "SSL/TLS CERTIFICATE ANALYSIS\n" + "="*50 + "\n\n"
            ssl_report += f"Security Grade: {ssl_info.get('grade', 'F')}\n"
            ssl_report += f"Security Score: {ssl_info.get('score', 0)}/100\n\n"
            
            cert = ssl_info.get('certificate', {})
            if cert:
                ssl_report += f"Certificate CN: {cert.get('common_name', 'Unknown')}\n"
                ssl_report += f"Issuer: {cert.get('issuer', {}).get('organizationName', 'Unknown')}\n"
                ssl_report += f"Valid Until: {cert.get('not_after', 'Unknown')}\n"
                ssl_report += f"Days Remaining: {cert.get('days_until_expiry', 'Unknown')}\n\n"
            
            if ssl_info.get('issues'):
                ssl_report += "CRITICAL ISSUES:\n"
                for issue in ssl_info['issues']:
                    ssl_report += f"  • {issue}\n"
                ssl_report += "\n"
            
            if ssl_info.get('warnings'):
                ssl_report += "WARNINGS:\n"
                for warning in ssl_info['warnings']:
                    ssl_report += f"  • {warning}\n"
                ssl_report += "\n"
            
            if ssl_info.get('info'):
                ssl_report += "INFORMATION:\n"
                for info in ssl_info['info']:
                    ssl_report += f"  • {info}\n"
            
            ssl_text.insert('1.0', ssl_report)
            ssl_text.config(state='disabled')
        
        # Service Enumeration Tab
        if result.get('enum_data'):
            enum_frame = ttk.Frame(notebook)
            notebook.add(enum_frame, text=f'Enumeration ({result.get("enum_findings", 0)})')
            
            enum_text = tk.Text(enum_frame, wrap='word', font=('Consolas', 9))
            enum_text.pack(fill='both', expand=True, padx=5, pady=5)
            
            enum_data = result['enum_data']
            enum_report = f"SERVICE ENUMERATION: {enum_data.get('service', 'Unknown')}\n" + "="*50 + "\n\n"
            
            details = enum_data.get('details', {})
            if details:
                enum_report += "DETAILS:\n"
                for key, value in details.items():
                    enum_report += f"  {key}: {value}\n"
                enum_report += "\n"
            
            findings = enum_data.get('findings', [])
            if findings:
                enum_report += "FINDINGS:\n"
                for finding in findings:
                    enum_report += f"  • {finding}\n"
                enum_report += "\n"
            
            if enum_data.get('error'):
                enum_report += f"ERROR: {enum_data['error']}\n"
            
            enum_text.insert('1.0', enum_report)
            enum_text.config(state='disabled')
        
        # Close button
        ttk.Button(dialog, text='Close', command=dialog.destroy).pack(pady=10)

    def _on_profile(self, _=None):
        p = self.var_profile.get()
        if p == 'Custom':
            self.ent_ports.configure(state='normal')
        else:
            profile = SCAN_PROFILES[p]
            self.var_ports.set(profile['ports'])
            self.var_udp.set(profile['udp'])
            self.var_banner.set(profile['banner'])
            self.var_os.set(profile['os'])
            self.var_ping.set(profile['ping'])
            self.var_timing.set(profile['timing'])
            self.ent_ports.configure(state='disabled')

    # ── port parser ────────────────────────────────────────────
    @staticmethod
    def _parse_ports(s):
        ports = set()
        for part in s.split(','):
            part = part.strip()
            if '-' in part:
                a, b = part.split('-', 1)
                ports.update(range(int(a), int(b) + 1))
            else:
                ports.add(int(part))
        return sorted(ports)

    # ── scan control ───────────────────────────────────────────
    def _start(self):
        if self.scanner_thread and self.scanner_thread.is_alive():
            return

        target = self.var_target.get().strip()
        if not target:
            messagebox.showerror('Input Error', 'Enter a target IP or hostname.')
            return

        try:
            ports = self._parse_ports(self.var_ports.get())
        except ValueError:
            messagebox.showerror('Input Error', 'Invalid port format.  Use: 22,80 or 1-1024')
            return

        if not ports or any(not (0 <= p <= 65535) for p in ports):
            messagebox.showerror('Input Error', 'Ports must be 0 – 65535.')
            return

        # Parse targets using advanced parser
        try:
            self.current_targets = TargetParser.parse_targets(target)
            if len(self.current_targets) > 1:
                messagebox.showinfo('Multiple Targets', 
                                   f'Scanning {len(self.current_targets)} targets')
        except Exception as e:
            messagebox.showerror('Target Error', f'Error parsing targets: {e}')
            return
        
        # Start scanning first target (multi-target support)
        current_target = self.current_targets[0] if self.current_targets else target
        
        # Create scanner instance
        try:
            self.scanner = PortScanner(
                current_target, ports,
                udp_mode=self.var_udp.get(),
                banner_grab=self.var_banner.get(),
                ping_first=self.var_ping.get(),
                os_detect=self.var_os.get(),
                timing=self.var_timing.get()
            )
            
            # Set advanced feature flags
            self.scanner.run_cve_detection = self.var_cve.get() and CVE_AVAILABLE
            self.scanner.run_ssl_analysis = self.var_ssl.get() and SSL_AVAILABLE
            self.scanner.run_service_enum = self.var_enum.get() and ENUMERATOR_AVAILABLE
            
        except Exception as e:
            messagebox.showerror('Scanner Error', f'Failed to create scanner: {e}')
            return
        
        # Setup UI for scanning
        self._scan_done = False
        if hasattr(self, 'current_tree') and self.current_tree:
            for item in self.current_tree.get_children():
                self.current_tree.delete(item)

        self.btn_start.configure(state='disabled')
        self.btn_stop.configure(state='normal')
        self.btn_export_csv.configure(state='disabled')
        self.btn_export_json.configure(state='disabled')
        self.btn_export_html.configure(state='disabled')
        self.btn_export_pdf.configure(state='disabled')
        self.btn_visualize.configure(state='disabled')
        self.progress.configure(value=0, maximum=max(len(ports), 1))
        self.var_status.set('Starting scan...')
        self.start_time = time.time()
        self._tick()

        # Start scanner in separate thread
        self.scanner_thread = threading.Thread(target=self._run_scanner, daemon=True)
        self.scanner_thread.start()
        self.after(self._poll_ms, self._poll)
    
    def _run_scanner(self):
        """Run scanner in separate thread with proper error handling"""
        try:
            if not self.scanner:
                return
            # Validate and resolve target
            self.scanner.q.put(('info', 'Resolving target...', None))
            ip = self.scanner.resolve()
            self.scanner.q.put(('info', f'Target resolved to {ip}', None))
            
            # Run the actual scan
            self.scanner.run()
            
        except Exception as e:
            # Handle any scanner errors
            if self.scanner:
                self.scanner.q.put(('error', str(e), None))
                self.scanner.q.put(('done', None, None))
    
    def _is_valid_ip(self, ip):
        """Validate IP address format"""
        try:
            parts = ip.split('.')
            return len(parts) == 4 and all(0 <= int(part) <= 255 for part in parts)
        except:
            return False
    
    def _is_valid_hostname(self, hostname):
        """Validate hostname format"""
        if len(hostname) > 253:
            return False
        allowed = set('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-')
        return all(c in allowed for c in hostname) and not hostname.startswith('-') and not hostname.endswith('-')

    def _stop(self):
        if self.scanner:
            self.scanner.stop()
            self.var_status.set('Stopping…')

    def _clear(self):
        if hasattr(self, 'current_tree') and self.current_tree:
            for item in self.current_tree.get_children():
                self.current_tree.delete(item)
        self.progress.configure(value=0, maximum=1)
        self.var_status.set('Ready')
        self.var_elapsed.set('00:00')
        self.btn_export_csv.configure(state='disabled')
        self.btn_export_json.configure(state='disabled')
        self.btn_export_html.configure(state='disabled')
        self.btn_export_pdf.configure(state='disabled')
        self.btn_visualize.configure(state='disabled')

    def _export_csv(self):
        data = self._get_current_data()
        if not data:
            messagebox.showinfo('Export', 'No data to export.')
            return
        path = filedialog.asksaveasfilename(
            title='Export CSV - NETWORK PORT SCANNER-DGC', defaultextension='.csv',
            initialfile=f'DGC_scan_{int(time.time())}.csv',
            filetypes=[('CSV', '*.csv'), ('All', '*.*')])
        if not path: return
        try:
            with open(path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow(['# NETWORK PORT SCANNER-DGC - Developed by DGC'])
                writer.writerow(['# Scan Report Generated on:', datetime.now().strftime('%Y-%m-%d %H:%M:%S')])
                writer.writerow(['# Target:', self.var_target.get()])
                writer.writerow(['# Profile:', self.var_profile.get()])
                writer.writerow([''])
                writer.writerow(['Port', 'IP Address', 'Access URL', 'Service', 'Status', 'Banner', 'Operating System'])
                for result in data:
                    writer.writerow([
                        result['port'], result['ip'], result['url'], result['service'],
                        result['status'], result['banner'], result['os_guess']
                    ])
            messagebox.showinfo('Exported', f'CSV exported to:\n{path}')
        except OSError as e:
            messagebox.showerror('Export Error', str(e))

    def _export_json(self):
        data = self._get_current_data()
        if not data:
            messagebox.showinfo('Export', 'No data to export.')
            return
        path = filedialog.asksaveasfilename(
            title='Export JSON - NETWORK PORT SCANNER-DGC', defaultextension='.json',
            initialfile=f'DGC_scan_{int(time.time())}.json',
            filetypes=[('JSON', '*.json'), ('All', '*.*')])
        if not path: return
        try:
            export_data = {
                'application': 'NETWORK PORT SCANNER-DGC',
                'developer': 'DGC',
                'scan_info': {
                    'target': self.var_target.get(),
                    'resolved_ip': self._get_resolved_ip(),
                    'timestamp': datetime.now().isoformat(),
                    'profile': self.var_profile.get(),
                    'protocol': 'UDP' if self.var_udp.get() else 'TCP',
                    'total_ports': len(data),
                    'open_ports': len(data)
                },
                'results': data
            }
            with open(path, 'w', encoding='utf-8') as f:
                json.dump(export_data, f, indent=2)
            messagebox.showinfo('Exported', f'JSON exported to:\n{path}')
        except OSError as e:
            messagebox.showerror('Export Error', str(e))
    
    def _export_html(self):
        data = self._get_current_data()
        if not data:
            messagebox.showinfo('Export', 'No data to export.')
            return
        path = filedialog.asksaveasfilename(
            title='Export HTML Report - NETWORK PORT SCANNER-DGC', defaultextension='.html',
            initialfile=f'DGC_scan_report_{int(time.time())}.html',
            filetypes=[('HTML', '*.html'), ('All', '*.*')])
        if not path: return
        try:
            html_content = self._generate_html_report(data)
            with open(path, 'w', encoding='utf-8') as f:
                f.write(html_content)
            messagebox.showinfo('Exported', f'HTML report exported to:\n{path}')
        except OSError as e:
            messagebox.showerror('HTML Export Error', str(e))

    def _add_history_tab(self):
        """Add completed scan to history"""
        if not self.scanner or not self.scanner.open_ports:
            return
        timestamp = datetime.now().strftime('%H:%M:%S')
        target = self.var_target.get()
        tab_title = f'{target} - {timestamp}'
        tree = self._create_scan_tab(tab_title)
        
        # Populate history tab
        for result in sorted(self.scanner.open_ports, key=lambda x: x['port']):
            resolved_ip = self._get_resolved_ip()
            access_url = self._generate_url(resolved_ip, result['port'], result['service'])
            
            tree.insert('', 'end', values=(
                result['port'], 
                resolved_ip,
                access_url,
                result['service'],
                result['status'], 
                result.get('banner', '')[:50],
                result.get('os_guess', 'Unknown')
            ))
        
        # Store in history
        self.history.append({
            'timestamp': datetime.now().isoformat(),
            'target': target,
            'results': self.scanner.open_ports.copy()
        })

    # ── helpers ────────────────────────────────────────────────
    def _generate_html_report(self, data):
        """Generate professional HTML report"""
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        target = self.var_target.get()
        profile = self.var_profile.get()
        
        html = f'''
<!DOCTYPE html>
<html>
<head>
    <title>NETWORK PORT SCANNER-DGC Report - {target}</title>
    <style>
        body {{ font-family: 'Segoe UI', Arial, sans-serif; margin: 40px; background: #f5f5f5; }}
        .container {{ max-width: 1200px; margin: 0 auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        .header {{ border-bottom: 3px solid #d32f2f; padding-bottom: 20px; margin-bottom: 30px; }}
        .title {{ color: #d32f2f; font-size: 28px; font-weight: bold; margin: 0; }}
        .subtitle {{ color: #666; font-size: 16px; margin: 5px 0 0 0; }}
        .summary {{ background: #ffebee; padding: 20px; border-radius: 6px; margin: 20px 0; border-left: 4px solid #d32f2f; }}
        .summary-item {{ display: inline-block; margin-right: 30px; }}
        .summary-label {{ font-weight: bold; color: #d32f2f; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 20px; }}
        th {{ background: #d32f2f; color: white; padding: 12px; text-align: left; font-weight: bold; }}
        td {{ padding: 10px 12px; border-bottom: 1px solid #eee; }}
        tr:nth-child(even) {{ background: #f9f9f9; }}
        .open {{ color: #2e7d32; font-weight: bold; }}
        .filtered {{ color: #f57c00; font-weight: bold; }}
        .banner {{ font-family: monospace; background: #f5f5f5; padding: 4px 8px; border-radius: 3px; font-size: 12px; }}
        .footer {{ margin-top: 40px; padding-top: 20px; border-top: 1px solid #eee; color: #666; font-size: 14px; }}
        .dgc-brand {{ color: #d32f2f; font-weight: bold; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1 class="title">⬡ NETWORK PORT SCANNER-DGC Report</h1>
            <p class="subtitle">Professional Network Security Assessment by <span class="dgc-brand">DGC</span></p>
        </div>
        
        <div class="summary">
            <div class="summary-item"><span class="summary-label">Target:</span> {target}</div>
            <div class="summary-item"><span class="summary-label">Profile:</span> {profile}</div>
            <div class="summary-item"><span class="summary-label">Timestamp:</span> {timestamp}</div>
            <div class="summary-item"><span class="summary-label">Open Ports:</span> {len(data)}</div>
        </div>
        
        <h2>Scan Results</h2>
        <table>
            <thead>
                <tr>
                    <th>Port</th>
                    <th>IP Address</th>
                    <th>Access URL</th>
                    <th>Service</th>
                    <th>Status</th>
                    <th>Banner</th>
                    <th>Operating System</th>
                </tr>
            </thead>
            <tbody>
'''
        
        for result in data:
            status_class = 'open' if 'OPEN' in result['status'] else 'filtered'
            banner = result['banner'] if result['banner'] else '-'
            if len(banner) > 50:
                banner = banner[:50] + '...'
            
            html += f'''
                <tr>
                    <td><strong>{result['port']}</strong></td>
                    <td>{result['ip']}</td>
                    <td><a href="{result['url']}" target="_blank">{result['url']}</a></td>
                    <td>{result['service']}</td>
                    <td class="{status_class}">{result['status']}</td>
                    <td class="banner">{banner}</td>
                    <td>{result['os_guess'] if result['os_guess'] else 'Unknown'}</td>
                </tr>
'''
        
        html += f'''
            </tbody>
        </table>
        
        <div class="footer">
            <p>Generated by <span class="dgc-brand">NETWORK PORT SCANNER-DGC</span> on {timestamp}</p>
            <p>This report contains {len(data)} open/filtered ports discovered during the scan.</p>
            <p><strong>Developed by DGC</strong> - Professional Network Security Tools</p>
        </div>
    </div>
</body>
</html>
'''
        return html
    
    def _get_current_data(self):
        """Get data from current active tab"""
        if not hasattr(self, 'notebook'):
            return []
        
        current_tab = self.notebook.select()
        if not current_tab:
            return []
        
        # Find the treeview in current tab
        tab_widget = self.notebook.nametowidget(current_tab)
        for child in tab_widget.winfo_children():
            if isinstance(child, ttk.Treeview):
                data = []
                for item in child.get_children():
                    values = child.item(item)['values']
                    data.append({
                        'port': int(values[0]),
                        'ip': values[1],
                        'url': values[2],
                        'service': values[3],
                        'status': values[4],
                        'banner': values[5],
                        'os_guess': values[6]
                    })
                return data
        return []

    def _tick(self):
        if self.start_time and self.var_status.get() in ('Scanning…', 'Stopping…'):
            s = int(time.time() - self.start_time)
            self.var_elapsed.set(f'{s // 60:02d}:{s % 60:02d}')
            self.after(500, self._tick)

    def _finish(self):
        if self._scan_done:
            return
        self._scan_done = True
        
        try:
            # Calculate elapsed time
            elapsed_time = 0
            if self.start_time:
                elapsed_time = time.time() - self.start_time
                s = int(elapsed_time)
                self.var_elapsed.set(f'{s // 60:02d}:{s % 60:02d}')
            
            n = len(self.scanner.open_ports) if self.scanner else 0
            self.var_status.set(f'Done  ·  {n} open port(s)')
            
            # Reset UI state
            self.btn_start.configure(state='normal')
            self.btn_stop.configure(state='disabled')
            self.btn_export_csv.configure(state='normal' if n else 'disabled')
            self.btn_export_json.configure(state='normal' if n else 'disabled')
            self.btn_export_html.configure(state='normal' if n else 'disabled')
            self.btn_export_pdf.configure(state='normal' if n else 'disabled')
            self.btn_visualize.configure(state='normal' if n else 'disabled')
            
            # Save to database and add to history
            if n > 0 and self.scanner:
                try:
                    if self.database:
                        self.database.save_scan(
                            self.scanner.target,
                            self.var_profile.get(),
                            self.scanner.open_ports,
                            elapsed_time
                        )
                    self._add_history_tab()
                except Exception as e:
                    print(f"Database error: {e}")
            
            # Reset start time
            self.start_time = None
        except Exception as e:
            print(f"Finish error: {e}")
            self.btn_start.configure(state='normal')
            self.btn_stop.configure(state='disabled')

    def _poll(self):
        if not self.scanner:
            return
        try:
            processed = 0
            while processed < 10:  # Process max 10 items per poll
                kind, a, b = self.scanner.q.get_nowait()
                processed += 1
                if kind == 'open':
                    result = a
                    if hasattr(self, 'current_tree') and self.current_tree:
                        # Get resolved IP and generate URL
                        resolved_ip = self._get_resolved_ip()
                        access_url = self._generate_url(resolved_ip, result['port'], result['service'])
                        
                        # Insert with enhanced formatting
                        status_display = '✓ OPEN' if result['status'] == 'open' else '⚠ FILTERED'
                        
                        # Get banner - show actual banner or service name
                        banner_display = result.get('banner', '')
                        if not banner_display or banner_display == 'None' or banner_display is None:
                            banner_display = f"{result.get('service', 'Unknown')} Service"
                        else:
                            # Clean and truncate banner
                            banner_display = str(banner_display)[:100].replace('\n', ' ').replace('\r', ' ')
                            banner_display = ' '.join(banner_display.split())  # Remove extra spaces
                        
                        # Add CVE/SSL/Enum info to banner if available
                        if result.get('cve_count', 0) > 0:
                            banner_display += f" [CVE: {result['cve_count']}]"
                        if result.get('ssl_grade'):
                            banner_display += f" [SSL: {result['ssl_grade']}]"
                        if result.get('enum_findings', 0) > 0:
                            banner_display += f" [Findings: {result['enum_findings']}]"
                        
                        # Show specific OS or use detected OS
                        os_display = result.get('os_guess', '')
                        if not os_display or os_display == 'None' or os_display is None:
                            os_display = self.scanner.os_guess if (self.scanner and self.scanner.os_guess) else 'Unknown'
                        
                        item = self.current_tree.insert('', 'end', values=(
                            result['port'], 
                            resolved_ip,
                            access_url,
                            result['service'],
                            status_display,
                            banner_display,
                            os_display
                        ))
                        
                        # Auto-scroll to show new results
                        self.current_tree.see(item)
                        
                elif kind == 'os':
                    self.var_status.set(f'OS Detected: {a}')
                elif kind == 'info':
                    # Display informational messages in status
                    if not self._scan_done:
                        self.var_status.set(str(a))
                elif kind == 'error':
                    # Handle scanner errors
                    messagebox.showerror('Scanner Error', f'Scan failed: {a}')
                    self._finish()
                    return
                elif kind == 'progress':
                    self.progress.configure(maximum=max(b, 1), value=a)
                    if not self._scan_done:
                        pct = int(a / max(b, 1) * 100)
                        open_count = len(self.scanner.open_ports) if self.scanner else 0
                        self.var_status.set(f'Scanning… {a}/{b} ({pct}%) - {open_count} open')
                elif kind == 'done':
                    self._finish()
                    return
        except queue.Empty:
            pass
        except Exception as e:
            print(f"Poll error: {e}")
        
        # Continue polling if scanner is still running
        try:
            if self.scanner_thread and self.scanner_thread.is_alive():
                self.after(self._poll_ms, self._poll)
            elif not self._scan_done:
                self._finish()
        except:
            pass

    def _export_pdf(self):
        """Export scan results to PDF"""
        if not PDF_AVAILABLE:
            messagebox.showerror('PDF Export', 'PDF export not available. Install reportlab: pip install reportlab')
            return
        data = self._get_current_data()
        if not data:
            messagebox.showinfo('Export', 'No data to export.')
            return
        path = filedialog.asksaveasfilename(title='Export PDF - NETWORK PORT SCANNER-DGC',
            defaultextension='.pdf', initialfile=f'DGC_scan_report_{int(time.time())}.pdf',
            filetypes=[('PDF', '*.pdf'), ('All', '*.*')])
        if not path: return
        try:
            from pdf_report import PDFReportGenerator
            pdf_gen = PDFReportGenerator()
            
            # Prepare scan data in the format expected by PDF generator
            scan_data = {
                'target': self.var_target.get(),
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'profile': self.var_profile.get(),
                'protocol': 'UDP' if self.var_udp.get() else 'TCP',
                'banner_grab': self.var_banner.get(),
                'os_detect': self.var_os.get(),
                'timing': self.var_timing.get(),
                'total_ports_scanned': len(self.scanner.ports) if self.scanner else 0,
                'scan_duration': time.time() - self.start_time if self.start_time else 0,
                'results': data,
                'vulnerabilities': {},  # Add CVE data if available
                'ssl_analysis': {}  # Add SSL data if available
            }
            
            pdf_gen.generate_report(scan_data, path)
            messagebox.showinfo('Exported', f'PDF report exported to:\n{path}')
        except ImportError:
            messagebox.showerror('PDF Export Error', 'PDF library not installed. Run: pip install reportlab')
        except Exception as e:
            messagebox.showerror('PDF Export Error', f'Failed to generate PDF: {e}')
    
    def _schedule_scan(self):
        """Schedule recurring scans"""
        if not SCHEDULER_AVAILABLE:
            messagebox.showerror('Scheduler', 'Scheduler not available.')
            return
        dialog = tk.Toplevel(self)
        dialog.title('Schedule Scan - NETWORK PORT SCANNER-DGC')
        dialog.geometry('400x300')
        dialog.resizable(False, False)
        ttk.Label(dialog, text='Schedule Recurring Scan', font=('Segoe UI', 12, 'bold')).pack(pady=10)
        frame = ttk.Frame(dialog)
        frame.pack(padx=20, pady=10, fill='both', expand=True)
        ttk.Label(frame, text='Frequency:').grid(row=0, column=0, sticky='w', pady=5)
        freq_var = tk.StringVar(value='daily')
        freq_combo = ttk.Combobox(frame, textvariable=freq_var, values=['hourly', 'daily', 'weekly'], state='readonly')
        freq_combo.grid(row=0, column=1, sticky='ew', pady=5)
        ttk.Label(frame, text='Time (HH:MM):').grid(row=1, column=0, sticky='w', pady=5)
        time_var = tk.StringVar(value='00:00')
        time_entry = ttk.Entry(frame, textvariable=time_var)
        time_entry.grid(row=1, column=1, sticky='ew', pady=5)
        def save_schedule():
            try:
                if self.scheduler:
                    schedule_info = {'target': self.var_target.get(), 'ports': self.var_ports.get(),
                        'profile': self.var_profile.get(), 'frequency': freq_var.get(), 'time': time_var.get()}
                    self.scheduler.add_schedule(schedule_info)
                    messagebox.showinfo('Scheduled', f'Scan scheduled {freq_var.get()} at {time_var.get()}')
                    dialog.destroy()
            except Exception as e:
                messagebox.showerror('Schedule Error', str(e))
        ttk.Button(dialog, text='Save Schedule', command=save_schedule).pack(pady=10)
        ttk.Button(dialog, text='Cancel', command=dialog.destroy).pack()
    
    def _visualize_network(self):
        """Generate network visualization"""
        if not VISUALIZER_AVAILABLE:
            messagebox.showerror('Visualizer', 'Network visualizer not available.')
            return
        data = self._get_current_data()
        if not data:
            messagebox.showinfo('Visualize', 'No data to visualize.')
            return
        path = filedialog.asksaveasfilename(title='Save Network Visualization - NETWORK PORT SCANNER-DGC',
            defaultextension='.html', initialfile=f'DGC_network_map_{int(time.time())}.html',
            filetypes=[('HTML', '*.html'), ('All', '*.*')])
        if not path: return
        try:
            from network_visualizer import NetworkVisualizer
            viz = NetworkVisualizer()
            
            # Add hosts and services from scan data
            target_ip = self._get_resolved_ip()
            viz.add_host(target_ip, self.var_target.get(), self.scanner.os_guess if self.scanner else 'Unknown', [d['port'] for d in data])
            
            for result in data:
                viz.add_service(target_ip, result['port'], result['service'], result.get('banner'))
            
            # Generate HTML map
            viz.generate_html_map(path)
            messagebox.showinfo('Visualization Created', f'Network map saved to:\n{path}')
            import webbrowser
            webbrowser.open(path)
        except Exception as e:
            messagebox.showerror('Visualization Error', f'Failed to create visualization: {e}')


    def _on_close(self):
        """Handle window close event"""
        try:
            if self.scanner:
                self.scanner.stop()
            if self.scanner_thread and self.scanner_thread.is_alive():
                self.scanner_thread.join(timeout=2.0)
        except:
            pass
        self.destroy()


# ─────────────────────────────────────────────
#  Entry point
# ─────────────────────────────────────────────
def main():
    try:
        if sys.platform.startswith('win'):
            try:
                import ctypes
                ctypes.windll.kernel32.SetConsoleMode(
                    ctypes.windll.kernel32.GetStdHandle(-10), 7)
            except:
                pass
        app = ScannerGUI()
        app.mainloop()
    except Exception as e:
        print(f"Application error: {e}")
        import traceback
        traceback.print_exc()
        input("Press Enter to exit...")


if __name__ == '__main__':
    main()


