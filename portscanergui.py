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

COMMON_PORTS = {
    21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
    80: 'HTTP', 110: 'POP3', 135: 'RPC', 139: 'NetBIOS', 143: 'IMAP', 
    443: 'HTTPS', 445: 'SMB', 993: 'IMAPS', 995: 'POP3S',
    1433: 'MSSQL', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL',
    5900: 'VNC', 6379: 'Redis', 8080: 'HTTP-Alt', 8443: 'HTTPS-Alt'
}

SCAN_PROFILES = {
    'Quick': {'ports': '1-1024', 'udp': False, 'banner': False, 'os': False, 'ping': True, 'timing': 'normal'},
    'Full': {'ports': '1-65535', 'udp': False, 'banner': True, 'os': True, 'ping': True, 'timing': 'normal'},
    'Intense': {'ports': '1-1024', 'udp': True, 'banner': True, 'os': True, 'ping': True, 'timing': 'aggressive'},
    'Stealth': {'ports': '1-1024', 'udp': False, 'banner': False, 'os': False, 'ping': False, 'timing': 'sneaky'},
    'Web': {'ports': '80,443,8080,8443,8000,8888,9000,9090', 'udp': False, 'banner': True, 'os': False, 'ping': True, 'timing': 'normal'},
    'Database': {'ports': '1433,3306,5432,1521,27017,6379,11211', 'udp': False, 'banner': True, 'os': False, 'ping': True, 'timing': 'normal'},
    'Mail': {'ports': '25,110,143,993,995,587,465', 'udp': False, 'banner': True, 'os': False, 'ping': True, 'timing': 'normal'},
    'Custom': {'ports': '', 'udp': False, 'banner': False, 'os': False, 'ping': True, 'timing': 'normal'}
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
    
    def save_scan(self, target, profile, results, duration, notes=""):
        """Save scan results to database"""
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

    def _detect_os_from_banner(self, port, banner):
        """Detect specific OS from service banners"""
        if not banner:
            return None
            
        banner_lower = banner.lower()
        
        # Specific Windows versions
        if 'microsoft-iis/10.0' in banner_lower:
            return 'Windows Server 2016/2019'
        elif 'microsoft-iis/8.5' in banner_lower:
            return 'Windows Server 2012 R2'
        elif 'microsoft-iis/8.0' in banner_lower:
            return 'Windows Server 2012'
        elif 'microsoft-iis' in banner_lower:
            return 'Windows Server (IIS)'
        elif 'microsoft-httpapi/2.0' in banner_lower:
            return 'Windows 10/Server 2016+'
        elif 'windows' in banner_lower and 'server' in banner_lower:
            return 'Windows Server'
        elif 'microsoft' in banner_lower or 'windows' in banner_lower:
            return 'Windows System'
        
        # Specific Linux distributions
        elif 'ubuntu' in banner_lower:
            # Try to extract version
            if 'ubuntu/20.04' in banner_lower or '20.04' in banner_lower:
                return 'Ubuntu 20.04 LTS'
            elif 'ubuntu/18.04' in banner_lower or '18.04' in banner_lower:
                return 'Ubuntu 18.04 LTS'
            elif 'ubuntu/22.04' in banner_lower or '22.04' in banner_lower:
                return 'Ubuntu 22.04 LTS'
            else:
                return 'Ubuntu Linux'
        elif 'debian' in banner_lower:
            if 'debian/11' in banner_lower:
                return 'Debian 11 (Bullseye)'
            elif 'debian/10' in banner_lower:
                return 'Debian 10 (Buster)'
            else:
                return 'Debian Linux'
        elif 'centos' in banner_lower:
            return 'CentOS Linux'
        elif 'red hat' in banner_lower or 'redhat' in banner_lower:
            return 'Red Hat Enterprise Linux'
        elif 'openssh' in banner_lower:
            if 'ubuntu' in banner_lower:
                return 'Ubuntu Linux (SSH)'
            else:
                return 'Linux System (SSH)'
        elif 'apache' in banner_lower and 'ubuntu' in banner_lower:
            return 'Ubuntu Linux (Apache)'
        elif 'nginx' in banner_lower and 'ubuntu' in banner_lower:
            return 'Ubuntu Linux (Nginx)'
        elif 'linux' in banner_lower:
            return 'Linux System'
        
        # Network devices
        elif 'cisco' in banner_lower:
            return 'Cisco Network Device'
        elif 'juniper' in banner_lower:
            return 'Juniper Network Device'
        elif 'fortinet' in banner_lower:
            return 'FortiGate Firewall'
        elif 'palo alto' in banner_lower:
            return 'Palo Alto Firewall'
        
        # Database systems with OS hints
        elif 'mysql' in banner_lower:
            if 'ubuntu' in banner_lower:
                return 'Ubuntu Linux (MySQL)'
            else:
                return 'Database Server (MySQL)'
        elif 'postgresql' in banner_lower:
            return 'Database Server (PostgreSQL)'
        elif 'microsoft sql server' in banner_lower:
            return 'Windows Server (SQL Server)'
        
        return None

    def _get_tcp_probe(self, port):
        """Get appropriate TCP probe for specific ports"""
        probes = {
            21: b'HELP\r\n',  # FTP
            22: b'SSH-2.0-Scanner\r\n',  # SSH
            25: b'HELO scanner\r\n',  # SMTP
            53: b'\x00\x1e\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07example\x03com\x00\x00\x01\x00\x01',  # DNS
            80: b'GET / HTTP/1.1\r\nHost: target\r\nUser-Agent: Scanner\r\n\r\n',  # HTTP
            110: b'USER test\r\n',  # POP3
            143: b'A001 CAPABILITY\r\n',  # IMAP
            443: b'GET / HTTP/1.1\r\nHost: target\r\n\r\n',  # HTTPS
            993: b'A001 CAPABILITY\r\n',  # IMAPS
            995: b'USER test\r\n',  # POP3S
            3306: b'\x00\x00\x00\x01',  # MySQL
            3389: b'\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00',  # RDP
            5432: b'\x00\x00\x00\x08\x04\xd2\x16/',  # PostgreSQL
        }
        return probes.get(port, b'\r\n\r\n')
    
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
        """Scan a single port with improved reliability"""
        if self._stop.is_set():
            return
            
        result = {
            'port': port,
            'proto': 'UDP' if self.udp_mode else 'TCP',
            'service': COMMON_PORTS.get(port, 'Unknown'),
            'status': 'closed',
            'banner': None,
            'os_guess': self.os_guess if self.os_guess else None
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
                        if self.banner_grab and data:
                            result['banner'] = data.decode('utf-8', errors='ignore')[:100]
                    except socket.timeout:
                        # No response - could be open|filtered
                        result['status'] = 'open|filtered'
                    except ConnectionResetError:
                        # ICMP port unreachable - port is closed
                        result['status'] = 'closed'
                        
                except Exception:
                    result['status'] = 'filtered'
                finally:
                    sock.close()
                    
            else:
                # TCP scanning - multiple connection attempts for reliability
                for attempt in range(2):  # Try twice for reliability
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(self.timeout)
                    
                    try:
                        # Attempt connection
                        connect_result = sock.connect_ex((self.target, port))
                        
                        if connect_result == 0:
                            result['status'] = 'open'
                            
                            # Banner grabbing for open ports
                            if self.banner_grab:
                                try:
                                    # Send appropriate probe based on port
                                    probe = self._get_tcp_probe(port)
                                    sock.send(probe)
                                    
                                    # Receive banner with timeout
                                    sock.settimeout(2.0)
                                    banner_data = sock.recv(1024)
                                    if banner_data:
                                        banner_text = banner_data.decode('utf-8', errors='ignore').strip()[:100]
                                        result['banner'] = banner_text
                                        
                                        # Try to detect OS from banner
                                        if self.os_detect:
                                            os_from_banner = self._detect_os_from_banner(port, banner_text)
                                            if os_from_banner:
                                                result['os_guess'] = os_from_banner
                                                self.os_guess = os_from_banner  # Update global OS guess
                                except:
                                    pass
                            
                            # If no banner but OS detection enabled, try port-based detection
                            elif self.os_detect and not result['os_guess']:
                                port_os = self._detect_os_from_port(port)
                                if port_os:
                                    result['os_guess'] = port_os
                                    self.os_guess = port_os
                            break  # Success, no need for second attempt
                            
                        elif connect_result in [10061, 111]:  # Connection refused
                            result['status'] = 'closed'
                            break
                        elif connect_result in [10060, 110]:  # Timeout
                            result['status'] = 'filtered'
                            if attempt == 0:  # Try once more
                                continue
                            break
                        else:
                            result['status'] = 'filtered'
                            break
                            
                    except socket.timeout:
                        result['status'] = 'filtered'
                        if attempt == 0:
                            continue
                        break
                    except Exception:
                        result['status'] = 'filtered'
                        break
                    finally:
                        sock.close()
            
            # Only report open or open|filtered ports
            if result['status'] in ('open', 'open|filtered'):
                # Ensure OS guess is properly set
                if not result['os_guess'] and self.os_guess:
                    result['os_guess'] = self.os_guess
                    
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
        max_wait_time = 30  # Maximum wait time in seconds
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
                self.q.put(('info', 'Scan timeout - completing with current results', None))
                break
            
            time.sleep(0.1)
        
        # Force completion of remaining threads
        for thread in threads:
            if thread.is_alive():
                thread.join(timeout=2.0)
        
        # Ensure scan completion is signaled
        self.q.put(('done', None, None))
    
    def _scan_worker(self, port, sem):
        """Worker thread for scanning a single port"""
        try:
            self._scan(port)
        finally:
            sem.release()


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
        self.title('NETWORK PORT SCANNER-DGC')
        self.geometry('960x740')
        self.minsize(820, 620)
        self.resizable(True, True)

        self.scanner        = None
        self.scanner_thread = None
        self.start_time     = None
        self._scan_done     = False
        self._poll_ms       = 40
        self.history        = []  # Phase 3: scan history
        self.current_tree   = None  # current scan treeview
        self.database       = ScanDatabase()  # Database for scan history
        self.scan_queue     = []  # Queue for multiple scans
        self.current_targets = []  # Current target list

        self.theme     = Theme(self)
        self._mode_var = tk.StringVar(value='light')

        self.var_target  = tk.StringVar()
        self.var_ports   = tk.StringVar(value='1-1024')
        self.var_profile = tk.StringVar(value='Quick')
        self.var_timing  = tk.StringVar(value='normal')
        self.var_udp     = tk.BooleanVar(value=False)
        self.var_banner  = tk.BooleanVar(value=False)
        self.var_os      = tk.BooleanVar(value=False)
        self.var_ping    = tk.BooleanVar(value=True)
        self.var_stealth = tk.BooleanVar(value=False)
        self.var_status  = tk.StringVar(value='Ready')
        self.var_elapsed = tk.StringVar(value='00:00')

        self._build()
        self._theme('light')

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
        frm = ttk.LabelFrame(self._root_frm, text='  ⚙️  Scan Options  ',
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
                  text='All advanced scanning features active  •  Profiles auto-configure options',
                  style='Dim.TLabel').grid(row=1, column=0, columnspan=5,
                                           sticky='w', pady=(6, 0))

    # ── action bar ─────────────────────────────────────────────
    def _build_action_bar(self):
        frm = ttk.Frame(self._root_frm, style='BG.TFrame')
        frm.pack(fill='x', pady=(0, 8))

        # tk.Button used for all — ttk ignores bg/fg on Windows native theme
        self.btn_start = tk.Button(
            frm, text='▶   START SCAN',
            command=self._start,
            bg=Theme.RED, fg='#ffffff',
            activebackground=Theme.RED_DARK, activeforeground='#ffffff',
            disabledforeground='#ffcdd2',
            font=('Segoe UI', 11, 'bold'),
            relief='flat', bd=0, padx=22, pady=9, cursor='hand2')
        self.btn_start.pack(side='left', padx=(0, 10))

        self.btn_stop = tk.Button(
            frm, text='⏹  Stop',
            command=self._stop,
            bg=Theme.BLUSH_DARK, fg=Theme.RED_DEEP,
            activebackground=Theme.RED, activeforeground='#ffffff',
            disabledforeground='#e0a0a0',
            font=('Segoe UI', 10, 'bold'),
            relief='flat', bd=0, padx=16, pady=8, cursor='hand2',
            state='disabled')
        self.btn_stop.pack(side='left', padx=(0, 8))

        self.btn_clear = tk.Button(
            frm, text='🗑  Clear',
            command=self._clear,
            bg=Theme.BLUSH_DARK, fg=Theme.RED_DEEP,
            activebackground=Theme.RED, activeforeground='#ffffff',
            font=('Segoe UI', 10, 'bold'),
            relief='flat', bd=0, padx=16, pady=8, cursor='hand2')
        self.btn_clear.pack(side='left')

        self.btn_export_csv = tk.Button(
            frm, text='📊  CSV',
            command=self._export_csv,
            bg=Theme.BLUSH_DARK, fg=Theme.RED_DEEP,
            activebackground=Theme.RED, activeforeground='#ffffff',
            font=('Segoe UI', 10, 'bold'),
            relief='flat', bd=0, padx=16, pady=8, cursor='hand2',
            state='disabled')
        self.btn_export_csv.pack(side='right', padx=(8, 0))

        self.btn_export_json = tk.Button(
            frm, text='💾  JSON',
            command=self._export_json,
            bg=Theme.BLUSH_DARK, fg=Theme.RED_DEEP,
            activebackground=Theme.RED, activeforeground='#ffffff',
            font=('Segoe UI', 10, 'bold'),
            relief='flat', bd=0, padx=16, pady=8, cursor='hand2',
            state='disabled')
        self.btn_export_json.pack(side='right', padx=(8, 0))
        
        self.btn_export_html = tk.Button(
            frm, text='🌐  HTML',
            command=self._export_html,
            bg=Theme.BLUSH_DARK, fg=Theme.RED_DEEP,
            activebackground=Theme.RED, activeforeground='#ffffff',
            font=('Segoe UI', 10, 'bold'),
            relief='flat', bd=0, padx=16, pady=8, cursor='hand2',
            state='disabled')
        self.btn_export_html.pack(side='right')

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
        
        # Make URLs clickable
        tree.bind('<Double-1>', lambda event: self._on_url_click(event, tree))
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
        """Generate accessible URL for open ports"""
        service_lower = service.lower()
        
        # HTTP services
        if port == 80 or 'http' in service_lower:
            return f'http://{ip}:{port}'
        elif port == 443 or 'https' in service_lower or 'ssl' in service_lower:
            return f'https://{ip}:{port}'
        elif port == 8080 or port == 8000 or port == 8888:
            return f'http://{ip}:{port}'
        elif port == 8443:
            return f'https://{ip}:{port}'
        
        # FTP services
        elif port == 21 or 'ftp' in service_lower:
            return f'ftp://{ip}:{port}'
        
        # SSH services
        elif port == 22 or 'ssh' in service_lower:
            return f'ssh://{ip}:{port}'
        
        # Telnet services
        elif port == 23 or 'telnet' in service_lower:
            return f'telnet://{ip}:{port}'
        
        # SMTP services
        elif port == 25 or port == 587 or 'smtp' in service_lower:
            return f'smtp://{ip}:{port}'
        
        # RDP services
        elif port == 3389 or 'rdp' in service_lower:
            return f'rdp://{ip}:{port}'
        
        # VNC services
        elif port == 5900 or 'vnc' in service_lower:
            return f'vnc://{ip}:{port}'
        
        # Database services
        elif port == 3306 or 'mysql' in service_lower:
            return f'mysql://{ip}:{port}'
        elif port == 5432 or 'postgresql' in service_lower:
            return f'postgresql://{ip}:{port}'
        elif port == 1433 or 'mssql' in service_lower:
            return f'mssql://{ip}:{port}'
        elif port == 27017 or 'mongodb' in service_lower:
            return f'mongodb://{ip}:{port}'
        elif port == 6379 or 'redis' in service_lower:
            return f'redis://{ip}:{port}'
        
        # Generic TCP connection
        else:
            return f'tcp://{ip}:{port}'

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
                column = tree.identify_column(event.x, event.y)
                if column == '#3':  # URL column
                    item = tree.identify_row(event.y)
                    if item:
                        values = tree.item(item, 'values')
                        if len(values) >= 3:
                            url = values[2]
                            if url:
                                # Change cursor to hand when over URL
                                tree.configure(cursor='hand2')
                                return
            tree.configure(cursor='')
        except (IndexError, tk.TclError):
            tree.configure(cursor='')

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
            # Validate and resolve target
            self.scanner.q.put(('info', 'Resolving target...', None))
            ip = self.scanner.resolve()
            self.scanner.q.put(('info', f'Target resolved to {ip}', None))
            
            # Run the actual scan
            self.scanner.run()
            
        except Exception as e:
            # Handle any scanner errors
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
        if self._scan_done: return
        self._scan_done = True
        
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
        
        # Save to database and add to history
        if n > 0 and self.scanner:
            try:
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

    def _poll(self):
        if not self.scanner: return
        try:
            while True:
                kind, a, b = self.scanner.q.get_nowait()
                if kind == 'open':
                    result = a
                    if hasattr(self, 'current_tree') and self.current_tree:
                        # Get resolved IP and generate URL
                        resolved_ip = self._get_resolved_ip()
                        access_url = self._generate_url(resolved_ip, result['port'], result['service'])
                        
                        # Insert with enhanced formatting
                        status_display = '✓ OPEN' if result['status'] == 'open' else '⚠ OPEN|FILTERED'
                        banner_display = result.get('banner') or ''
                        if banner_display:
                            banner_display = str(banner_display)[:50].replace('\n', ' ').replace('\r', '')
                        
                        # Show specific OS or empty if not detected yet
                        os_display = result.get('os_guess') or ''
                        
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
        if self.scanner_thread and self.scanner_thread.is_alive():
            self.after(self._poll_ms, self._poll)
        else:
            self._finish()


# ─────────────────────────────────────────────
#  Entry point
# ─────────────────────────────────────────────
def main():
    if sys.platform.startswith('win'):
        try:
            import ctypes
            ctypes.windll.kernel32.SetConsoleMode(
                ctypes.windll.kernel32.GetStdHandle(-10), 7)
        except OSError:
            pass
    ScannerGUI().mainloop()


if __name__ == '__main__':
    main()
