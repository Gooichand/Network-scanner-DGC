"""
Service-Specific Enumeration Module
Performs detailed enumeration for specific services
"""

import socket
import re
from datetime import datetime


class ServiceEnumerator:
    """Enumerate specific services for detailed information"""
    
    def __init__(self, timeout=5):
        self.timeout = timeout
        self.results = {}
    
    def enumerate_service(self, ip, port, service):
        """
        Enumerate specific service
        
        Args:
            ip: Target IP address
            port: Target port
            service: Service name
        
        Returns:
            Dictionary with enumeration results
        """
        service_lower = service.lower()
        
        # Route to specific enumeration function
        if 'http' in service_lower or port in [80, 8080, 8000, 8888]:
            return self.enumerate_http(ip, port)
        elif 'https' in service_lower or port in [443, 8443]:
            return self.enumerate_https(ip, port)
        elif 'ftp' in service_lower or port == 21:
            return self.enumerate_ftp(ip, port)
        elif 'ssh' in service_lower or port == 22:
            return self.enumerate_ssh(ip, port)
        elif 'smtp' in service_lower or port in [25, 587]:
            return self.enumerate_smtp(ip, port)
        elif 'mysql' in service_lower or port == 3306:
            return self.enumerate_mysql(ip, port)
        elif 'postgresql' in service_lower or port == 5432:
            return self.enumerate_postgresql(ip, port)
        elif 'mssql' in service_lower or port == 1433:
            return self.enumerate_mssql(ip, port)
        elif 'smb' in service_lower or port in [139, 445]:
            return self.enumerate_smb(ip, port)
        elif 'rdp' in service_lower or port == 3389:
            return self.enumerate_rdp(ip, port)
        elif 'dns' in service_lower or port == 53:
            return self.enumerate_dns(ip, port)
        else:
            return self.enumerate_generic(ip, port, service)
    
    def enumerate_http(self, ip, port):
        """Enumerate HTTP service"""
        result = {
            'service': 'HTTP',
            'port': port,
            'details': {},
            'findings': []
        }
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((ip, port))
            
            # Send HTTP request
            request = f"GET / HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: DGC-Scanner\r\nConnection: close\r\n\r\n"
            sock.send(request.encode())
            
            # Receive response
            response = b""
            while True:
                try:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    response += chunk
                    if len(response) > 50000:  # Limit response size
                        break
                except socket.timeout:
                    break
            
            sock.close()
            
            # Parse response
            response_text = response.decode('utf-8', errors='ignore')
            
            # Extract server header
            server_match = re.search(r'Server:\s*(.+)', response_text, re.IGNORECASE)
            if server_match:
                result['details']['server'] = server_match.group(1).strip()
            
            # Extract status code
            status_match = re.search(r'HTTP/[\d.]+\s+(\d+)', response_text)
            if status_match:
                result['details']['status_code'] = status_match.group(1)
            
            # Check for common headers
            headers = {
                'X-Powered-By': 'technology',
                'X-AspNet-Version': 'asp_version',
                'X-Frame-Options': 'frame_options',
                'Content-Security-Policy': 'csp',
                'Strict-Transport-Security': 'hsts'
            }
            
            for header, key in headers.items():
                match = re.search(f'{header}:\\s*(.+)', response_text, re.IGNORECASE)
                if match:
                    result['details'][key] = match.group(1).strip()
            
            # Security findings
            if 'X-Frame-Options' not in response_text:
                result['findings'].append('Missing X-Frame-Options header (Clickjacking risk)')
            
            if 'Content-Security-Policy' not in response_text:
                result['findings'].append('Missing Content-Security-Policy header')
            
            if 'Strict-Transport-Security' not in response_text and port == 443:
                result['findings'].append('Missing HSTS header')
            
            # Check for directory listing
            if 'Index of /' in response_text or 'Directory listing' in response_text:
                result['findings'].append('Directory listing enabled')
            
            # Check for common files
            result['details']['title'] = self._extract_title(response_text)
            
        except Exception as e:
            result['error'] = str(e)
        
        return result
    
    def enumerate_https(self, ip, port):
        """Enumerate HTTPS service"""
        result = self.enumerate_http(ip, port)
        result['service'] = 'HTTPS'
        return result
    
    def enumerate_ftp(self, ip, port):
        """Enumerate FTP service"""
        result = {
            'service': 'FTP',
            'port': port,
            'details': {},
            'findings': []
        }
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((ip, port))
            
            # Receive banner
            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            result['details']['banner'] = banner.strip()
            
            # Extract FTP version
            version_match = re.search(r'(\d+\.\d+\.\d+)', banner)
            if version_match:
                result['details']['version'] = version_match.group(1)
            
            # Check for anonymous login
            sock.send(b"USER anonymous\r\n")
            response = sock.recv(1024).decode('utf-8', errors='ignore')
            
            if '331' in response:  # User OK, need password
                sock.send(b"PASS anonymous@\r\n")
                response = sock.recv(1024).decode('utf-8', errors='ignore')
                
                if '230' in response:  # Login successful
                    result['findings'].append('Anonymous FTP login allowed')
                    result['details']['anonymous_access'] = True
            
            sock.close()
            
        except Exception as e:
            result['error'] = str(e)
        
        return result
    
    def enumerate_ssh(self, ip, port):
        """Enumerate SSH service"""
        result = {
            'service': 'SSH',
            'port': port,
            'details': {},
            'findings': []
        }
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((ip, port))
            
            # Receive SSH banner
            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            result['details']['banner'] = banner.strip()
            
            # Extract SSH version
            if 'SSH-' in banner:
                parts = banner.split('-')
                if len(parts) >= 3:
                    result['details']['protocol_version'] = parts[1]
                    result['details']['software_version'] = parts[2].strip()
            
            # Check for weak algorithms (would need SSH library for full check)
            if 'OpenSSH' in banner:
                version_match = re.search(r'OpenSSH[_\s]([\d.]+)', banner)
                if version_match:
                    version = version_match.group(1)
                    result['details']['openssh_version'] = version
                    
                    # Check for old versions
                    try:
                        major, minor = map(int, version.split('.')[:2])
                        if major < 7 or (major == 7 and minor < 4):
                            result['findings'].append(f'Outdated OpenSSH version: {version}')
                    except:
                        pass
            
            sock.close()
            
        except Exception as e:
            result['error'] = str(e)
        
        return result
    
    def enumerate_smtp(self, ip, port):
        """Enumerate SMTP service"""
        result = {
            'service': 'SMTP',
            'port': port,
            'details': {},
            'findings': []
        }
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((ip, port))
            
            # Receive banner
            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            result['details']['banner'] = banner.strip()
            
            # Send EHLO
            sock.send(b"EHLO scanner\r\n")
            response = sock.recv(2048).decode('utf-8', errors='ignore')
            result['details']['ehlo_response'] = response.strip()
            
            # Check for STARTTLS
            if 'STARTTLS' in response:
                result['details']['starttls_supported'] = True
            else:
                result['findings'].append('STARTTLS not supported')
            
            # Check for authentication
            if 'AUTH' in response:
                result['details']['auth_supported'] = True
                auth_methods = re.findall(r'AUTH\s+(.+)', response)
                if auth_methods:
                    result['details']['auth_methods'] = auth_methods[0].strip()
            
            # Check for open relay (basic check)
            sock.send(b"MAIL FROM:<test@test.com>\r\n")
            response = sock.recv(1024).decode('utf-8', errors='ignore')
            
            if '250' in response:
                sock.send(b"RCPT TO:<test@external.com>\r\n")
                response = sock.recv(1024).decode('utf-8', errors='ignore')
                
                if '250' in response:
                    result['findings'].append('Possible open relay detected')
            
            sock.send(b"QUIT\r\n")
            sock.close()
            
        except Exception as e:
            result['error'] = str(e)
        
        return result
    
    def enumerate_mysql(self, ip, port):
        """Enumerate MySQL service"""
        result = {
            'service': 'MySQL',
            'port': port,
            'details': {},
            'findings': []
        }
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((ip, port))
            
            # Receive initial handshake
            data = sock.recv(1024)
            
            if len(data) > 10:
                # Parse MySQL handshake packet
                protocol_version = data[4]
                result['details']['protocol_version'] = protocol_version
                
                # Extract server version (null-terminated string after protocol version)
                version_end = data.find(b'\x00', 5)
                if version_end > 5:
                    version = data[5:version_end].decode('utf-8', errors='ignore')
                    result['details']['server_version'] = version
            
            sock.close()
            
        except Exception as e:
            result['error'] = str(e)
        
        return result
    
    def enumerate_postgresql(self, ip, port):
        """Enumerate PostgreSQL service"""
        result = {
            'service': 'PostgreSQL',
            'port': port,
            'details': {},
            'findings': []
        }
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((ip, port))
            
            # Send SSL request
            ssl_request = b'\x00\x00\x00\x08\x04\xd2\x16\x2f'
            sock.send(ssl_request)
            
            response = sock.recv(1)
            if response == b'S':
                result['details']['ssl_supported'] = True
            elif response == b'N':
                result['details']['ssl_supported'] = False
                result['findings'].append('SSL not supported')
            
            sock.close()
            
        except Exception as e:
            result['error'] = str(e)
        
        return result
    
    def enumerate_mssql(self, ip, port):
        """Enumerate MSSQL service"""
        result = {
            'service': 'MSSQL',
            'port': port,
            'details': {},
            'findings': []
        }
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((ip, port))
            
            # Send pre-login packet
            prelogin = b'\x12\x01\x00\x2f\x00\x00\x01\x00\x00\x00\x1a\x00\x06\x01\x00\x20\x00\x01\x02\x00\x21\x00\x01\x03\x00\x22\x00\x04\x04\x00\x26\x00\x01\xff\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00'
            sock.send(prelogin)
            
            response = sock.recv(1024)
            if len(response) > 0:
                result['details']['prelogin_response'] = 'Received'
            
            sock.close()
            
        except Exception as e:
            result['error'] = str(e)
        
        return result
    
    def enumerate_smb(self, ip, port):
        """Enumerate SMB service"""
        result = {
            'service': 'SMB',
            'port': port,
            'details': {},
            'findings': []
        }
        
        try:
            # Basic SMB detection
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((ip, port))
            
            # Send SMB negotiate protocol request
            negotiate = b'\x00\x00\x00\x85\xff\x53\x4d\x42\x72\x00\x00\x00\x00\x18\x53\xc8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xfe\x00\x00\x00\x00\x00\x62\x00\x02\x50\x43\x20\x4e\x45\x54\x57\x4f\x52\x4b\x20\x50\x52\x4f\x47\x52\x41\x4d\x20\x31\x2e\x30\x00\x02\x4c\x41\x4e\x4d\x41\x4e\x31\x2e\x30\x00\x02\x57\x69\x6e\x64\x6f\x77\x73\x20\x66\x6f\x72\x20\x57\x6f\x72\x6b\x67\x72\x6f\x75\x70\x73\x20\x33\x2e\x31\x61\x00\x02\x4c\x4d\x31\x2e\x32\x58\x30\x30\x32\x00\x02\x4c\x41\x4e\x4d\x41\x4e\x32\x2e\x31\x00\x02\x4e\x54\x20\x4c\x4d\x20\x30\x2e\x31\x32\x00'
            sock.send(negotiate)
            
            response = sock.recv(1024)
            if b'SMB' in response:
                result['details']['smb_detected'] = True
                
                # Check for SMBv1
                if b'\xff\x53\x4d\x42' in response:
                    result['findings'].append('SMBv1 enabled (security risk)')
            
            sock.close()
            
        except Exception as e:
            result['error'] = str(e)
        
        return result
    
    def enumerate_rdp(self, ip, port):
        """Enumerate RDP service"""
        result = {
            'service': 'RDP',
            'port': port,
            'details': {},
            'findings': []
        }
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((ip, port))
            
            # Send RDP connection request
            rdp_request = b'\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00'
            sock.send(rdp_request)
            
            response = sock.recv(1024)
            if len(response) > 0:
                result['details']['rdp_response'] = 'Received'
                
                # Check for NLA (Network Level Authentication)
                if b'\x02\x00' in response:
                    result['details']['nla_required'] = True
                else:
                    result['findings'].append('NLA not required (weaker security)')
            
            sock.close()
            
        except Exception as e:
            result['error'] = str(e)
        
        return result
    
    def enumerate_dns(self, ip, port):
        """Enumerate DNS service"""
        result = {
            'service': 'DNS',
            'port': port,
            'details': {},
            'findings': []
        }
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(self.timeout)
            
            # Send DNS query for version.bind
            query = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03'
            sock.sendto(query, (ip, port))
            
            response, _ = sock.recvfrom(1024)
            if len(response) > 12:
                result['details']['dns_response'] = 'Received'
                
                # Try to extract version
                if b'version' in response:
                    result['details']['version_query_allowed'] = True
            
            sock.close()
            
        except Exception as e:
            result['error'] = str(e)
        
        return result
    
    def enumerate_generic(self, ip, port, service):
        """Generic service enumeration"""
        result = {
            'service': service,
            'port': port,
            'details': {},
            'findings': []
        }
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((ip, port))
            
            # Try to receive banner
            try:
                banner = sock.recv(1024).decode('utf-8', errors='ignore')
                if banner:
                    result['details']['banner'] = banner.strip()
            except:
                pass
            
            sock.close()
            
        except Exception as e:
            result['error'] = str(e)
        
        return result
    
    def _extract_title(self, html):
        """Extract title from HTML"""
        match = re.search(r'<title>(.+?)</title>', html, re.IGNORECASE | re.DOTALL)
        if match:
            return match.group(1).strip()
        return None


# Singleton instance
_enumerator = None

def get_enumerator():
    """Get or create enumerator instance"""
    global _enumerator
    if _enumerator is None:
        _enumerator = ServiceEnumerator()
    return _enumerator
