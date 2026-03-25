"""
SSL/TLS Certificate Analysis Module
Analyzes SSL certificates for security issues
"""

import ssl
import socket
from datetime import datetime, timedelta
import hashlib

class SSLAnalyzer:
    """Analyze SSL/TLS certificates and configurations"""
    
    def __init__(self):
        self.weak_ciphers = [
            'DES', 'RC4', 'MD5', 'NULL', 'EXPORT', 'anon',
            'ADH', 'AECDH', 'aNULL', 'eNULL'
        ]
        
        self.deprecated_protocols = ['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1']
    
    def analyze_certificate(self, hostname, port=443, timeout=5):
        """
        Analyze SSL certificate for a given host and port
        Returns dictionary with certificate details and security issues
        """
        result = {
            'has_ssl': False,
            'certificate': None,
            'issues': [],
            'warnings': [],
            'info': [],
            'score': 0,
            'grade': 'F'
        }
        
        try:
            # Create SSL context
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            # Connect and get certificate
            with socket.create_connection((hostname, port), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    result['has_ssl'] = True
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    protocol = ssock.version()
                    
                    # Parse certificate
                    cert_info = self._parse_certificate(cert, hostname)
                    result['certificate'] = cert_info
                    
                    # Analyze cipher suite
                    cipher_issues = self._analyze_cipher(cipher)
                    result['issues'].extend(cipher_issues['critical'])
                    result['warnings'].extend(cipher_issues['warnings'])
                    result['info'].extend(cipher_issues['info'])
                    
                    # Analyze protocol version
                    protocol_issues = self._analyze_protocol(protocol)
                    result['issues'].extend(protocol_issues['critical'])
                    result['warnings'].extend(protocol_issues['warnings'])
                    
                    # Analyze certificate validity
                    validity_issues = self._analyze_validity(cert_info)
                    result['issues'].extend(validity_issues['critical'])
                    result['warnings'].extend(validity_issues['warnings'])
                    result['info'].extend(validity_issues['info'])
                    
                    # Calculate security score
                    result['score'] = self._calculate_score(result)
                    result['grade'] = self._calculate_grade(result['score'])
        
        except ssl.SSLError as e:
            result['issues'].append(f"SSL Error: {str(e)}")
        except socket.timeout:
            result['issues'].append("Connection timeout")
        except socket.gaierror:
            result['issues'].append("Cannot resolve hostname")
        except ConnectionRefusedError:
            result['issues'].append("Connection refused - SSL/TLS not available")
        except Exception as e:
            result['issues'].append(f"Analysis error: {str(e)}")
        
        return result
    
    def _parse_certificate(self, cert, hostname):
        """Parse certificate details"""
        if not cert:
            return None
        
        cert_info = {
            'subject': dict(x[0] for x in cert.get('subject', [])),
            'issuer': dict(x[0] for x in cert.get('issuer', [])),
            'version': cert.get('version', 'Unknown'),
            'serial_number': cert.get('serialNumber', 'Unknown'),
            'not_before': cert.get('notBefore', ''),
            'not_after': cert.get('notAfter', ''),
            'san': [],
            'common_name': '',
            'organization': '',
            'signature_algorithm': 'Unknown'
        }
        
        # Extract common name
        subject = cert_info['subject']
        cert_info['common_name'] = subject.get('commonName', '')
        cert_info['organization'] = subject.get('organizationName', '')
        
        # Extract Subject Alternative Names
        san = cert.get('subjectAltName', [])
        cert_info['san'] = [name for _, name in san]
        
        # Parse dates
        try:
            cert_info['not_before_date'] = datetime.strptime(
                cert_info['not_before'], '%b %d %H:%M:%S %Y %Z'
            )
            cert_info['not_after_date'] = datetime.strptime(
                cert_info['not_after'], '%b %d %H:%M:%S %Y %Z'
            )
            cert_info['days_until_expiry'] = (
                cert_info['not_after_date'] - datetime.now()
            ).days
        except (ValueError, KeyError):
            cert_info['days_until_expiry'] = None
        
        return cert_info
    
    def _analyze_cipher(self, cipher):
        """Analyze cipher suite security"""
        issues = {'critical': [], 'warnings': [], 'info': []}
        
        if not cipher:
            issues['critical'].append("No cipher information available")
            return issues
        
        cipher_name = cipher[0] if isinstance(cipher, tuple) else str(cipher)
        cipher_protocol = cipher[1] if isinstance(cipher, tuple) and len(cipher) > 1 else ''
        cipher_bits = cipher[2] if isinstance(cipher, tuple) and len(cipher) > 2 else 0
        
        # Check for weak ciphers
        for weak in self.weak_ciphers:
            if weak.lower() in cipher_name.lower():
                issues['critical'].append(f"Weak cipher detected: {cipher_name}")
                break
        
        # Check key length
        if cipher_bits < 128:
            issues['critical'].append(f"Weak encryption: {cipher_bits} bits (minimum 128 required)")
        elif cipher_bits < 256:
            issues['warnings'].append(f"Moderate encryption: {cipher_bits} bits (256 recommended)")
        else:
            issues['info'].append(f"Strong encryption: {cipher_bits} bits")
        
        # Check for forward secrecy
        if 'DHE' in cipher_name or 'ECDHE' in cipher_name:
            issues['info'].append("Forward secrecy supported")
        else:
            issues['warnings'].append("Forward secrecy not supported")
        
        return issues
    
    def _analyze_protocol(self, protocol):
        """Analyze SSL/TLS protocol version"""
        issues = {'critical': [], 'warnings': []}
        
        if not protocol:
            issues['critical'].append("Unknown protocol version")
            return issues
        
        # Check for deprecated protocols
        if protocol in self.deprecated_protocols:
            issues['critical'].append(f"Deprecated protocol: {protocol}")
        elif protocol == 'TLSv1.2':
            issues['warnings'].append("TLSv1.2 in use (TLSv1.3 recommended)")
        elif protocol == 'TLSv1.3':
            issues['info'] = [f"Secure protocol: {protocol}"]
        
        return issues
    
    def _analyze_validity(self, cert_info):
        """Analyze certificate validity and expiration"""
        issues = {'critical': [], 'warnings': [], 'info': []}
        
        if not cert_info:
            issues['critical'].append("No certificate information")
            return issues
        
        days_until_expiry = cert_info.get('days_until_expiry')
        
        if days_until_expiry is None:
            issues['warnings'].append("Cannot determine certificate expiration")
        elif days_until_expiry < 0:
            issues['critical'].append(f"Certificate EXPIRED {abs(days_until_expiry)} days ago")
        elif days_until_expiry < 7:
            issues['critical'].append(f"Certificate expires in {days_until_expiry} days")
        elif days_until_expiry < 30:
            issues['warnings'].append(f"Certificate expires in {days_until_expiry} days")
        else:
            issues['info'].append(f"Certificate valid for {days_until_expiry} days")
        
        # Check certificate dates
        try:
            not_before = cert_info.get('not_before_date')
            if not_before and not_before > datetime.now():
                issues['critical'].append("Certificate not yet valid")
        except Exception:
            pass
        
        # Check for self-signed (simplified check)
        if cert_info.get('subject') == cert_info.get('issuer'):
            issues['warnings'].append("Self-signed certificate detected")
        
        return issues
    
    def _calculate_score(self, result):
        """Calculate security score (0-100)"""
        score = 100
        
        # Deduct points for issues
        score -= len(result['issues']) * 20
        score -= len(result['warnings']) * 10
        
        # Ensure score is between 0 and 100
        return max(0, min(100, score))
    
    def _calculate_grade(self, score):
        """Calculate letter grade from score"""
        if score >= 90:
            return 'A'
        elif score >= 80:
            return 'B'
        elif score >= 70:
            return 'C'
        elif score >= 60:
            return 'D'
        else:
            return 'F'
    
    def format_ssl_report(self, result):
        """Format SSL analysis result for display"""
        if not result.get('has_ssl'):
            return "SSL/TLS not available or analysis failed"
        
        report = []
        cert = result.get('certificate', {})
        
        # Certificate info
        if cert:
            report.append(f"Certificate: {cert.get('common_name', 'Unknown')}")
            report.append(f"Issuer: {cert.get('issuer', {}).get('organizationName', 'Unknown')}")
            report.append(f"Valid until: {cert.get('not_after', 'Unknown')}")
            report.append(f"Days remaining: {cert.get('days_until_expiry', 'Unknown')}")
        
        # Security grade
        report.append(f"\nSecurity Grade: {result.get('grade', 'F')} (Score: {result.get('score', 0)}/100)")
        
        # Issues
        if result.get('issues'):
            report.append("\n🔴 Critical Issues:")
            for issue in result['issues']:
                report.append(f"  • {issue}")
        
        if result.get('warnings'):
            report.append("\n⚠️  Warnings:")
            for warning in result['warnings']:
                report.append(f"  • {warning}")
        
        if result.get('info'):
            report.append("\n✓ Information:")
            for info in result['info']:
                report.append(f"  • {info}")
        
        return "\n".join(report)


# Singleton instance
_ssl_analyzer = None

def get_ssl_analyzer():
    """Get or create SSL analyzer instance"""
    global _ssl_analyzer
    if _ssl_analyzer is None:
        _ssl_analyzer = SSLAnalyzer()
    return _ssl_analyzer
