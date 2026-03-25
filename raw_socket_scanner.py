"""
Raw Socket Scanning Module
Advanced TCP scanning techniques (SYN, FIN, NULL, XMAS)
Requires administrator/root privileges
"""

import socket
import struct
import random
import time
import platform


class RawSocketScanner:
    """
    Advanced TCP scanning using raw sockets
    Note: Requires administrator/root privileges
    """
    
    def __init__(self, timeout=2):
        self.timeout = timeout
        self.platform = platform.system().lower()
        self.can_use_raw_sockets = self._check_privileges()
    
    def _check_privileges(self):
        """Check if we have privileges for raw sockets"""
        try:
            # Try to create raw socket
            if self.platform == 'windows':
                sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
            else:
                sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
            sock.close()
            return True
        except (PermissionError, OSError):
            return False
    
    def syn_scan(self, target, port):
        """
        SYN scan (half-open scan)
        Sends SYN packet and waits for SYN-ACK response
        
        Returns:
            'open' if SYN-ACK received
            'closed' if RST received
            'filtered' if no response
        """
        if not self.can_use_raw_sockets:
            return self._fallback_scan(target, port)
        
        try:
            # Create raw socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
            sock.settimeout(self.timeout)
            
            # Build SYN packet
            packet = self._build_tcp_packet(
                target, port,
                flags={'syn': True}
            )
            
            # Send packet
            sock.sendto(packet, (target, 0))
            
            # Wait for response
            start_time = time.time()
            while time.time() - start_time < self.timeout:
                try:
                    data, addr = sock.recvfrom(1024)
                    
                    # Parse response
                    if len(data) >= 40:  # IP + TCP headers
                        tcp_header = data[20:40]
                        flags = struct.unpack('!H', tcp_header[12:14])[0]
                        
                        # Check for SYN-ACK (flags: 0x12)
                        if flags & 0x12 == 0x12:
                            sock.close()
                            return 'open'
                        
                        # Check for RST (flags: 0x04)
                        if flags & 0x04:
                            sock.close()
                            return 'closed'
                
                except socket.timeout:
                    break
            
            sock.close()
            return 'filtered'
        
        except Exception as e:
            return self._fallback_scan(target, port)
    
    def fin_scan(self, target, port):
        """
        FIN scan (stealth scan)
        Sends FIN packet - open ports ignore, closed ports send RST
        
        Returns:
            'open|filtered' if no response
            'closed' if RST received
        """
        if not self.can_use_raw_sockets:
            return self._fallback_scan(target, port)
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
            sock.settimeout(self.timeout)
            
            # Build FIN packet
            packet = self._build_tcp_packet(
                target, port,
                flags={'fin': True}
            )
            
            sock.sendto(packet, (target, 0))
            
            # Wait for response
            start_time = time.time()
            while time.time() - start_time < self.timeout:
                try:
                    data, addr = sock.recvfrom(1024)
                    
                    if len(data) >= 40:
                        tcp_header = data[20:40]
                        flags = struct.unpack('!H', tcp_header[12:14])[0]
                        
                        # Check for RST
                        if flags & 0x04:
                            sock.close()
                            return 'closed'
                
                except socket.timeout:
                    break
            
            sock.close()
            return 'open|filtered'
        
        except Exception:
            return self._fallback_scan(target, port)
    
    def null_scan(self, target, port):
        """
        NULL scan (no flags set)
        Similar to FIN scan
        """
        if not self.can_use_raw_sockets:
            return self._fallback_scan(target, port)
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
            sock.settimeout(self.timeout)
            
            # Build NULL packet (no flags)
            packet = self._build_tcp_packet(target, port, flags={})
            
            sock.sendto(packet, (target, 0))
            
            start_time = time.time()
            while time.time() - start_time < self.timeout:
                try:
                    data, addr = sock.recvfrom(1024)
                    
                    if len(data) >= 40:
                        tcp_header = data[20:40]
                        flags = struct.unpack('!H', tcp_header[12:14])[0]
                        
                        if flags & 0x04:
                            sock.close()
                            return 'closed'
                
                except socket.timeout:
                    break
            
            sock.close()
            return 'open|filtered'
        
        except Exception:
            return self._fallback_scan(target, port)
    
    def xmas_scan(self, target, port):
        """
        XMAS scan (FIN, PSH, URG flags set)
        Similar to FIN scan
        """
        if not self.can_use_raw_sockets:
            return self._fallback_scan(target, port)
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
            sock.settimeout(self.timeout)
            
            # Build XMAS packet
            packet = self._build_tcp_packet(
                target, port,
                flags={'fin': True, 'psh': True, 'urg': True}
            )
            
            sock.sendto(packet, (target, 0))
            
            start_time = time.time()
            while time.time() - start_time < self.timeout:
                try:
                    data, addr = sock.recvfrom(1024)
                    
                    if len(data) >= 40:
                        tcp_header = data[20:40]
                        flags = struct.unpack('!H', tcp_header[12:14])[0]
                        
                        if flags & 0x04:
                            sock.close()
                            return 'closed'
                
                except socket.timeout:
                    break
            
            sock.close()
            return 'open|filtered'
        
        except Exception:
            return self._fallback_scan(target, port)
    
    def _build_tcp_packet(self, target, port, flags=None):
        """Build TCP packet with specified flags"""
        flags = flags or {}
        
        # Source port (random)
        src_port = random.randint(1024, 65535)
        
        # TCP flags
        flag_byte = 0
        if flags.get('fin'): flag_byte |= 0x01
        if flags.get('syn'): flag_byte |= 0x02
        if flags.get('rst'): flag_byte |= 0x04
        if flags.get('psh'): flag_byte |= 0x08
        if flags.get('ack'): flag_byte |= 0x10
        if flags.get('urg'): flag_byte |= 0x20
        
        # TCP header
        tcp_header = struct.pack(
            '!HHLLBBHHH',
            src_port,           # Source port
            port,               # Destination port
            0,                  # Sequence number
            0,                  # Acknowledgment number
            (5 << 4),          # Data offset (5 * 4 = 20 bytes)
            flag_byte,          # Flags
            8192,               # Window size
            0,                  # Checksum (will be calculated)
            0                   # Urgent pointer
        )
        
        # Pseudo header for checksum
        src_addr = socket.inet_aton(socket.gethostbyname(socket.gethostname()))
        dst_addr = socket.inet_aton(target)
        
        pseudo_header = struct.pack(
            '!4s4sBBH',
            src_addr,
            dst_addr,
            0,
            socket.IPPROTO_TCP,
            len(tcp_header)
        )
        
        # Calculate checksum
        checksum = self._calculate_checksum(pseudo_header + tcp_header)
        
        # Rebuild TCP header with checksum
        tcp_header = struct.pack(
            '!HHLLBBH',
            src_port,
            port,
            0,
            0,
            (5 << 4),
            flag_byte,
            8192
        ) + struct.pack('H', checksum) + struct.pack('!H', 0)
        
        # IP header
        ip_header = struct.pack(
            '!BBHHHBBH4s4s',
            0x45,               # Version + IHL
            0,                  # Type of service
            40,                 # Total length
            random.randint(0, 65535),  # Identification
            0,                  # Flags + Fragment offset
            64,                 # TTL
            socket.IPPROTO_TCP, # Protocol
            0,                  # Checksum (will be calculated)
            src_addr,           # Source address
            dst_addr            # Destination address
        )
        
        return ip_header + tcp_header
    
    def _calculate_checksum(self, data):
        """Calculate TCP/IP checksum"""
        if len(data) % 2 != 0:
            data += b'\x00'
        
        checksum = 0
        for i in range(0, len(data), 2):
            word = (data[i] << 8) + data[i + 1]
            checksum += word
        
        checksum = (checksum >> 16) + (checksum & 0xffff)
        checksum += checksum >> 16
        
        return ~checksum & 0xffff
    
    def _fallback_scan(self, target, port):
        """Fallback to regular TCP connect scan"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((target, port))
            sock.close()
            
            if result == 0:
                return 'open'
            else:
                return 'closed'
        except:
            return 'filtered'


# Singleton instance
_raw_scanner = None

def get_raw_scanner():
    """Get or create raw scanner instance"""
    global _raw_scanner
    if _raw_scanner is None:
        _raw_scanner = RawSocketScanner()
    return _raw_scanner


def check_raw_socket_support():
    """Check if raw sockets are supported"""
    scanner = get_raw_scanner()
    return scanner.can_use_raw_sockets
