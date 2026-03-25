"""
RESTful API Module for Network Port Scanner
Provides HTTP API for remote scanning and integration
"""

import json
import threading
import queue
from datetime import datetime
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
import uuid

# Import scanner components
try:
    from portscanergui import PortScanner, TargetParser, SCAN_PROFILES
    from cve_detector import get_cve_detector
    from ssl_analyzer import get_ssl_analyzer
    from pdf_report import get_pdf_generator
except ImportError:
    print("Warning: Some scanner modules not available")


class ScannerAPI:
    """API for network scanner"""
    
    def __init__(self):
        self.active_scans = {}
        self.scan_history = []
        self.max_history = 100
        self.cve_detector = None
        self.ssl_analyzer = None
        self.pdf_generator = None
        
        # Initialize advanced features
        try:
            self.cve_detector = get_cve_detector()
            self.ssl_analyzer = get_ssl_analyzer()
            self.pdf_generator = get_pdf_generator()
        except:
            pass
    
    def create_scan(self, target, ports, options=None):
        """
        Create a new scan
        
        Args:
            target: Target IP/hostname
            ports: Port specification
            options: Scan options dict
        
        Returns:
            Scan ID
        """
        scan_id = str(uuid.uuid4())
        options = options or {}
        
        # Parse ports
        try:
            port_list = self._parse_ports(ports)
        except Exception as e:
            raise ValueError(f"Invalid port specification: {e}")
        
        # Create scan info
        scan_info = {
            'id': scan_id,
            'target': target,
            'ports': ports,
            'port_count': len(port_list),
            'options': options,
            'status': 'pending',
            'created': datetime.now().isoformat(),
            'started': None,
            'completed': None,
            'results': [],
            'progress': 0,
            'total': len(port_list),
            'error': None
        }
        
        self.active_scans[scan_id] = scan_info
        
        # Start scan in background thread
        thread = threading.Thread(
            target=self._run_scan,
            args=(scan_id, target, port_list, options),
            daemon=True
        )
        thread.start()
        
        return scan_id
    
    def get_scan_status(self, scan_id):
        """Get scan status"""
        if scan_id in self.active_scans:
            return self.active_scans[scan_id]
        
        # Check history
        for scan in self.scan_history:
            if scan['id'] == scan_id:
                return scan
        
        return None
    
    def get_scan_results(self, scan_id):
        """Get scan results"""
        scan = self.get_scan_status(scan_id)
        if scan:
            return {
                'id': scan_id,
                'status': scan['status'],
                'results': scan['results'],
                'progress': scan['progress'],
                'total': scan['total']
            }
        return None
    
    def list_scans(self, status=None, limit=50):
        """List scans"""
        scans = []
        
        # Add active scans
        for scan in self.active_scans.values():
            if status is None or scan['status'] == status:
                scans.append(self._scan_summary(scan))
        
        # Add history
        for scan in self.scan_history:
            if status is None or scan['status'] == status:
                scans.append(self._scan_summary(scan))
        
        # Sort by created date (newest first)
        scans.sort(key=lambda x: x['created'], reverse=True)
        
        return scans[:limit]
    
    def delete_scan(self, scan_id):
        """Delete scan"""
        if scan_id in self.active_scans:
            scan = self.active_scans[scan_id]
            if scan['status'] == 'running':
                return False, "Cannot delete running scan"
            del self.active_scans[scan_id]
            return True, "Scan deleted"
        
        # Remove from history
        self.scan_history = [s for s in self.scan_history if s['id'] != scan_id]
        return True, "Scan deleted"
    
    def _run_scan(self, scan_id, target, ports, options):
        """Run scan in background"""
        scan = self.active_scans[scan_id]
        
        try:
            scan['status'] = 'running'
            scan['started'] = datetime.now().isoformat()
            
            # Create scanner
            scanner = PortScanner(
                target=target,
                ports=ports,
                udp_mode=options.get('udp', False),
                banner_grab=options.get('banner', False),
                ping_first=options.get('ping', True),
                os_detect=options.get('os', False),
                timing=options.get('timing', 'normal')
            )
            
            # Resolve target
            resolved_ip = scanner.resolve()
            scan['resolved_ip'] = resolved_ip
            
            # Run scan
            scanner.run()
            
            # Collect results
            while True:
                try:
                    kind, a, b = scanner.q.get(timeout=1)
                    
                    if kind == 'open':
                        result = a
                        
                        # Add vulnerability analysis if enabled
                        if options.get('vuln') and self.cve_detector:
                            vulns = self.cve_detector.detect_vulnerabilities(
                                result['service'],
                                result.get('banner', ''),
                                result['port']
                            )
                            result['vulnerabilities'] = vulns
                        
                        # Add SSL analysis if enabled
                        if options.get('ssl') and self.ssl_analyzer:
                            if result['port'] in [443, 8443] or 'https' in result['service'].lower():
                                ssl_result = self.ssl_analyzer.analyze_certificate(
                                    resolved_ip, result['port']
                                )
                                result['ssl_analysis'] = ssl_result
                        
                        scan['results'].append(result)
                    
                    elif kind == 'progress':
                        scan['progress'] = a
                    
                    elif kind == 'done':
                        break
                    
                except queue.Empty:
                    if not scanner.scanner_thread or not scanner.scanner_thread.is_alive():
                        break
            
            scan['status'] = 'completed'
            scan['completed'] = datetime.now().isoformat()
            
        except Exception as e:
            scan['status'] = 'failed'
            scan['error'] = str(e)
            scan['completed'] = datetime.now().isoformat()
        
        # Move to history
        self._move_to_history(scan_id)
    
    def _move_to_history(self, scan_id):
        """Move scan to history"""
        if scan_id in self.active_scans:
            scan = self.active_scans[scan_id]
            self.scan_history.insert(0, scan)
            
            # Limit history size
            if len(self.scan_history) > self.max_history:
                self.scan_history = self.scan_history[:self.max_history]
            
            del self.active_scans[scan_id]
    
    def _scan_summary(self, scan):
        """Create scan summary"""
        return {
            'id': scan['id'],
            'target': scan['target'],
            'status': scan['status'],
            'created': scan['created'],
            'completed': scan.get('completed'),
            'open_ports': len(scan['results']),
            'total_ports': scan['total']
        }
    
    def _parse_ports(self, port_spec):
        """Parse port specification"""
        ports = set()
        for part in port_spec.split(','):
            part = part.strip()
            if '-' in part:
                start, end = part.split('-', 1)
                ports.update(range(int(start), int(end) + 1))
            else:
                ports.add(int(part))
        return sorted(ports)


class APIRequestHandler(BaseHTTPRequestHandler):
    """HTTP request handler for API"""
    
    api = None  # Will be set by server
    
    def do_GET(self):
        """Handle GET requests"""
        parsed = urlparse(self.path)
        path = parsed.path
        params = parse_qs(parsed.query)
        
        try:
            if path == '/api/health':
                self._send_json({'status': 'ok', 'version': '2.0'})
            
            elif path == '/api/scans':
                status = params.get('status', [None])[0]
                limit = int(params.get('limit', [50])[0])
                scans = self.api.list_scans(status, limit)
                self._send_json({'scans': scans})
            
            elif path.startswith('/api/scans/'):
                scan_id = path.split('/')[-1]
                
                if scan_id == 'active':
                    scans = self.api.list_scans(status='running')
                    self._send_json({'scans': scans})
                else:
                    scan = self.api.get_scan_status(scan_id)
                    if scan:
                        self._send_json(scan)
                    else:
                        self._send_error(404, 'Scan not found')
            
            elif path.startswith('/api/results/'):
                scan_id = path.split('/')[-1]
                results = self.api.get_scan_results(scan_id)
                if results:
                    self._send_json(results)
                else:
                    self._send_error(404, 'Scan not found')
            
            else:
                self._send_error(404, 'Endpoint not found')
        
        except Exception as e:
            self._send_error(500, str(e))
    
    def do_POST(self):
        """Handle POST requests"""
        parsed = urlparse(self.path)
        path = parsed.path
        
        try:
            # Read request body
            content_length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(content_length)
            data = json.loads(body.decode('utf-8'))
            
            if path == '/api/scans':
                # Create new scan
                target = data.get('target')
                ports = data.get('ports', '1-1024')
                options = data.get('options', {})
                
                if not target:
                    self._send_error(400, 'Target required')
                    return
                
                scan_id = self.api.create_scan(target, ports, options)
                self._send_json({'scan_id': scan_id, 'status': 'created'}, status=201)
            
            else:
                self._send_error(404, 'Endpoint not found')
        
        except json.JSONDecodeError:
            self._send_error(400, 'Invalid JSON')
        except Exception as e:
            self._send_error(500, str(e))
    
    def do_DELETE(self):
        """Handle DELETE requests"""
        parsed = urlparse(self.path)
        path = parsed.path
        
        try:
            if path.startswith('/api/scans/'):
                scan_id = path.split('/')[-1]
                success, message = self.api.delete_scan(scan_id)
                
                if success:
                    self._send_json({'message': message})
                else:
                    self._send_error(400, message)
            else:
                self._send_error(404, 'Endpoint not found')
        
        except Exception as e:
            self._send_error(500, str(e))
    
    def _send_json(self, data, status=200):
        """Send JSON response"""
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(json.dumps(data, indent=2).encode('utf-8'))
    
    def _send_error(self, status, message):
        """Send error response"""
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        error = {'error': message, 'status': status}
        self.wfile.write(json.dumps(error, indent=2).encode('utf-8'))
    
    def log_message(self, format, *args):
        """Custom log message"""
        print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {format % args}")


class ScannerAPIServer:
    """API Server for network scanner"""
    
    def __init__(self, host='0.0.0.0', port=8080):
        self.host = host
        self.port = port
        self.api = ScannerAPI()
        self.server = None
        self.server_thread = None
    
    def start(self):
        """Start API server"""
        # Set API instance for handler
        APIRequestHandler.api = self.api
        
        # Create server
        self.server = HTTPServer((self.host, self.port), APIRequestHandler)
        
        print(f"Starting API server on {self.host}:{self.port}")
        print(f"API Documentation:")
        print(f"  GET  /api/health              - Health check")
        print(f"  GET  /api/scans               - List all scans")
        print(f"  GET  /api/scans/{{id}}          - Get scan status")
        print(f"  GET  /api/results/{{id}}        - Get scan results")
        print(f"  POST /api/scans               - Create new scan")
        print(f"  DELETE /api/scans/{{id}}        - Delete scan")
        print()
        
        # Start server in thread
        self.server_thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.server_thread.start()
        
        return True
    
    def stop(self):
        """Stop API server"""
        if self.server:
            print("Stopping API server...")
            self.server.shutdown()
            self.server = None
        return True


def start_api_server(host='0.0.0.0', port=8080):
    """Start API server"""
    server = ScannerAPIServer(host, port)
    server.start()
    return server


if __name__ == '__main__':
    # Start server
    server = start_api_server()
    
    print("\nAPI Server running. Press Ctrl+C to stop.")
    print("\nExample API calls:")
    print("  curl http://localhost:8080/api/health")
    print('  curl -X POST http://localhost:8080/api/scans -H "Content-Type: application/json" -d \'{"target":"192.168.1.1","ports":"1-1000"}\'')
    print("  curl http://localhost:8080/api/scans")
    
    try:
        # Keep running
        while True:
            import time
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nShutting down...")
        server.stop()
