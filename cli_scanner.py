"""
CLI Mode for Network Port Scanner
Command-line interface for automation and scripting
"""

import argparse
import sys
import json
import csv
from datetime import datetime
import os

# Import scanner components
try:
    from portscanergui import PortScanner, TargetParser, SCAN_PROFILES, TIMING_PROFILES
    from cve_detector import get_cve_detector
    from ssl_analyzer import get_ssl_analyzer
    from pdf_report import get_pdf_generator
except ImportError:
    print("Error: Required modules not found. Ensure all files are in the same directory.")
    sys.exit(1)


class CLIScanner:
    """Command-line interface for port scanner"""
    
    def __init__(self):
        self.parser = self._create_parser()
        self.cve_detector = None
        self.ssl_analyzer = None
        self.pdf_generator = None
    
    def _create_parser(self):
        """Create argument parser"""
        parser = argparse.ArgumentParser(
            description='NETWORK PORT SCANNER-DGC - Professional Network Security Assessment',
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog="""
Examples:
  # Basic scan
  python cli_scanner.py -t 192.168.1.1 -p 1-1000
  
  # Full scan with all features
  python cli_scanner.py -t scanme.nmap.org -p 1-65535 --banner --os --vuln --ssl
  
  # Quick scan with JSON output
  python cli_scanner.py -t 192.168.1.0/24 --profile Quick -o results.json
  
  # Stealth scan with PDF report
  python cli_scanner.py -t target.com --profile Stealth --pdf report.pdf
  
  # Multiple targets
  python cli_scanner.py -t "192.168.1.1,192.168.1.2,google.com" -p 80,443
            """
        )
        
        # Target options
        parser.add_argument('-t', '--target', required=True,
                          help='Target IP, hostname, CIDR, or range (e.g., 192.168.1.0/24)')
        parser.add_argument('-p', '--ports', default='1-1024',
                          help='Port specification (e.g., 22,80,443 or 1-1024)')
        parser.add_argument('-iL', '--input-file',
                          help='Read targets from file (one per line)')
        
        # Scan options
        parser.add_argument('--profile', choices=list(SCAN_PROFILES.keys()),
                          help='Scan profile (Quick, Full, Intense, etc.)')
        parser.add_argument('--timing', choices=list(TIMING_PROFILES.keys()),
                          default='normal',
                          help='Timing profile (paranoid, sneaky, polite, normal, aggressive, insane)')
        parser.add_argument('--udp', action='store_true',
                          help='Enable UDP scanning')
        parser.add_argument('--banner', action='store_true',
                          help='Enable banner grabbing')
        parser.add_argument('--os', action='store_true',
                          help='Enable OS detection')
        parser.add_argument('--no-ping', action='store_true',
                          help='Skip host discovery (no ping)')
        
        # Advanced features
        parser.add_argument('--vuln', action='store_true',
                          help='Enable vulnerability detection (CVE mapping)')
        parser.add_argument('--ssl', action='store_true',
                          help='Enable SSL/TLS certificate analysis')
        
        # Output options
        parser.add_argument('-o', '--output',
                          help='Output file (format detected from extension: .json, .csv, .txt)')
        parser.add_argument('--json', metavar='FILE',
                          help='Export results to JSON file')
        parser.add_argument('--csv', metavar='FILE',
                          help='Export results to CSV file')
        parser.add_argument('--pdf', metavar='FILE',
                          help='Generate PDF report')
        parser.add_argument('--html', metavar='FILE',
                          help='Generate HTML report')
        
        # Display options
        parser.add_argument('-v', '--verbose', action='store_true',
                          help='Verbose output')
        parser.add_argument('-q', '--quiet', action='store_true',
                          help='Quiet mode (minimal output)')
        parser.add_argument('--no-color', action='store_true',
                          help='Disable colored output')
        
        return parser
    
    def run(self, args=None):
        """Run CLI scanner"""
        args = self.parser.parse_args(args)
        
        # Validate arguments
        if not self._validate_args(args):
            return 1
        
        # Apply profile if specified
        if args.profile:
            self._apply_profile(args)
        
        # Parse targets
        targets = self._parse_targets(args)
        if not targets:
            self._print_error("No valid targets specified")
            return 1
        
        # Parse ports
        try:
            ports = self._parse_ports(args.ports)
        except ValueError as e:
            self._print_error(f"Invalid port specification: {e}")
            return 1
        
        # Initialize advanced features
        if args.vuln:
            self.cve_detector = get_cve_detector()
        if args.ssl:
            self.ssl_analyzer = get_ssl_analyzer()
        if args.pdf:
            self.pdf_generator = get_pdf_generator()
        
        # Run scans
        all_results = []
        for target in targets:
            if not args.quiet:
                self._print_info(f"\n{'='*60}")
                self._print_info(f"Scanning target: {target}")
                self._print_info(f"{'='*60}")
            
            result = self._scan_target(target, ports, args)
            if result:
                all_results.append(result)
        
        # Export results
        if all_results:
            self._export_results(all_results, args)
        
        if not args.quiet:
            self._print_success(f"\n✓ Scan completed. Total targets: {len(all_results)}")
        
        return 0
    
    def _validate_args(self, args):
        """Validate command-line arguments"""
        if args.quiet and args.verbose:
            self._print_error("Cannot use --quiet and --verbose together")
            return False
        return True
    
    def _apply_profile(self, args):
        """Apply scan profile settings"""
        profile = SCAN_PROFILES[args.profile]
        
        if not args.ports or args.ports == '1-1024':
            args.ports = profile['ports']
        
        if not args.udp:
            args.udp = profile['udp']
        if not args.banner:
            args.banner = profile['banner']
        if not args.os:
            args.os = profile['os']
        
        args.timing = profile['timing']
    
    def _parse_targets(self, args):
        """Parse target specification"""
        targets = []
        
        # From file
        if args.input_file:
            try:
                targets.extend(TargetParser.load_targets_from_file(args.input_file))
            except Exception as e:
                self._print_error(f"Error reading target file: {e}")
                return []
        
        # From command line
        if args.target:
            targets.extend(TargetParser.parse_targets(args.target))
        
        return targets
    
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
    
    def _scan_target(self, target, ports, args):
        """Scan a single target"""
        start_time = datetime.now()
        
        try:
            # Create scanner
            scanner = PortScanner(
                target=target,
                ports=ports,
                udp_mode=args.udp,
                banner_grab=args.banner,
                ping_first=not args.no_ping,
                os_detect=args.os,
                timing=args.timing
            )
            
            # Resolve target
            if args.verbose:
                self._print_info(f"Resolving {target}...")
            
            resolved_ip = scanner.resolve()
            
            if args.verbose:
                self._print_info(f"Resolved to {resolved_ip}")
            
            # Run scan
            if not args.quiet:
                self._print_info(f"Scanning {len(ports)} ports...")
            
            scanner.run()
            
            # Wait for completion
            while True:
                try:
                    kind, a, b = scanner.q.get(timeout=1)
                    if kind == 'done':
                        break
                    elif kind == 'progress' and args.verbose:
                        pct = int(a / max(b, 1) * 100)
                        print(f"\rProgress: {pct}%", end='', flush=True)
                except:
                    break
            
            if args.verbose:
                print()  # New line after progress
            
            # Collect results
            results = scanner.open_ports
            
            # Analyze vulnerabilities
            vulnerabilities = {}
            if args.vuln and self.cve_detector:
                for result in results:
                    vulns = self.cve_detector.detect_vulnerabilities(
                        result['service'],
                        result.get('banner', ''),
                        result['port']
                    )
                    if vulns:
                        vulnerabilities[result['port']] = vulns
            
            # Analyze SSL
            ssl_analysis = {}
            if args.ssl and self.ssl_analyzer:
                for result in results:
                    if result['port'] in [443, 8443] or 'https' in result['service'].lower():
                        ssl_result = self.ssl_analyzer.analyze_certificate(resolved_ip, result['port'])
                        if ssl_result.get('has_ssl'):
                            ssl_analysis[result['port']] = ssl_result
            
            # Calculate duration
            duration = (datetime.now() - start_time).total_seconds()
            
            # Display results
            if not args.quiet:
                self._display_results(results, vulnerabilities, ssl_analysis, args)
            
            return {
                'target': target,
                'resolved_ip': resolved_ip,
                'timestamp': start_time.isoformat(),
                'scan_duration': duration,
                'profile': args.profile or 'Custom',
                'protocol': 'UDP' if args.udp else 'TCP',
                'total_ports_scanned': len(ports),
                'results': results,
                'vulnerabilities': vulnerabilities,
                'ssl_analysis': ssl_analysis,
                'banner_grab': args.banner,
                'os_detect': args.os,
                'timing': args.timing
            }
        
        except Exception as e:
            self._print_error(f"Scan failed: {e}")
            if args.verbose:
                import traceback
                traceback.print_exc()
            return None
    
    def _display_results(self, results, vulnerabilities, ssl_analysis, args):
        """Display scan results"""
        if not results:
            self._print_warning("No open ports found")
            return
        
        self._print_success(f"\n✓ Found {len(results)} open port(s):\n")
        
        # Display ports
        for result in results:
            port = result['port']
            service = result['service']
            status = result['status']
            banner = result.get('banner', '')[:50] if result.get('banner') else ''
            os_guess = result.get('os_guess', '')
            
            port_line = f"  {port:5d}/tcp  {service:15s}  {status:15s}"
            
            if banner and args.verbose:
                port_line += f"  {banner}"
            
            self._print_result(port_line)
            
            if os_guess and args.verbose:
                print(f"         OS: {os_guess}")
            
            # Display vulnerabilities
            if port in vulnerabilities:
                for vuln in vulnerabilities[port]:
                    severity = vuln.get('severity', 'UNKNOWN')
                    cve = vuln.get('cve', 'N/A')
                    desc = vuln.get('description', '')[:60]
                    self._print_vuln(f"         [{severity}] {cve}: {desc}")
            
            # Display SSL info
            if port in ssl_analysis:
                ssl_data = ssl_analysis[port]
                grade = ssl_data.get('grade', 'F')
                score = ssl_data.get('score', 0)
                self._print_ssl(f"         SSL Grade: {grade} (Score: {score}/100)")
    
    def _export_results(self, results, args):
        """Export results to various formats"""
        # Auto-detect format from output file
        if args.output:
            ext = os.path.splitext(args.output)[1].lower()
            if ext == '.json':
                args.json = args.output
            elif ext == '.csv':
                args.csv = args.output
            elif ext == '.pdf':
                args.pdf = args.output
            elif ext == '.html':
                args.html = args.output
        
        # JSON export
        if args.json:
            self._export_json(results, args.json)
            if not args.quiet:
                self._print_success(f"✓ JSON exported to: {args.json}")
        
        # CSV export
        if args.csv:
            self._export_csv(results, args.csv)
            if not args.quiet:
                self._print_success(f"✓ CSV exported to: {args.csv}")
        
        # PDF export
        if args.pdf and self.pdf_generator:
            for result in results:
                pdf_file = args.pdf.replace('.pdf', f"_{result['target']}.pdf")
                self.pdf_generator.generate_report(result, pdf_file)
                if not args.quiet:
                    self._print_success(f"✓ PDF report generated: {pdf_file}")
        
        # HTML export
        if args.html:
            self._export_html(results, args.html)
            if not args.quiet:
                self._print_success(f"✓ HTML report generated: {args.html}")
    
    def _export_json(self, results, filename):
        """Export to JSON"""
        with open(filename, 'w') as f:
            json.dump(results, f, indent=2, default=str)
    
    def _export_csv(self, results, filename):
        """Export to CSV"""
        with open(filename, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['Target', 'Port', 'Service', 'Status', 'Banner', 'OS', 'Vulnerabilities'])
            
            for scan_result in results:
                target = scan_result['target']
                for result in scan_result['results']:
                    vulns = scan_result.get('vulnerabilities', {}).get(result['port'], [])
                    vuln_str = '; '.join(v.get('cve', '') for v in vulns)
                    
                    writer.writerow([
                        target,
                        result['port'],
                        result['service'],
                        result['status'],
                        result.get('banner', '')[:50],
                        result.get('os_guess', ''),
                        vuln_str
                    ])
    
    def _export_html(self, results, filename):
        """Export to HTML"""
        html = """<!DOCTYPE html>
<html>
<head>
    <title>Network Port Scanner Report</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; }
        h1 { color: #d32f2f; }
        table { border-collapse: collapse; width: 100%; margin-top: 20px; }
        th { background: #d32f2f; color: white; padding: 10px; text-align: left; }
        td { padding: 8px; border-bottom: 1px solid #ddd; }
        tr:hover { background: #f5f5f5; }
    </style>
</head>
<body>
    <h1>⬡ NETWORK PORT SCANNER-DGC Report</h1>
    <p>Generated: {timestamp}</p>
""".format(timestamp=datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
        
        for scan_result in results:
            html += f"""
    <h2>Target: {scan_result['target']}</h2>
    <p>Scan Duration: {scan_result['scan_duration']:.2f}s | Open Ports: {len(scan_result['results'])}</p>
    <table>
        <tr><th>Port</th><th>Service</th><th>Status</th><th>Banner</th><th>OS</th></tr>
"""
            for result in scan_result['results']:
                html += f"""
        <tr>
            <td>{result['port']}</td>
            <td>{result['service']}</td>
            <td>{result['status']}</td>
            <td>{result.get('banner', '')[:50]}</td>
            <td>{result.get('os_guess', '')}</td>
        </tr>
"""
            html += "    </table>\n"
        
        html += """
</body>
</html>
"""
        
        with open(filename, 'w') as f:
            f.write(html)
    
    # Color printing methods
    def _print_info(self, msg):
        """Print info message"""
        print(f"\033[94m[*]\033[0m {msg}")
    
    def _print_success(self, msg):
        """Print success message"""
        print(f"\033[92m{msg}\033[0m")
    
    def _print_warning(self, msg):
        """Print warning message"""
        print(f"\033[93m[!]\033[0m {msg}")
    
    def _print_error(self, msg):
        """Print error message"""
        print(f"\033[91m[✗]\033[0m {msg}", file=sys.stderr)
    
    def _print_result(self, msg):
        """Print scan result"""
        print(f"\033[96m{msg}\033[0m")
    
    def _print_vuln(self, msg):
        """Print vulnerability"""
        print(f"\033[91m{msg}\033[0m")
    
    def _print_ssl(self, msg):
        """Print SSL info"""
        print(f"\033[95m{msg}\033[0m")


def main():
    """Main entry point for CLI"""
    cli = CLIScanner()
    sys.exit(cli.run())


if __name__ == '__main__':
    main()
