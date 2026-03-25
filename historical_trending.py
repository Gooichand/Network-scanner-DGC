"""
Historical Trending Module
Tracks and analyzes scan results over time
"""

import sqlite3
import json
from datetime import datetime, timedelta
from collections import defaultdict


class HistoricalTrending:
    """Track and analyze scan history"""
    
    def __init__(self, db_path="scan_history.db"):
        self.db_path = db_path
        self._init_trending_tables()
    
    def _init_trending_tables(self):
        """Initialize trending tables"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Trending data table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS trending_data (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                target TEXT NOT NULL,
                metric_type TEXT NOT NULL,
                metric_value REAL NOT NULL,
                metadata TEXT
            )
        ''')
        
        # Port changes table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS port_changes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                target TEXT NOT NULL,
                port INTEGER NOT NULL,
                change_type TEXT NOT NULL,
                previous_state TEXT,
                new_state TEXT,
                service TEXT
            )
        ''')
        
        # Vulnerability trends table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS vulnerability_trends (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                target TEXT NOT NULL,
                vulnerability_count INTEGER NOT NULL,
                critical_count INTEGER NOT NULL,
                high_count INTEGER NOT NULL,
                medium_count INTEGER NOT NULL,
                low_count INTEGER NOT NULL
            )
        ''')
        
        conn.commit()
        conn.close()
    
    def record_scan(self, target, scan_results, vulnerabilities=None):
        """Record scan for trending analysis"""
        timestamp = datetime.now().isoformat()
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Record metrics
        open_ports = len(scan_results)
        cursor.execute('''
            INSERT INTO trending_data (timestamp, target, metric_type, metric_value, metadata)
            VALUES (?, ?, ?, ?, ?)
        ''', (timestamp, target, 'open_ports', open_ports, None))
        
        # Record port states
        for result in scan_results:
            port = result['port']
            service = result['service']
            status = result['status']
            
            # Check for changes
            previous_state = self._get_previous_port_state(target, port)
            
            if previous_state != status:
                change_type = 'opened' if status == 'open' else 'closed'
                cursor.execute('''
                    INSERT INTO port_changes (timestamp, target, port, change_type, previous_state, new_state, service)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                ''', (timestamp, target, port, change_type, previous_state, status, service))
        
        # Record vulnerability trends
        if vulnerabilities:
            vuln_counts = self._count_vulnerabilities(vulnerabilities)
            cursor.execute('''
                INSERT INTO vulnerability_trends (timestamp, target, vulnerability_count, critical_count, high_count, medium_count, low_count)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (timestamp, target, vuln_counts['total'], vuln_counts['critical'],
                  vuln_counts['high'], vuln_counts['medium'], vuln_counts['low']))
        
        conn.commit()
        conn.close()
    
    def get_port_trend(self, target, days=30):
        """Get port count trend over time"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cutoff = (datetime.now() - timedelta(days=days)).isoformat()
        
        cursor.execute('''
            SELECT timestamp, metric_value
            FROM trending_data
            WHERE target = ? AND metric_type = 'open_ports' AND timestamp >= ?
            ORDER BY timestamp
        ''', (target, cutoff))
        
        results = cursor.fetchall()
        conn.close()
        
        return [{'timestamp': r[0], 'open_ports': int(r[1])} for r in results]
    
    def get_port_changes(self, target, days=30):
        """Get port changes over time"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cutoff = (datetime.now() - timedelta(days=days)).isoformat()
        
        cursor.execute('''
            SELECT timestamp, port, change_type, previous_state, new_state, service
            FROM port_changes
            WHERE target = ? AND timestamp >= ?
            ORDER BY timestamp DESC
        ''', (target, cutoff))
        
        results = cursor.fetchall()
        conn.close()
        
        return [{
            'timestamp': r[0],
            'port': r[1],
            'change_type': r[2],
            'previous_state': r[3],
            'new_state': r[4],
            'service': r[5]
        } for r in results]
    
    def get_vulnerability_trend(self, target, days=30):
        """Get vulnerability trend over time"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cutoff = (datetime.now() - timedelta(days=days)).isoformat()
        
        cursor.execute('''
            SELECT timestamp, vulnerability_count, critical_count, high_count, medium_count, low_count
            FROM vulnerability_trends
            WHERE target = ? AND timestamp >= ?
            ORDER BY timestamp
        ''', (target, cutoff))
        
        results = cursor.fetchall()
        conn.close()
        
        return [{
            'timestamp': r[0],
            'total': r[1],
            'critical': r[2],
            'high': r[3],
            'medium': r[4],
            'low': r[5]
        } for r in results]
    
    def get_anomalies(self, target, threshold=2.0):
        """Detect anomalies in scan data"""
        # Get recent trends
        trends = self.get_port_trend(target, days=30)
        
        if len(trends) < 3:
            return []
        
        # Calculate average and standard deviation
        values = [t['open_ports'] for t in trends]
        avg = sum(values) / len(values)
        variance = sum((x - avg) ** 2 for x in values) / len(values)
        std_dev = variance ** 0.5
        
        # Find anomalies
        anomalies = []
        for trend in trends[-5:]:  # Check last 5 scans
            if abs(trend['open_ports'] - avg) > threshold * std_dev:
                anomalies.append({
                    'timestamp': trend['timestamp'],
                    'open_ports': trend['open_ports'],
                    'expected': avg,
                    'deviation': abs(trend['open_ports'] - avg),
                    'severity': 'high' if abs(trend['open_ports'] - avg) > 3 * std_dev else 'medium'
                })
        
        return anomalies
    
    def compare_scans(self, target, scan1_time, scan2_time):
        """Compare two scans"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Get scan 1 data
        cursor.execute('''
            SELECT port, new_state, service
            FROM port_changes
            WHERE target = ? AND timestamp <= ?
            ORDER BY timestamp DESC
        ''', (target, scan1_time))
        scan1_ports = {r[0]: {'state': r[1], 'service': r[2]} for r in cursor.fetchall()}
        
        # Get scan 2 data
        cursor.execute('''
            SELECT port, new_state, service
            FROM port_changes
            WHERE target = ? AND timestamp <= ?
            ORDER BY timestamp DESC
        ''', (target, scan2_time))
        scan2_ports = {r[0]: {'state': r[1], 'service': r[2]} for r in cursor.fetchall()}
        
        conn.close()
        
        # Compare
        comparison = {
            'new_ports': [],
            'closed_ports': [],
            'changed_services': []
        }
        
        # Find new ports
        for port in scan2_ports:
            if port not in scan1_ports:
                comparison['new_ports'].append({
                    'port': port,
                    'service': scan2_ports[port]['service']
                })
        
        # Find closed ports
        for port in scan1_ports:
            if port not in scan2_ports:
                comparison['closed_ports'].append({
                    'port': port,
                    'service': scan1_ports[port]['service']
                })
        
        # Find changed services
        for port in scan1_ports:
            if port in scan2_ports:
                if scan1_ports[port]['service'] != scan2_ports[port]['service']:
                    comparison['changed_services'].append({
                        'port': port,
                        'old_service': scan1_ports[port]['service'],
                        'new_service': scan2_ports[port]['service']
                    })
        
        return comparison
    
    def generate_trend_report(self, target, days=30):
        """Generate comprehensive trend report"""
        report = {
            'target': target,
            'period_days': days,
            'generated': datetime.now().isoformat(),
            'port_trend': self.get_port_trend(target, days),
            'port_changes': self.get_port_changes(target, days),
            'vulnerability_trend': self.get_vulnerability_trend(target, days),
            'anomalies': self.get_anomalies(target),
            'summary': {}
        }
        
        # Calculate summary statistics
        port_trend = report['port_trend']
        if port_trend:
            report['summary']['avg_open_ports'] = sum(t['open_ports'] for t in port_trend) / len(port_trend)
            report['summary']['min_open_ports'] = min(t['open_ports'] for t in port_trend)
            report['summary']['max_open_ports'] = max(t['open_ports'] for t in port_trend)
            report['summary']['current_open_ports'] = port_trend[-1]['open_ports']
        
        port_changes = report['port_changes']
        report['summary']['total_changes'] = len(port_changes)
        report['summary']['ports_opened'] = len([c for c in port_changes if c['change_type'] == 'opened'])
        report['summary']['ports_closed'] = len([c for c in port_changes if c['change_type'] == 'closed'])
        
        vuln_trend = report['vulnerability_trend']
        if vuln_trend:
            report['summary']['current_vulnerabilities'] = vuln_trend[-1]['total']
            report['summary']['critical_vulnerabilities'] = vuln_trend[-1]['critical']
        
        return report
    
    def export_trend_data(self, target, output_file, format='json'):
        """Export trend data"""
        report = self.generate_trend_report(target)
        
        if format == 'json':
            with open(output_file, 'w') as f:
                json.dump(report, f, indent=2)
        elif format == 'text':
            with open(output_file, 'w') as f:
                f.write(self._format_text_report(report))
        
        return output_file
    
    def _format_text_report(self, report):
        """Format report as text"""
        lines = []
        lines.append("=" * 80)
        lines.append("HISTORICAL TREND REPORT")
        lines.append("=" * 80)
        lines.append(f"Target: {report['target']}")
        lines.append(f"Period: {report['period_days']} days")
        lines.append(f"Generated: {report['generated']}")
        lines.append("")
        
        # Summary
        lines.append("SUMMARY")
        lines.append("-" * 80)
        summary = report['summary']
        if summary:
            lines.append(f"Average Open Ports: {summary.get('avg_open_ports', 0):.1f}")
            lines.append(f"Current Open Ports: {summary.get('current_open_ports', 0)}")
            lines.append(f"Total Port Changes: {summary.get('total_changes', 0)}")
            lines.append(f"  - Opened: {summary.get('ports_opened', 0)}")
            lines.append(f"  - Closed: {summary.get('ports_closed', 0)}")
            lines.append(f"Current Vulnerabilities: {summary.get('current_vulnerabilities', 0)}")
        lines.append("")
        
        # Anomalies
        if report['anomalies']:
            lines.append("ANOMALIES DETECTED")
            lines.append("-" * 80)
            for anomaly in report['anomalies']:
                lines.append(f"[{anomaly['severity'].upper()}] {anomaly['timestamp']}")
                lines.append(f"  Open Ports: {anomaly['open_ports']} (Expected: {anomaly['expected']:.1f})")
                lines.append(f"  Deviation: {anomaly['deviation']:.1f}")
            lines.append("")
        
        # Recent changes
        if report['port_changes']:
            lines.append("RECENT PORT CHANGES")
            lines.append("-" * 80)
            for change in report['port_changes'][:10]:  # Show last 10
                lines.append(f"{change['timestamp']}: Port {change['port']} {change['change_type']} ({change['service']})")
            lines.append("")
        
        lines.append("=" * 80)
        return "\n".join(lines)
    
    def _get_previous_port_state(self, target, port):
        """Get previous state of a port"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT new_state
            FROM port_changes
            WHERE target = ? AND port = ?
            ORDER BY timestamp DESC
            LIMIT 1
        ''', (target, port))
        
        result = cursor.fetchone()
        conn.close()
        
        return result[0] if result else None
    
    def _count_vulnerabilities(self, vulnerabilities):
        """Count vulnerabilities by severity"""
        counts = {
            'total': 0,
            'critical': 0,
            'high': 0,
            'medium': 0,
            'low': 0
        }
        
        for port_vulns in vulnerabilities.values():
            for vuln in port_vulns:
                counts['total'] += 1
                severity = vuln.get('severity', 'MEDIUM').lower()
                if severity in counts:
                    counts[severity] += 1
        
        return counts


# Singleton instance
_trending = None

def get_trending():
    """Get or create trending instance"""
    global _trending
    if _trending is None:
        _trending = HistoricalTrending()
    return _trending
