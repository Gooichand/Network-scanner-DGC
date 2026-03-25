"""
Network Visualization Module
Creates visual network topology maps and graphs
"""

import json
import os
from datetime import datetime
from collections import defaultdict


class NetworkVisualizer:
    """Generate network topology visualizations"""
    
    def __init__(self):
        self.nodes = {}
        self.edges = []
        self.subnets = defaultdict(list)
    
    def add_host(self, ip, hostname=None, os=None, open_ports=None):
        """Add a host to the network map"""
        self.nodes[ip] = {
            'ip': ip,
            'hostname': hostname or ip,
            'os': os or 'Unknown',
            'open_ports': open_ports or [],
            'services': [],
            'vulnerabilities': 0,
            'risk_level': 'LOW'
        }
        
        # Group by subnet
        subnet = '.'.join(ip.split('.')[:3]) + '.0/24'
        self.subnets[subnet].append(ip)
    
    def add_service(self, ip, port, service, banner=None):
        """Add service information to a host"""
        if ip in self.nodes:
            self.nodes[ip]['services'].append({
                'port': port,
                'service': service,
                'banner': banner
            })
    
    def add_vulnerability(self, ip, severity='MEDIUM'):
        """Add vulnerability count to host"""
        if ip in self.nodes:
            self.nodes[ip]['vulnerabilities'] += 1
            # Update risk level
            if severity in ['CRITICAL', 'HIGH']:
                self.nodes[ip]['risk_level'] = 'HIGH'
            elif severity == 'MEDIUM' and self.nodes[ip]['risk_level'] == 'LOW':
                self.nodes[ip]['risk_level'] = 'MEDIUM'
    
    def add_connection(self, source_ip, dest_ip, port, protocol='TCP'):
        """Add connection between hosts"""
        self.edges.append({
            'source': source_ip,
            'destination': dest_ip,
            'port': port,
            'protocol': protocol
        })
    
    def generate_html_map(self, output_file='network_map.html'):
        """Generate interactive HTML network map"""
        
        # Prepare data for visualization
        nodes_data = []
        for ip, data in self.nodes.items():
            color = self._get_risk_color(data['risk_level'])
            size = 20 + (len(data['open_ports']) * 2)
            
            nodes_data.append({
                'id': ip,
                'label': data['hostname'],
                'title': self._format_node_tooltip(data),
                'color': color,
                'size': size,
                'group': data['os']
            })
        
        edges_data = []
        for edge in self.edges:
            edges_data.append({
                'from': edge['source'],
                'to': edge['destination'],
                'label': f"{edge['port']}/{edge['protocol']}",
                'arrows': 'to'
            })
        
        # Generate HTML with vis.js
        html_content = self._generate_html_template(nodes_data, edges_data)
        
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        return output_file
    
    def generate_text_map(self):
        """Generate text-based network map"""
        output = []
        output.append("=" * 80)
        output.append("NETWORK TOPOLOGY MAP")
        output.append("=" * 80)
        output.append("")
        
        # Group by subnet
        for subnet, hosts in sorted(self.subnets.items()):
            output.append(f"\n[Subnet: {subnet}]")
            output.append("-" * 80)
            
            for ip in sorted(hosts):
                data = self.nodes[ip]
                output.append(f"\n  Host: {ip} ({data['hostname']})")
                output.append(f"    OS: {data['os']}")
                output.append(f"    Risk Level: {data['risk_level']}")
                output.append(f"    Open Ports: {len(data['open_ports'])}")
                
                if data['services']:
                    output.append(f"    Services:")
                    for svc in data['services'][:5]:  # Show first 5
                        output.append(f"      - {svc['port']}/{svc['service']}")
                
                if data['vulnerabilities'] > 0:
                    output.append(f"    Vulnerabilities: {data['vulnerabilities']}")
        
        output.append("\n" + "=" * 80)
        output.append(f"Total Hosts: {len(self.nodes)}")
        output.append(f"Total Subnets: {len(self.subnets)}")
        output.append(f"Total Connections: {len(self.edges)}")
        output.append("=" * 80)
        
        return "\n".join(output)
    
    def generate_json_map(self, output_file='network_map.json'):
        """Generate JSON network map"""
        data = {
            'generated': datetime.now().isoformat(),
            'summary': {
                'total_hosts': len(self.nodes),
                'total_subnets': len(self.subnets),
                'total_connections': len(self.edges)
            },
            'subnets': dict(self.subnets),
            'hosts': self.nodes,
            'connections': self.edges
        }
        
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2)
        
        return output_file
    
    def _get_risk_color(self, risk_level):
        """Get color for risk level"""
        colors = {
            'LOW': '#4caf50',
            'MEDIUM': '#ff9800',
            'HIGH': '#f44336',
            'CRITICAL': '#b71c1c'
        }
        return colors.get(risk_level, '#9e9e9e')
    
    def _format_node_tooltip(self, data):
        """Format tooltip for node"""
        tooltip = f"<b>{data['hostname']}</b><br>"
        tooltip += f"IP: {data['ip']}<br>"
        tooltip += f"OS: {data['os']}<br>"
        tooltip += f"Open Ports: {len(data['open_ports'])}<br>"
        tooltip += f"Risk: {data['risk_level']}<br>"
        
        if data['vulnerabilities'] > 0:
            tooltip += f"Vulnerabilities: {data['vulnerabilities']}<br>"
        
        return tooltip
    
    def _generate_html_template(self, nodes, edges):
        """Generate HTML template with vis.js"""
        return f"""<!DOCTYPE html>
<html>
<head>
    <title>Network Topology Map - DGC Scanner</title>
    <script type="text/javascript" src="https://unpkg.com/vis-network/standalone/umd/vis-network.min.js"></script>
    <style>
        body {{
            font-family: 'Segoe UI', Arial, sans-serif;
            margin: 0;
            padding: 20px;
            background: #f5f5f5;
        }}
        .header {{
            background: #d32f2f;
            color: white;
            padding: 20px;
            border-radius: 8px;
            margin-bottom: 20px;
        }}
        .header h1 {{
            margin: 0;
            font-size: 24px;
        }}
        .header p {{
            margin: 5px 0 0 0;
            opacity: 0.9;
        }}
        #network {{
            width: 100%;
            height: 700px;
            border: 2px solid #d32f2f;
            border-radius: 8px;
            background: white;
        }}
        .legend {{
            background: white;
            padding: 15px;
            border-radius: 8px;
            margin-top: 20px;
            border: 1px solid #ddd;
        }}
        .legend h3 {{
            margin: 0 0 10px 0;
            color: #d32f2f;
        }}
        .legend-item {{
            display: inline-block;
            margin-right: 20px;
            margin-bottom: 10px;
        }}
        .legend-color {{
            display: inline-block;
            width: 20px;
            height: 20px;
            border-radius: 50%;
            margin-right: 5px;
            vertical-align: middle;
        }}
        .stats {{
            background: white;
            padding: 15px;
            border-radius: 8px;
            margin-top: 20px;
            border: 1px solid #ddd;
        }}
        .stats h3 {{
            margin: 0 0 10px 0;
            color: #d32f2f;
        }}
        .stat-item {{
            display: inline-block;
            margin-right: 30px;
            font-size: 14px;
        }}
        .stat-value {{
            font-weight: bold;
            color: #d32f2f;
            font-size: 18px;
        }}
    </style>
</head>
<body>
    <div class="header">
        <h1>⬡ Network Topology Map</h1>
        <p>Generated by NETWORK PORT SCANNER-DGC | {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
    </div>

    <div id="network"></div>

    <div class="legend">
        <h3>Risk Levels</h3>
        <div class="legend-item">
            <span class="legend-color" style="background: #4caf50;"></span>
            <span>Low Risk</span>
        </div>
        <div class="legend-item">
            <span class="legend-color" style="background: #ff9800;"></span>
            <span>Medium Risk</span>
        </div>
        <div class="legend-item">
            <span class="legend-color" style="background: #f44336;"></span>
            <span>High Risk</span>
        </div>
        <div class="legend-item">
            <span class="legend-color" style="background: #b71c1c;"></span>
            <span>Critical Risk</span>
        </div>
    </div>

    <div class="stats">
        <h3>Network Statistics</h3>
        <div class="stat-item">
            <div class="stat-value">{len(nodes)}</div>
            <div>Total Hosts</div>
        </div>
        <div class="stat-item">
            <div class="stat-value">{len(edges)}</div>
            <div>Connections</div>
        </div>
        <div class="stat-item">
            <div class="stat-value">{sum(1 for n in nodes if n.get('group') != 'Unknown')}</div>
            <div>Identified OS</div>
        </div>
    </div>

    <script type="text/javascript">
        var nodes = new vis.DataSet({json.dumps(nodes)});
        var edges = new vis.DataSet({json.dumps(edges)});

        var container = document.getElementById('network');
        var data = {{
            nodes: nodes,
            edges: edges
        }};
        
        var options = {{
            nodes: {{
                shape: 'dot',
                font: {{
                    size: 14,
                    color: '#333'
                }},
                borderWidth: 2,
                borderWidthSelected: 4
            }},
            edges: {{
                width: 2,
                color: {{
                    color: '#848484',
                    highlight: '#d32f2f'
                }},
                smooth: {{
                    type: 'continuous'
                }},
                font: {{
                    size: 11,
                    align: 'middle'
                }}
            }},
            physics: {{
                stabilization: true,
                barnesHut: {{
                    gravitationalConstant: -2000,
                    springConstant: 0.001,
                    springLength: 200
                }}
            }},
            interaction: {{
                hover: true,
                tooltipDelay: 100,
                navigationButtons: true,
                keyboard: true
            }}
        }};

        var network = new vis.Network(container, data, options);
        
        network.on("click", function(params) {{
            if (params.nodes.length > 0) {{
                var nodeId = params.nodes[0];
                console.log("Selected node:", nodeId);
            }}
        }});
    </script>
</body>
</html>"""
    
    def get_statistics(self):
        """Get network statistics"""
        stats = {
            'total_hosts': len(self.nodes),
            'total_subnets': len(self.subnets),
            'total_connections': len(self.edges),
            'risk_distribution': {
                'LOW': 0,
                'MEDIUM': 0,
                'HIGH': 0,
                'CRITICAL': 0
            },
            'os_distribution': defaultdict(int),
            'total_vulnerabilities': 0,
            'total_open_ports': 0
        }
        
        for data in self.nodes.values():
            stats['risk_distribution'][data['risk_level']] += 1
            stats['os_distribution'][data['os']] += 1
            stats['total_vulnerabilities'] += data['vulnerabilities']
            stats['total_open_ports'] += len(data['open_ports'])
        
        return stats


# Singleton instance
_visualizer = None

def get_visualizer():
    """Get or create visualizer instance"""
    global _visualizer
    if _visualizer is None:
        _visualizer = NetworkVisualizer()
    return _visualizer


def create_network_map(scan_results, output_format='html'):
    """
    Create network map from scan results
    
    Args:
        scan_results: List of scan result dictionaries
        output_format: 'html', 'json', or 'text'
    
    Returns:
        Path to generated file or text output
    """
    visualizer = NetworkVisualizer()
    
    # Process scan results
    for result in scan_results:
        target = result.get('target')
        resolved_ip = result.get('resolved_ip', target)
        
        # Add host
        visualizer.add_host(
            ip=resolved_ip,
            hostname=target,
            os=None,  # Will be updated from results
            open_ports=[]
        )
        
        # Add services and ports
        for port_result in result.get('results', []):
            port = port_result['port']
            service = port_result['service']
            banner = port_result.get('banner')
            os_guess = port_result.get('os_guess')
            
            # Update OS if detected
            if os_guess:
                visualizer.nodes[resolved_ip]['os'] = os_guess
            
            # Add port to open ports list
            visualizer.nodes[resolved_ip]['open_ports'].append(port)
            
            # Add service
            visualizer.add_service(resolved_ip, port, service, banner)
        
        # Add vulnerabilities
        vulnerabilities = result.get('vulnerabilities', {})
        for port, vulns in vulnerabilities.items():
            for vuln in vulns:
                severity = vuln.get('severity', 'MEDIUM')
                visualizer.add_vulnerability(resolved_ip, severity)
    
    # Generate output
    if output_format == 'html':
        return visualizer.generate_html_map()
    elif output_format == 'json':
        return visualizer.generate_json_map()
    elif output_format == 'text':
        return visualizer.generate_text_map()
    else:
        raise ValueError(f"Unknown output format: {output_format}")
