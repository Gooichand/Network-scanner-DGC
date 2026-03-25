# NETWORK PORT SCANNER-DGC

Professional network port scanner with advanced security features for penetration testing and security assessment.

![Python](https://img.shields.io/badge/python-v3.8+-blue.svg)
![Platform](https://img.shields.io/badge/platform-windows%20%7C%20linux%20%7C%20macos-lightgrey)
![License](https://img.shields.io/badge/license-MIT-green.svg)

## Features

### Core Scanning
- **TCP/UDP Port Scanning** - Fast, multi-threaded scanning
- **OS Detection** - TTL analysis and banner fingerprinting
- **Banner Grabbing** - Service version detection
- **Multiple Target Formats** - Single IP, CIDR, ranges, hostnames
- **8 Scan Profiles** - Quick, Full, Intense, Stealth, Web, Database, Mail, Custom
- **6 Timing Modes** - Paranoid to Insane speed settings

### Advanced Security Features
- **🔍 CVE Vulnerability Detection** - Identifies 50+ known vulnerabilities with CVSS scores
- **🔒 SSL/TLS Certificate Analysis** - Security grading (A-F), expiration checks, cipher analysis
- **🔎 Service Enumeration** - Deep analysis for HTTP, FTP, SSH, SMTP, databases, and more

### Professional Interface
- **Modern GUI** - Clean red/white theme with intuitive controls
- **Real-time Results** - Live scan progress with vulnerability indicators
- **Detailed Analysis** - Double-click ports for CVE/SSL/enumeration details
- **Multiple Export Formats** - CSV, JSON, HTML, PDF reports
- **Scan History** - SQLite database for persistent storage
- **Clickable URLs** - Direct access to discovered web services

### Additional Features
- **📄 PDF Report Generation** - Professional reports with executive summaries
- **⏰ Scan Scheduling** - Automated recurring scans
- **🌐 Network Visualization** - Interactive topology maps
- **💻 CLI Mode** - Full command-line interface for automation
- **⚡ Raw Socket Scanning** - SYN/FIN/NULL/XMAS scans (requires admin/root)
- **🚀 RESTful API** - HTTP API for remote scanning
- **🔌 Plugin System** - Extensible architecture

## Installation

### Prerequisites
- Python 3.8 or higher
- Windows 10/11, Linux, or macOS

### Quick Start

1. **Clone repository**
   ```bash
   git clone https://github.com/yourusername/network-port-scanner-dgc.git
   cd network-port-scanner-dgc
   ```

2. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

3. **Run application**
   ```bash
   # Windows
   start.bat
   
   # Linux/Mac
   chmod +x start.sh
   ./start.sh
   
   # Or directly
   python portscanergui.py
   ```

## Usage

### GUI Mode (Recommended)

1. **Enter Target** - IP address, hostname, or CIDR notation
2. **Select Profile** - Choose from 8 predefined scan profiles
3. **Enable Advanced Features**:
   - ☑️ CVE Detection - Identify known vulnerabilities
   - ☑️ SSL/TLS Analysis - Analyze certificate security
   - ☑️ Service Enumeration - Deep service analysis
4. **Start Scan** - Click "START SCAN" and monitor progress
5. **View Results** - Double-click ports for detailed analysis
6. **Export Reports** - Generate CSV, JSON, HTML, or PDF reports

### CLI Mode

**Basic Scan:**
```bash
python cli_scanner.py -t 192.168.1.1 -p 1-1000
```

**Full Security Assessment:**
```bash
python cli_scanner.py -t scanme.nmap.org -p 1-1000 --banner --os --vuln --ssl --pdf report.pdf
```

**Multiple Targets:**
```bash
python cli_scanner.py -t 192.168.1.0/24 --profile Quick -o results.json
```

### Advanced Features Usage

#### CVE Detection
- Enable "🔍 CVE Detection" checkbox
- Scan shows `[CVE: X]` in results
- Double-click port to see vulnerability details
- Displays CVE ID, severity, CVSS score, description

#### SSL/TLS Analysis
- Enable "🔒 SSL/TLS Analysis" checkbox
- Scan shows `[SSL: A-F]` grade in results
- Double-click port to see certificate analysis
- Shows expiration, weak ciphers, protocol issues

#### Service Enumeration
- Enable "🔎 Service Enumeration" checkbox
- Scan shows `[Findings: X]` in results
- Double-click port to see enumeration details
- Service-specific checks for 10+ protocols

## Scan Profiles

| Profile | Ports | Features | Use Case |
|---------|-------|----------|----------|
| Quick | 1-1024 | Basic scan | Fast discovery |
| Full | 1-65535 | Complete scan | Thorough assessment |
| Intense | 1-1024 | UDP + Banner + OS | Deep analysis |
| Stealth | 1-1024 | Slow, quiet | Evasive scanning |
| Web | 80,443,8080,8443 | Web services | Web app testing |
| Database | 1433,3306,5432 | Database ports | DB discovery |
| Mail | 25,110,143,993 | Email services | Mail server scan |
| Custom | User-defined | Flexible | Specific needs |

## Export Formats

- **CSV** - Spreadsheet-compatible format
- **JSON** - Machine-readable structured data
- **HTML** - Professional web-based reports with clickable URLs
- **PDF** - Executive summaries with vulnerability analysis

## Security & Ethics

⚠️ **Important**: This tool is for **authorized security testing only**

- ✅ Only scan networks you own or have permission to test
- ✅ Report vulnerabilities through proper channels
- ✅ Use responsibly for penetration testing and security audits
- ❌ Unauthorized scanning may violate laws and policies

## Project Structure

```
network-port-scanner-dgc/
├── portscanergui.py          # Main GUI application
├── cli_scanner.py            # CLI mode
├── cve_detector.py           # CVE vulnerability detection
├── ssl_analyzer.py           # SSL/TLS certificate analysis
├── service_enumerator.py     # Service-specific enumeration
├── pdf_report.py             # PDF report generation
├── scan_scheduler.py         # Scan scheduling
├── network_visualizer.py     # Network topology visualization
├── api_server.py             # RESTful API server
├── historical_trending.py    # Historical data analysis
├── raw_socket_scanner.py     # Raw socket scanning
├── distributed_scanner.py    # Distributed scanning
├── plugin_system.py          # Plugin architecture
├── enhanced_features.py      # Enhanced features integration
├── start.bat                 # Windows launcher
├── start.sh                  # Linux/Mac launcher
├── requirements.txt          # Dependencies
├── LICENSE                   # MIT License
├── README.md                 # This file
└── plugins/                  # Plugin directory
```

## Requirements

```
requests>=2.31.0
reportlab>=4.0.0
PyPDF2>=3.0.0
schedule>=1.2.0
pycryptodome>=3.19.0
```

## Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Developer

**Developed by DGC**

Professional Network Security Tools
- Advanced Port Scanning Technology
- Production-Ready Security Assessment Solutions

## Support

For issues or questions:
1. Check the documentation
2. Review existing issues on GitHub
3. Open a new issue with details

---

**⭐ If you find this tool useful, please give it a star!**

*NETWORK PORT SCANNER-DGC - Professional Network Security Assessment*
