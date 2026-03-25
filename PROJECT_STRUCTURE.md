# Project Structure - NETWORK PORT SCANNER-DGC

## Core Files (Essential)

### Main Application
- **portscanergui.py** - Main GUI application with all features
- **cli_scanner.py** - Command-line interface for automation

### Advanced Security Features
- **cve_detector.py** - CVE vulnerability detection (50+ vulnerabilities)
- **ssl_analyzer.py** - SSL/TLS certificate analysis and grading
- **service_enumerator.py** - Service-specific deep enumeration

### Additional Features
- **pdf_report.py** - PDF report generation
- **scan_scheduler.py** - Automated scan scheduling
- **network_visualizer.py** - Network topology visualization
- **api_server.py** - RESTful API for remote scanning
- **historical_trending.py** - Historical data analysis
- **raw_socket_scanner.py** - Raw socket scanning (SYN/FIN/NULL/XMAS)
- **distributed_scanner.py** - Distributed scanning coordination
- **plugin_system.py** - Plugin architecture
- **enhanced_features.py** - Enhanced features integration

### Configuration & Data
- **requirements.txt** - Python dependencies
- **scan_history.db** - SQLite database for scan history
- **.gitignore** - Git ignore rules

### Launchers
- **start.bat** - Windows launcher
- **start.sh** - Linux/Mac launcher

### Documentation
- **README.md** - Main documentation
- **USER_GUIDE.md** - Complete user guide
- **LICENSE** - MIT License

### Directories
- **plugins/** - Plugin directory for custom extensions

## File Purposes

### portscanergui.py
Main GUI application featuring:
- Modern red/white themed interface
- Real-time scan results
- Advanced security features integration
- Double-click detailed analysis
- Export to CSV/JSON/HTML/PDF
- Scan history management

### cli_scanner.py
Command-line interface for:
- Automated scanning
- Scripting and integration
- Batch processing
- CI/CD pipelines

### cve_detector.py
Vulnerability detection:
- 50+ known CVE database
- Service version matching
- CVSS scoring
- Severity classification

### ssl_analyzer.py
Certificate analysis:
- Security grading (A-F)
- Expiration checking
- Cipher analysis
- Protocol validation

### service_enumerator.py
Deep service analysis:
- HTTP/HTTPS enumeration
- FTP/SSH/SMTP analysis
- Database detection
- SMB/RDP checking

### pdf_report.py
Professional reporting:
- Executive summaries
- Vulnerability details
- Certificate analysis
- Branded exports

### scan_scheduler.py
Automated scanning:
- Recurring scans
- Scheduled execution
- Email notifications
- Report generation

### network_visualizer.py
Visual representation:
- Interactive topology maps
- Risk-based coloring
- HTML export
- Service mapping

### api_server.py
Remote access:
- RESTful API endpoints
- JSON responses
- Authentication
- Remote scanning

### historical_trending.py
Data analysis:
- Change detection
- Trend analysis
- Anomaly detection
- Historical comparison

### raw_socket_scanner.py
Advanced scanning:
- SYN scan
- FIN scan
- NULL scan
- XMAS scan
- Requires admin/root

### distributed_scanner.py
Scalability:
- Multi-node coordination
- Load distribution
- Result aggregation
- Faster scanning

### plugin_system.py
Extensibility:
- Custom checks
- Plugin loading
- Hook system
- API for plugins

### enhanced_features.py
Integration layer:
- Feature coordination
- Result aggregation
- UI integration
- Export enhancement

## Dependencies (requirements.txt)

```
requests>=2.31.0      # HTTP requests for CVE/API
reportlab>=4.0.0      # PDF generation
PyPDF2>=3.0.0         # PDF manipulation
schedule>=1.2.0       # Scan scheduling
pycryptodome>=3.19.0  # Cryptography for SSL
```

## Data Files

### scan_history.db
SQLite database storing:
- Scan metadata
- Port results
- Timestamps
- Target information

## Usage

### Quick Start
```bash
# Windows
start.bat

# Linux/Mac
./start.sh

# Direct
python portscanergui.py
```

### CLI Usage
```bash
python cli_scanner.py -t target -p ports [options]
```

### API Server
```bash
python api_server.py
```

## All Features Working

✅ Core port scanning (TCP/UDP)
✅ OS detection and banner grabbing
✅ CVE vulnerability detection
✅ SSL/TLS certificate analysis
✅ Service enumeration
✅ PDF report generation
✅ Scan scheduling
✅ Network visualization
✅ CLI mode
✅ RESTful API
✅ Historical trending
✅ Raw socket scanning
✅ Distributed scanning
✅ Plugin system

## Clean & Simple

- No test files
- No demo files
- No redundant documentation
- Only working production code
- Clear file organization
- Simple to understand

---

**NETWORK PORT SCANNER-DGC**
*Professional Network Security Assessment*
*Developed by DGC*
