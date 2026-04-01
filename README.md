<div align="center">

# 🛡️ NETWORK PORT SCANNER-DGC

### Professional Network Security Assessment Tool

[![Python](https://img.shields.io/badge/python-v3.8+-blue.svg?style=for-the-badge&logo=python)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/platform-windows%20%7C%20linux%20%7C%20macos-brightgreen.svg?style=for-the-badge)](https://github.com)
[![License](https://img.shields.io/badge/license-MIT-red.svg?style=for-the-badge)](LICENSE)
[![Status](https://img.shields.io/badge/status-active-success.svg?style=for-the-badge)](https://github.com)

**Advanced penetration testing & security assessment with CVE detection, SSL analysis & service enumeration**

[🚀 Quick Start](#-quick-start) • [📖 Documentation](#-usage-guide) • [🔧 Installation](#-installation) • [⚙️ Configuration](#-scan-profiles)

</div>

---

## ✨ Key Features

### 🔴 Core Scanning Capabilities
| Feature | Description |
|---------|-------------|
| 🌐 **TCP/UDP Scanning** | Multi-threaded, high-speed port scanning |
| 🖥️ **OS Detection** | TTL analysis & banner fingerprinting |
| 📋 **Banner Grabbing** | Service version & software detection |
| 🎯 **Flexible Targets** | IP, CIDR, ranges, hostnames support |
| ⚡ **8 Scan Profiles** | Quick, Full, Intense, Stealth, Web, DB, Mail, Custom |
| 🎚️ **6 Timing Modes** | Paranoid → Insane speed settings |

### 🔵 Advanced Security Features
| Feature | Capability |
|---------|------------|
| 🔍 **CVE Detection** | 50+ known vulnerabilities with CVSS scores |
| 🔒 **SSL/TLS Analysis** | A-F grading, expiration, cipher analysis |
| 🔎 **Service Enumeration** | Deep analysis for 10+ protocols |

### 🟢 Professional Interface
| Feature | Benefit |
|---------|---------|
| 🎨 **Modern GUI** | Red/white theme, intuitive controls |
| 📊 **Real-time Results** | Live progress with vulnerability indicators |
| 🔗 **Detailed Analysis** | Double-click for CVE/SSL/enumeration details |
| 📁 **Export Formats** | CSV, JSON, HTML, PDF reports |
| 💾 **Scan History** | SQLite database for persistent storage |
| 🌐 **Clickable URLs** | Direct access to discovered services |

### 🟡 Additional Features
| Feature | Use Case |
|---------|----------|
| 📄 **PDF Reports** | Executive summaries with analysis |
| ⏰ **Scan Scheduling** | Automated recurring scans |
| 🌐 **Network Visualization** | Interactive topology maps |
| 💻 **CLI Mode** | Full automation support |
| ⚡ **Raw Socket Scanning** | SYN/FIN/NULL/XMAS scans (admin/root) |
| 🚀 **RESTful API** | Remote scanning capabilities |
| 🔌 **Plugin System** | Extensible architecture |

---

## 📋 Prerequisites

```
✅ Python 3.8+
✅ Windows 10/11, Linux, or macOS
✅ Administrator/Root privileges (for raw socket scanning)
✅ 100MB free disk space
```

---

## 🚀 Quick Start

### Step 1️⃣ Clone Repository
```bash
git clone https://github.com/yourusername/network-port-scanner-dgc.git
cd network-port-scanner-dgc
```

### Step 2️⃣ Install Dependencies
```bash
pip install -r requirements.txt
```

### Step 3️⃣ Run Application

**Windows:**
```bash
start.bat
```

**Linux/macOS:**
```bash
chmod +x start.sh
./start.sh
```

**Direct Python:**
```bash
python portscanergui.py
```

---

## 🔄 Workflow Diagram

```
┌──────────────────────────────────────────────────────────────────┐
│                    START APPLICATION                            │
└──────────────────────────────┬──────────────────────────────────┘
                     │
        ┌────────────────────────────────┐
        │   Enter Target (IP)            │
        └────────────────┬───────────────┘
                     │
        ┌────────────────────────────────┐
        │  Select Scan Profile           │
        │ (Quick/Full/Intense...)        │
        └────────────────┬───────────────┘
                     │
        ┌────────────────────────────────────────┐
        │  Enable Advanced Features              │
        │ ☑ CVE ☑ SSL ☑ Enumeration            │
        └────────────────┬───────────────────────┘
                     │
        ┌────────────────────────────────┐
        │   START SCAN                   │
        └────────────────┬───────────────┘
                     │
        ┌────────────────────────────────────────┐
        │  Real-time Scan Progress               │
        │  • Ports discovered                    │
        │  • Vulnerabilities found               │
        │  • Services identified                 │
        └────────────────┬───────────────────────┘
                     │
        ┌────────────────────────────────┐
        │  View Results                  │
        │  (Double-click details)        │
        └────────────────┬───────────────┘
                     │
        ┌────────────────────────────────┐
        │  Export Report                 │
        │ (CSV/JSON/HTML/PDF)            │
        └────────────────┬───────────────┘
                     │
        ┌────────────────────────────────┐
        │   SCAN COMPLETE                │
        └────────────────────────────────┘
```

---

## 📖 Usage Guide

### 🎨 GUI Mode (Recommended)

#### Step-by-Step:

**1. Enter Target**
```
Input: Single IP (192.168.1.1)
       Hostname (example.com)
       CIDR Range (192.168.1.0/24)
       IP Range (192.168.1.1-50)
```

**2. Select Scan Profile**
```
⚡ Quick      → Fast discovery (1-1024)
🔍 Full       → Complete scan (1-65535)
🎯 Intense    → Deep analysis + UDP
🤫 Stealth    → Slow & quiet scanning
🌐 Web        → Web services (80,443,8080,8443)
💾 Database   → DB ports (1433,3306,5432)
📧 Mail       → Email services (25,110,143,993)
⚙️ Custom     → User-defined ports
```

**3. Enable Advanced Features**
```
☑️ CVE Detection      → Identify known vulnerabilities
☑️ SSL/TLS Analysis   → Certificate security grading
☑️ Service Enumeration → Deep protocol analysis
```

**4. Start Scan** → Click "START SCAN"

**5. View Results** → Double-click ports for details

**6. Export Report** → CSV, JSON, HTML, or PDF

---

### 💻 CLI Mode

#### Basic Scan
```bash
python cli_scanner.py -t 192.168.1.1 -p 1-1000
```

#### Full Security Assessment
```bash
python cli_scanner.py -t scanme.nmap.org -p 1-1000 \
  --banner --os --vuln --ssl --pdf report.pdf
```

#### Multiple Targets
```bash
python cli_scanner.py -t 192.168.1.0/24 --profile Quick -o results.json
```

#### Custom Port Range
```bash
python cli_scanner.py -t 10.0.0.1 -p 80,443,8080,3306,5432
```

#### With Timing Control
```bash
python cli_scanner.py -t target.com -p 1-1000 --timing 4
```

---

### 🔍 Advanced Features

#### 🔴 CVE Vulnerability Detection
```
✓ Enable "🔍 CVE Detection" checkbox
✓ Results show [CVE: X] indicators
✓ Double-click port for details:
  • CVE ID & Links
  • Severity Level (Critical/High/Medium/Low)
  • CVSS Score (0-10)
  • Vulnerability Description
  • Affected Versions
```

#### 🔵 SSL/TLS Certificate Analysis
```
✓ Enable "🔒 SSL/TLS Analysis" checkbox
✓ Results show [SSL: A-F] grade
✓ Double-click port for analysis:
  • Certificate Grade (A-F)
  • Expiration Date
  • Weak Ciphers Detected
  • Protocol Issues
  • Chain Validation
```

#### 🟢 Service Enumeration
```
✓ Enable "🔎 Service Enumeration" checkbox
✓ Results show [Findings: X] count
✓ Double-click port for enumeration:
  • Service-specific checks
  • Version detection
  • Configuration issues
  • Security misconfigurations
```

---

## ⚙️ Scan Profiles

| 🎯 Profile | 🖥️ Ports | ⚡ Speed | 📊 Features | 💡 Use Case |
|-----------|----------|---------|-----------|-------------|
| ⚡ **Quick** | 1-1024 | ⚡⚡⚡⚡⚡ | Basic TCP | Fast discovery |
| 🔍 **Full** | 1-65535 | ⚡⚡ | Complete scan | Thorough assessment |
| 🎯 **Intense** | 1-1024 | ⚡⚡⚡ | UDP + Banner + OS | Deep analysis |
| 🤫 **Stealth** | 1-1024 | ⚡ | Slow, quiet | Evasive scanning |
| 🌐 **Web** | 80,443,8080,8443 | ⚡⚡⚡⚡ | HTTP/HTTPS | Web app testing |
| 💾 **Database** | 1433,3306,5432 | ⚡⚡⚡⚡ | DB protocols | DB discovery |
| 📧 **Mail** | 25,110,143,993 | ⚡⚡⚡⚡ | SMTP/POP/IMAP | Mail server scan |
| ⚙️ **Custom** | User-defined | Variable | Flexible | Specific needs |

---

## 📊 Export Formats

| Format | 📋 Content | 💼 Use Case |
|--------|-----------|------------|
| 📄 **CSV** | Spreadsheet-compatible data | Excel/Sheets analysis |
| 🔗 **JSON** | Machine-readable structured data | API integration |
| 🌐 **HTML** | Interactive web reports with URLs | Client presentations |
| 📑 **PDF** | Executive summaries + analysis | Formal documentation |

---

## ⚠️ Security & Ethics

### 🔴 IMPORTANT: Authorized Testing Only

```
✅ DO:
   • Scan networks you own
   • Get written permission before testing
   • Report vulnerabilities responsibly
   • Use for authorized penetration testing
   • Follow responsible disclosure practices

❌ DON'T:
   • Scan without authorization
   • Perform unauthorized network testing
   • Violate computer fraud laws
   • Disclose vulnerabilities publicly
   • Use for malicious purposes
```

**Legal Notice:** Unauthorized network scanning may violate laws including CFAA (US), GDPR (EU), and local regulations.

---

## 📁 Project Structure

```
network-port-scanner-dgc/
│
├── 🎨 GUI & Interface
│   ├── portscanergui.py          ← Main GUI application
│   └── enhanced_features.py      ← UI enhancements
│
├── 🖥️ CLI & Automation
│   ├── cli_scanner.py            ← Command-line interface
│   ├── api_server.py             ← RESTful API server
│   └── scan_scheduler.py         ← Automated scheduling
│
├── 🔍 Security Analysis
│   ├── cve_detector.py           ← CVE vulnerability detection
│   ├── ssl_analyzer.py           ← SSL/TLS certificate analysis
│   └── service_enumerator.py     ← Service enumeration
│
├── 📊 Reporting & Visualization
│   ├── pdf_report.py             ← PDF report generation
│   ├── network_visualizer.py     ← Network topology maps
│   └── historical_trending.py    ← Data analysis
│
├── ⚡ Advanced Scanning
│   ├── raw_socket_scanner.py     ← Raw socket scanning
│   └── distributed_scanner.py    ← Distributed scanning
│
├── 🔌 Extensibility
│   ├── plugin_system.py          ← Plugin architecture
│   └── plugins/                  ← Plugin directory
│
├── 🚀 Launchers
│   ├── start.bat                 ← Windows launcher
│   └── start.sh                  ← Linux/Mac launcher
│
└── 📦 Configuration
    ├── requirements.txt          ← Python dependencies
    ├── LICENSE                   ← MIT License
    └── README.md                 ← Documentation
```

---

## 📦 Dependencies

```txt
requests>=2.31.0          # HTTP library for API calls
reportlab>=4.0.0          # PDF generation
PyPDF2>=3.0.0             # PDF manipulation
schedule>=1.2.0           # Task scheduling
pycryptodome>=3.19.0      # Cryptographic functions
```

**Install all dependencies:**
```bash
pip install -r requirements.txt
```

---

## 🤝 Contributing

### Contribution Workflow

```
1. 🍴 Fork the repository
   └─ Click "Fork" on GitHub

2. 🌿 Create feature branch
   └─ git checkout -b feature/AmazingFeature

3. ✏️ Make your changes
   └─ Edit files & test locally

4. 💾 Commit changes
   └─ git commit -m 'Add AmazingFeature'

5. 📤 Push to branch
   └─ git push origin feature/AmazingFeature

6. 🔄 Open Pull Request
   └─ Submit PR with description
```

### Guidelines
- Follow PEP 8 style guide
- Add tests for new features
- Update documentation
- Keep commits atomic

---

## 📄 License

This project is licensed under the **MIT License** - see [LICENSE](LICENSE) for details.

```
MIT License - Free for personal & commercial use
✓ Modify & distribute
✓ Use commercially
✓ Private use
✗ Liability
✗ Warranty
```

---

## 👨‍💻 Developer

<div align="center">

### **Developed by DGC**

**Professional Network Security Tools**
- 🔒 Advanced Port Scanning Technology
- 🛡️ Production-Ready Security Assessment Solutions
- 🚀 Enterprise-Grade Penetration Testing

</div>

---

## 💬 Support & Help

### Getting Help

| Issue Type | Solution |
|-----------|----------|
| 📖 How to use? | Check [Usage Guide](#-usage-guide) |
| 🐛 Found a bug? | [Open GitHub Issue](../../issues) |
| 💡 Feature request? | [Discuss on GitHub](../../discussions) |
| ❓ General question? | Review [FAQ](#faq) |

### Quick Troubleshooting

```bash
# Permission denied on Linux/Mac
sudo chmod +x start.sh

# Python not found
python --version  # Ensure Python 3.8+

# Missing dependencies
pip install --upgrade -r requirements.txt

# Port already in use
kill -9 $(lsof -t -i:PORT_NUMBER)
```

---

## 📈 Roadmap

- [ ] IPv6 support
- [ ] Machine learning-based threat detection
- [ ] Cloud integration (AWS/Azure)
- [ ] Mobile app companion
- [ ] Real-time collaboration features
- [ ] Advanced reporting dashboard

---

## 🌟 Show Your Support

<div align="center">

### If you find this tool useful, please give it a ⭐ star!

**NETWORK PORT SCANNER-DGC**

*Professional Network Security Assessment*

[⬆ Back to Top](#-network-port-scanner-dgc)

</div>
