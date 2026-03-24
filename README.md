# NETWORK PORT SCANNER-DGC

A professional-grade network port scanner with advanced features for security assessment and network discovery.

![Python](https://img.shields.io/badge/python-v3.8+-blue.svg)
![Platform](https://img.shields.io/badge/platform-windows%20%7C%20linux%20%7C%20macos-lightgrey)
![License](https://img.shields.io/badge/license-MIT-green.svg)
![Status](https://img.shields.io/badge/status-production%20ready-brightgreen)

## 🚀 Features

### Core Scanning Capabilities
- **Advanced Port Scanning** - TCP/UDP scanning with multiple timing profiles
- **Target Flexibility** - Single IPs, CIDR notation, IP ranges, hostname resolution
- **OS Detection** - TTL analysis, banner fingerprinting, service identification
- **Banner Grabbing** - Service version detection and detailed information
- **Smart Threading** - Non-blocking GUI with optimized performance

### Professional Interface
- **Modern GUI** - Clean red/white theme with intuitive controls
- **Real-time Results** - Live scan progress and instant result display
- **Clickable URLs** - Direct access to discovered web services
- **Multiple Export Formats** - CSV, JSON, HTML reports with professional formatting
- **Scan History** - SQLite database for persistent result storage

### Advanced Features
- **8 Scan Profiles** - Quick, Full, Intense, Stealth, Web, Database, Mail, Custom
- **Timing Controls** - From Paranoid to Insane speed settings
- **Multi-target Support** - Batch scanning capabilities
- **Professional Reports** - Branded exports with comprehensive details

## 📸 Screenshots

### Main Interface
![Main Interface](docs/screenshots/main_interface.png)

### Scan Results
![Scan Results](docs/screenshots/scan_results.png)

### Export Options
![Export Options](docs/screenshots/export_options.png)

## 🛠️ Installation

### Prerequisites
- Python 3.8 or higher
- Windows 10/11, Linux, or macOS
- Internet connection for target scanning

### Quick Start
1. **Clone the repository**
   ```bash
   git clone https://github.com/yourusername/network-port-scanner-dgc.git
   cd network-port-scanner-dgc
   ```

2. **Install dependencies** (all built-in Python modules)
   ```bash
   pip install -r requirements.txt
   ```

3. **Run the application**
   ```bash
   python portscanergui.py
   ```

## 🎯 Usage

### Basic Scanning
1. **Enter Target** - IP address, hostname, or CIDR notation
2. **Select Profile** - Choose from 8 predefined scan profiles
3. **Configure Options** - Enable banner grabbing, OS detection, etc.
4. **Start Scan** - Click "START SCAN" and monitor progress
5. **View Results** - Analyze discovered services and export reports

### Advanced Usage
- **Multiple Targets**: `192.168.1.1,192.168.1.2,google.com`
- **CIDR Scanning**: `192.168.1.0/24`
- **IP Ranges**: `192.168.1.1-254`
- **Custom Ports**: `22,80,443,8080-8090`

### Export Options
- **CSV Export** - Spreadsheet-compatible format
- **JSON Export** - Machine-readable structured data
- **HTML Reports** - Professional web-based reports with clickable URLs

## 📊 Testing Results

The application has undergone comprehensive testing with **100% pass rate**:

- ✅ **Target Parsing** - All input formats validated
- ✅ **Scanner Creation** - Robust initialization
- ✅ **DNS Resolution** - Reliable hostname resolution
- ✅ **Host Discovery** - Accurate OS detection
- ✅ **Port Scanning** - Tested against Google DNS (8.8.8.8)
- ✅ **Database Operations** - Full CRUD functionality
- ✅ **Export Functions** - All formats working
- ✅ **URL Generation** - Clickable service links

**Test Target**: Google DNS (8.8.8.8)  
**Results**: 2/2 open ports detected (DNS:53, HTTPS:443)  
**Performance**: 10.17 seconds for 6-port scan  

See [TESTING_REPORT.md](TESTING_REPORT.md) for detailed results.

## 🔧 Configuration

### Scan Profiles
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

### Timing Profiles
- **Paranoid** - Ultra-slow, 1 thread, 10s timeout
- **Sneaky** - Slow, 5 threads, 5s timeout  
- **Polite** - Moderate, 10 threads, 3s timeout
- **Normal** - Standard, 50 threads, 3s timeout
- **Aggressive** - Fast, 100 threads, 1s timeout
- **Insane** - Maximum speed, 200 threads, 0.5s timeout

## 🛡️ Security & Ethics

This tool is designed for **legitimate security assessment** purposes only:

- ✅ **Authorized Testing** - Only scan networks you own or have permission to test
- ✅ **Responsible Disclosure** - Report vulnerabilities through proper channels
- ✅ **Rate Limiting** - Built-in delays prevent overwhelming target systems
- ✅ **Professional Use** - Suitable for penetration testing and security audits

**⚠️ Important**: Unauthorized network scanning may violate laws and policies. Always ensure you have proper authorization before scanning any network or system.

## 📁 Project Structure

```
network-port-scanner-dgc/
├── portscanergui.py          # Main application
├── test_comprehensive.py     # Test suite
├── TESTING_REPORT.md         # Detailed test results
├── README.md                 # This file
├── requirements.txt          # Dependencies
├── LICENSE                   # MIT License
├── docs/                     # Documentation
│   ├── USER_GUIDE.md        # User manual
│   └── screenshots/         # GUI screenshots
└── examples/                 # Sample exports
    ├── sample_export.csv
    ├── sample_export.json
    └── sample_report.html
```

## 🤝 Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 👨‍💻 Developer

**Developed by DGC**

- Professional Network Security Tools
- Advanced Port Scanning Technology
- Production-Ready Security Assessment Solutions

## 🙏 Acknowledgments

- Python community for excellent networking libraries
- Security researchers for OS fingerprinting techniques
- Open source community for inspiration and best practices

## 📞 Support

If you encounter any issues or have questions:

1. Check the [User Guide](docs/USER_GUIDE.md)
2. Review the [Testing Report](TESTING_REPORT.md)
3. Open an issue on GitHub
4. Contact the development team

---

**⭐ If you find this tool useful, please give it a star!**

*NETWORK PORT SCANNER-DGC - Professional Network Security Assessment*