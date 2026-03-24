# NETWORK PORT SCANNER-DGC - User Guide

## 📖 Table of Contents
1. [Getting Started](#getting-started)
2. [Interface Overview](#interface-overview)
3. [Scanning Targets](#scanning-targets)
4. [Scan Profiles](#scan-profiles)
5. [Advanced Options](#advanced-options)
6. [Interpreting Results](#interpreting-results)
7. [Export Options](#export-options)
8. [Troubleshooting](#troubleshooting)
9. [Best Practices](#best-practices)

## 🚀 Getting Started

### First Launch
1. Run `python portscanergui.py`
2. The application opens with a clean, professional interface
3. Default settings are configured for safe, moderate scanning

### Quick Scan Example
1. **Target**: Enter `8.8.8.8` (Google DNS)
2. **Profile**: Select "Quick" 
3. **Options**: Enable "Banner Grab" and "OS Detection"
4. **Start**: Click "START SCAN"
5. **Results**: View discovered services in real-time

## 🖥️ Interface Overview

### Main Sections

#### Header
- **Title**: NETWORK PORT SCANNER-DGC
- **Theme Toggle**: Switch between light and dark modes

#### Target & Ports Section
- **Target Field**: Enter IP addresses, hostnames, or ranges
- **Ports Field**: Specify ports to scan (auto-filled by profile)
- **Profile Dropdown**: Select from 8 predefined scan types

#### Scan Options
- **UDP Scan**: Enable UDP port scanning
- **Banner Grab**: Capture service banners for identification
- **OS Detection**: Attempt to identify target operating system
- **Ping First**: Test host availability before scanning
- **Stealth Mode**: Use slower, less detectable scanning

#### Action Bar
- **START SCAN**: Begin scanning operation
- **Stop**: Halt current scan
- **Clear**: Clear current results
- **Export Buttons**: CSV, JSON, HTML export options

#### Status Bar
- **Status**: Current operation status
- **Progress Bar**: Visual scan progress
- **Elapsed Time**: Time since scan started

#### Results Panel
- **Current Scan Tab**: Live results from active scan
- **History Tabs**: Previous scan results (auto-created)

## 🎯 Scanning Targets

### Target Format Options

#### Single IP Address
```
192.168.1.1
8.8.8.8
10.0.0.1
```

#### Hostname
```
google.com
example.com
router.local
```

#### Multiple Targets (Comma-separated)
```
192.168.1.1,192.168.1.2,google.com
8.8.8.8,1.1.1.1
```

#### CIDR Notation
```
192.168.1.0/24    # Scans 192.168.1.1-254
10.0.0.0/16       # Scans 10.0.0.1-10.0.255.254
172.16.0.0/12     # Scans 172.16.0.1-172.31.255.254
```

#### IP Ranges
```
192.168.1.1-254           # Last octet range
192.168.1.1-192.168.1.50  # Full IP range
10.0.0.1-10.0.0.100       # Specific range
```

### Port Specification

#### Individual Ports
```
80,443,22,21,25
```

#### Port Ranges
```
1-1024
8000-9000
1-65535
```

#### Mixed Format
```
22,80,443,8000-8100,9000
```

## 📋 Scan Profiles

### Quick Profile
- **Ports**: 1-1024
- **Speed**: Fast
- **Features**: Basic TCP scan
- **Use Case**: Rapid network discovery
- **Time**: ~30 seconds for single host

### Full Profile  
- **Ports**: 1-65535
- **Speed**: Moderate
- **Features**: Complete port range, banner grabbing, OS detection
- **Use Case**: Comprehensive security assessment
- **Time**: ~5-10 minutes for single host

### Intense Profile
- **Ports**: 1-1024
- **Speed**: Aggressive
- **Features**: TCP + UDP, banner grabbing, OS detection
- **Use Case**: Deep security analysis
- **Time**: ~2-3 minutes for single host

### Stealth Profile
- **Ports**: 1-1024
- **Speed**: Very slow
- **Features**: Minimal detection footprint
- **Use Case**: Evasive reconnaissance
- **Time**: ~10-15 minutes for single host

### Web Profile
- **Ports**: 80,443,8080,8443,8000,8888,9000,9090
- **Speed**: Fast
- **Features**: Web service focus, banner grabbing
- **Use Case**: Web application discovery
- **Time**: ~10 seconds for single host

### Database Profile
- **Ports**: 1433,3306,5432,1521,27017,6379,11211
- **Speed**: Fast  
- **Features**: Database service focus, banner grabbing
- **Use Case**: Database server discovery
- **Time**: ~5 seconds for single host

### Mail Profile
- **Ports**: 25,110,143,993,995,587,465
- **Speed**: Fast
- **Features**: Email service focus, banner grabbing
- **Use Case**: Mail server assessment
- **Time**: ~5 seconds for single host

### Custom Profile
- **Ports**: User-defined
- **Speed**: Configurable
- **Features**: All options available
- **Use Case**: Specific requirements
- **Time**: Varies by configuration

## ⚙️ Advanced Options

### UDP Scanning
- **Purpose**: Discover UDP services (DNS, DHCP, SNMP)
- **Note**: Slower than TCP, may require elevated privileges
- **Recommendation**: Use with specific UDP ports

### Banner Grabbing
- **Purpose**: Identify service versions and details
- **Method**: Sends protocol-specific probes
- **Benefits**: Detailed service information, vulnerability assessment
- **Impact**: Slightly slower scans, more network traffic

### OS Detection
- **Methods**: 
  - TTL analysis from ping responses
  - Service banner analysis
  - Port-specific fingerprinting
- **Accuracy**: High for common operating systems
- **Examples**: "Windows 10/11", "Ubuntu Linux", "Cisco Router"

### Ping First
- **Purpose**: Test host availability before port scanning
- **Methods**: ICMP ping, TCP ping to common ports
- **Benefit**: Avoids scanning dead hosts
- **Note**: Some hosts block ICMP but allow TCP

### Timing Profiles
- **Paranoid**: 1 thread, 10s timeout - Ultra-stealthy
- **Sneaky**: 5 threads, 5s timeout - Very slow
- **Polite**: 10 threads, 3s timeout - Respectful
- **Normal**: 50 threads, 3s timeout - Standard speed
- **Aggressive**: 100 threads, 1s timeout - Fast scanning
- **Insane**: 200 threads, 0.5s timeout - Maximum speed

## 📊 Interpreting Results

### Result Columns

#### Port
- **Format**: Numeric (1-65535)
- **Meaning**: TCP or UDP port number
- **Sorting**: Click header to sort numerically

#### IP Address
- **Format**: IPv4 address
- **Meaning**: Resolved target IP
- **Note**: Shows actual IP even for hostname targets

#### Access URL
- **Format**: Protocol://IP:Port
- **Examples**: 
  - `http://192.168.1.1:80`
  - `https://example.com:443`
  - `ssh://server.local:22`
- **Action**: Double-click to open in appropriate application

#### Service
- **Format**: Service name
- **Examples**: HTTP, HTTPS, SSH, FTP, DNS, SMTP
- **Source**: Based on port number and banner analysis

#### Status
- **✓ OPEN**: Port is accepting connections
- **⚠ OPEN|FILTERED**: Port may be open but filtered by firewall
- **Note**: Only open/filtered ports are displayed

#### Banner Information
- **Content**: Service version, server software, system details
- **Examples**:
  - `Apache/2.4.41 (Ubuntu)`
  - `OpenSSH_8.2p1 Ubuntu-4ubuntu0.5`
  - `Microsoft-IIS/10.0`
- **Length**: Truncated to 50 characters for display

#### Operating System
- **Detection**: Based on TTL, banners, and service analysis
- **Examples**:
  - `Ubuntu 20.04 LTS`
  - `Windows Server 2019`
  - `Cisco Network Device`
- **Accuracy**: High for common systems, generic for others

### Status Indicators
- **Scanning...**: Scan in progress
- **Done • X open port(s)**: Scan completed successfully
- **Stopping...**: Scan termination in progress
- **Ready**: System ready for new scan

## 💾 Export Options

### CSV Export
- **Format**: Comma-separated values
- **Filename**: `DGC_scan_[timestamp].csv`
- **Content**: All result columns with headers
- **Use Case**: Spreadsheet analysis, data processing
- **Headers**: Includes DGC branding and scan metadata

### JSON Export
- **Format**: Structured JSON data
- **Filename**: `DGC_scan_[timestamp].json`
- **Structure**:
  ```json
  {
    "application": "NETWORK PORT SCANNER-DGC",
    "developer": "DGC",
    "scan_info": { ... },
    "results": [ ... ]
  }
  ```
- **Use Case**: API integration, automated processing

### HTML Report
- **Format**: Professional web report
- **Filename**: `DGC_scan_report_[timestamp].html`
- **Features**:
  - Professional styling with DGC branding
  - Clickable URLs for discovered services
  - Summary statistics and scan metadata
  - Print-friendly formatting
- **Use Case**: Executive reports, documentation

## 🔧 Troubleshooting

### Common Issues

#### "Cannot resolve hostname"
- **Cause**: DNS resolution failure
- **Solution**: 
  - Check internet connection
  - Try IP address instead of hostname
  - Verify hostname spelling

#### "Connection Error"
- **Cause**: Target unreachable or blocking connections
- **Solution**:
  - Verify target IP is correct
  - Check firewall settings
  - Try different timing profile

#### "No results found"
- **Cause**: All ports closed or filtered
- **Solution**:
  - Try different port range
  - Enable "Ping First" to verify host is up
  - Use "Intense" profile for UDP scanning

#### GUI becomes unresponsive
- **Cause**: Large scan overwhelming system
- **Solution**:
  - Use slower timing profile
  - Reduce number of target hosts
  - Restart application if needed

#### Permission errors
- **Cause**: Insufficient privileges for certain operations
- **Solution**:
  - Run as administrator (Windows) or sudo (Linux)
  - Required for UDP scanning and some OS detection

### Performance Optimization

#### For Large Networks
- Use CIDR notation efficiently
- Start with "Quick" profile for discovery
- Use "Custom" profile with specific ports
- Consider network impact of aggressive scanning

#### For Slow Networks
- Use "Polite" or "Sneaky" timing
- Increase timeout values
- Reduce concurrent threads
- Enable "Ping First" to skip dead hosts

## ✅ Best Practices

### Ethical Scanning
1. **Authorization**: Only scan networks you own or have permission to test
2. **Documentation**: Keep records of authorized scanning activities
3. **Responsible Disclosure**: Report vulnerabilities through proper channels
4. **Rate Limiting**: Use appropriate timing to avoid overwhelming targets

### Effective Scanning
1. **Start Small**: Begin with quick scans before comprehensive assessment
2. **Progressive Scanning**: Use results to guide deeper investigation
3. **Documentation**: Export results for analysis and reporting
4. **Verification**: Manually verify critical findings

### Security Considerations
1. **Network Impact**: Monitor bandwidth usage during large scans
2. **Detection Avoidance**: Use stealth profiles when necessary
3. **Log Awareness**: Understand that scanning activities may be logged
4. **Legal Compliance**: Ensure compliance with local laws and policies

### Reporting
1. **Professional Reports**: Use HTML export for stakeholder communication
2. **Data Analysis**: Use CSV export for spreadsheet analysis
3. **Integration**: Use JSON export for automated processing
4. **Historical Tracking**: Maintain scan history for trend analysis

---

*For additional support, see the main README.md or open an issue on GitHub.*

**NETWORK PORT SCANNER-DGC - Professional Network Security Assessment**  
*Developed by DGC*