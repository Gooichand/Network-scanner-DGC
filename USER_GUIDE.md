# User Guide - NETWORK PORT SCANNER-DGC

## Getting Started

### Starting the Application

**Windows:**
```bash
start.bat
```

**Linux/Mac:**
```bash
./start.sh
```

**Direct:**
```bash
python portscanergui.py
```

## Basic Scanning

### Step 1: Enter Target
- **Single IP**: `192.168.1.1`
- **Hostname**: `scanme.nmap.org`
- **CIDR**: `192.168.1.0/24`
- **Range**: `192.168.1.1-254`
- **Multiple**: `192.168.1.1,192.168.1.2,google.com`

### Step 2: Configure Scan
- **Ports**: `1-1024` or `22,80,443` or `1-65535`
- **Profile**: Select from Quick, Full, Intense, Stealth, Web, Database, Mail, Custom
- **Options**: Enable UDP, Banner Grab, OS Detection, Ping First

### Step 3: Enable Advanced Features (Optional)
- ☑️ **CVE Detection** - Find vulnerabilities
- ☑️ **SSL/TLS Analysis** - Analyze certificates
- ☑️ **Service Enumeration** - Deep service analysis

### Step 4: Start Scan
Click "▶ START SCAN" button

### Step 5: View Results
- Results appear in real-time
- **Banner column** shows: `Service [CVE: X] [SSL: A] [Findings: X]`
- **Double-click** any port for detailed analysis

## Advanced Features

### CVE Vulnerability Detection

**What it does:**
- Detects 50+ known vulnerabilities
- Shows CVE ID, severity, CVSS score
- Identifies security risks in services

**How to use:**
1. Enable "🔍 CVE Detection" checkbox
2. Run scan
3. Look for `[CVE: X]` in results
4. Double-click port → CVE tab for details

**Example Output:**
```
CVE-2018-15473
Severity: MEDIUM
CVSS Score: 5.3
Description: Username enumeration vulnerability
```

### SSL/TLS Certificate Analysis

**What it does:**
- Analyzes SSL certificates
- Grades security A-F
- Checks expiration, ciphers, protocols

**How to use:**
1. Enable "🔒 SSL/TLS Analysis" checkbox
2. Scan HTTPS ports (443, 8443, etc.)
3. Look for `[SSL: A-F]` in results
4. Double-click port → SSL/TLS tab for details

**Example Output:**
```
Security Grade: B (Score: 85/100)
Certificate: example.com
Valid Until: 2024-12-31
Days Remaining: 180

WARNINGS:
• TLSv1.2 in use (TLSv1.3 recommended)
```

### Service Enumeration

**What it does:**
- Deep analysis of specific services
- Detects security misconfigurations
- Extracts detailed service information

**How to use:**
1. Enable "🔎 Service Enumeration" checkbox
2. Run scan
3. Look for `[Findings: X]` in results
4. Double-click port → Enumeration tab for details

**Supported Services:**
- HTTP/HTTPS - Headers, security, technologies
- FTP - Anonymous access, version
- SSH - Version, algorithms
- SMTP - STARTTLS, authentication
- MySQL/PostgreSQL/MSSQL - Version, SSL
- SMB - Version, SMBv1 detection
- RDP - NLA requirement
- DNS - Version queries

## Exporting Results

### CSV Export
- Click "📊 CSV" button
- Spreadsheet-compatible format
- Includes all scan data

### JSON Export
- Click "💾 JSON" button
- Machine-readable format
- Full detailed analysis

### HTML Export
- Click "🌐 HTML" button
- Professional web report
- Clickable URLs

### PDF Export
- Click "📄 PDF" button
- Executive summary
- Vulnerability analysis

## Scan Profiles

### Quick (1-1024)
- Fast discovery scan
- Common ports only
- Banner grab + OS detection

### Full (1-65535)
- Complete port scan
- All 65535 ports
- Thorough assessment

### Intense (1-1024)
- Deep analysis
- UDP + TCP scanning
- Banner + OS detection

### Stealth (1-1024)
- Slow, quiet scan
- Evades detection
- No ping, slow timing

### Web (80,443,8080,8443)
- Web service focus
- HTTP/HTTPS ports
- Quick web app testing

### Database (1433,3306,5432)
- Database ports
- MySQL, PostgreSQL, MSSQL
- Database discovery

### Mail (25,110,143,993)
- Email services
- SMTP, POP3, IMAP
- Mail server scan

### Custom
- User-defined ports
- Flexible configuration
- Specific needs

## Timing Profiles

- **Paranoid** - Ultra-slow (1 thread, 10s timeout)
- **Sneaky** - Slow (5 threads, 5s timeout)
- **Polite** - Moderate (10 threads, 3s timeout)
- **Normal** - Standard (50 threads, 3s timeout)
- **Aggressive** - Fast (100 threads, 1s timeout)
- **Insane** - Maximum speed (200 threads, 0.5s timeout)

## Tips & Best Practices

### For Faster Scans
- Use Quick profile instead of Full
- Reduce port range
- Disable unnecessary features
- Use Aggressive timing

### For Stealth
- Use Stealth profile
- Enable Stealth Mode checkbox
- Use Paranoid or Sneaky timing
- Disable ping

### For Complete Assessment
- Use Full or Intense profile
- Enable all advanced features
- Use Normal timing
- Export results to PDF

### For Web Applications
- Use Web profile
- Enable CVE Detection
- Enable SSL/TLS Analysis
- Enable Service Enumeration

## Troubleshooting

### Scan Not Starting
- Check target format
- Verify port range (0-65535)
- Ensure Python 3.8+ installed

### No Results
- Target may be offline
- Firewall blocking scan
- Try disabling ping first

### Slow Scans
- Reduce port range
- Use faster timing profile
- Disable advanced features

### Features Not Available
- Install dependencies: `pip install -r requirements.txt`
- Check if checkboxes are enabled
- Verify modules installed

## Keyboard Shortcuts

- **Double-click port** - View detailed analysis
- **Click URL** - Open in browser
- **Ctrl+C** - Copy selected result

## Security Recommendations

### Based on Scan Results

**Critical CVEs Found:**
- Patch immediately
- Update affected services
- Re-scan to verify fix

**SSL Grade F:**
- Update SSL configuration urgently
- Enable TLS 1.3
- Remove weak ciphers

**SSL Grade D-C:**
- Review SSL settings
- Update certificates
- Enable forward secrecy

**Service Findings:**
- Review security configurations
- Disable unnecessary features
- Apply security hardening

## CLI Mode

For automation and scripting:

```bash
# Basic scan
python cli_scanner.py -t 192.168.1.1 -p 1-1000

# Full assessment
python cli_scanner.py -t target.com -p 1-1000 --banner --os --vuln --ssl

# Multiple targets
python cli_scanner.py -iL targets.txt -p 1-1024 -o results.json

# Quick web scan
python cli_scanner.py -t example.com --profile Web --vuln --ssl
```

## Support

For help:
1. Check this user guide
2. Review README.md
3. Check requirements.txt for dependencies
4. Ensure Python 3.8+ installed

---

**NETWORK PORT SCANNER-DGC**
*Professional Network Security Assessment*
*Developed by DGC*
