"""
PDF Report Generation Module
Creates professional PDF reports for scan results
"""

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate, Table, TableStyle, Paragraph, 
    Spacer, PageBreak, Image, KeepTogether
)
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from datetime import datetime
import os

class PDFReportGenerator:
    """Generate professional PDF reports for scan results"""
    
    def __init__(self):
        self.styles = getSampleStyleSheet()
        self._setup_custom_styles()
    
    def _setup_custom_styles(self):
        """Setup custom paragraph styles"""
        # Title style
        self.styles.add(ParagraphStyle(
            name='CustomTitle',
            parent=self.styles['Heading1'],
            fontSize=24,
            textColor=colors.HexColor('#d32f2f'),
            spaceAfter=30,
            alignment=TA_CENTER,
            fontName='Helvetica-Bold'
        ))
        
        # Subtitle style
        self.styles.add(ParagraphStyle(
            name='CustomSubtitle',
            parent=self.styles['Normal'],
            fontSize=12,
            textColor=colors.HexColor('#666666'),
            spaceAfter=20,
            alignment=TA_CENTER,
            fontName='Helvetica'
        ))
        
        # Section header
        self.styles.add(ParagraphStyle(
            name='SectionHeader',
            parent=self.styles['Heading2'],
            fontSize=16,
            textColor=colors.HexColor('#d32f2f'),
            spaceAfter=12,
            spaceBefore=20,
            fontName='Helvetica-Bold'
        ))
        
        # Info box
        self.styles.add(ParagraphStyle(
            name='InfoBox',
            parent=self.styles['Normal'],
            fontSize=10,
            textColor=colors.HexColor('#333333'),
            leftIndent=20,
            rightIndent=20,
            spaceAfter=10,
            fontName='Helvetica'
        ))
    
    def generate_report(self, scan_data, filename, include_vulnerabilities=True, include_ssl=True):
        """
        Generate PDF report from scan data
        
        Args:
            scan_data: Dictionary containing scan results
            filename: Output PDF filename
            include_vulnerabilities: Include CVE vulnerability section
            include_ssl: Include SSL/TLS analysis section
        """
        doc = SimpleDocTemplate(
            filename,
            pagesize=letter,
            rightMargin=72,
            leftMargin=72,
            topMargin=72,
            bottomMargin=18
        )
        
        # Container for PDF elements
        story = []
        
        # Add header
        story.extend(self._create_header(scan_data))
        
        # Add executive summary
        story.extend(self._create_executive_summary(scan_data))
        
        # Add scan details
        story.extend(self._create_scan_details(scan_data))
        
        # Add results table
        story.extend(self._create_results_table(scan_data))
        
        # Add vulnerability section
        if include_vulnerabilities and scan_data.get('vulnerabilities'):
            story.append(PageBreak())
            story.extend(self._create_vulnerability_section(scan_data))
        
        # Add SSL analysis section
        if include_ssl and scan_data.get('ssl_analysis'):
            story.append(PageBreak())
            story.extend(self._create_ssl_section(scan_data))
        
        # Add footer
        story.extend(self._create_footer(scan_data))
        
        # Build PDF
        doc.build(story, onFirstPage=self._add_page_number, onLaterPages=self._add_page_number)
        
        return filename
    
    def _create_header(self, scan_data):
        """Create report header"""
        elements = []
        
        # Title
        title = Paragraph("⬡ NETWORK PORT SCANNER-DGC", self.styles['CustomTitle'])
        elements.append(title)
        
        # Subtitle
        subtitle = Paragraph(
            "Professional Network Security Assessment Report",
            self.styles['CustomSubtitle']
        )
        elements.append(subtitle)
        
        # Horizontal line
        elements.append(Spacer(1, 0.2*inch))
        
        return elements
    
    def _create_executive_summary(self, scan_data):
        """Create executive summary section"""
        elements = []
        
        elements.append(Paragraph("Executive Summary", self.styles['SectionHeader']))
        
        # Summary data
        target = scan_data.get('target', 'Unknown')
        total_ports = scan_data.get('total_ports_scanned', 0)
        open_ports = len(scan_data.get('results', []))
        scan_duration = scan_data.get('scan_duration', 0)
        
        # Calculate risk level
        risk_level = self._calculate_risk_level(scan_data)
        risk_color = self._get_risk_color(risk_level)
        
        summary_text = f"""
        <b>Target:</b> {target}<br/>
        <b>Scan Date:</b> {scan_data.get('timestamp', 'Unknown')}<br/>
        <b>Total Ports Scanned:</b> {total_ports}<br/>
        <b>Open Ports Found:</b> {open_ports}<br/>
        <b>Scan Duration:</b> {scan_duration:.2f} seconds<br/>
        <b>Risk Level:</b> <font color="{risk_color}">{risk_level}</font><br/>
        """
        
        elements.append(Paragraph(summary_text, self.styles['InfoBox']))
        elements.append(Spacer(1, 0.3*inch))
        
        return elements
    
    def _create_scan_details(self, scan_data):
        """Create scan configuration details"""
        elements = []
        
        elements.append(Paragraph("Scan Configuration", self.styles['SectionHeader']))
        
        details_text = f"""
        <b>Profile:</b> {scan_data.get('profile', 'Unknown')}<br/>
        <b>Protocol:</b> {scan_data.get('protocol', 'TCP')}<br/>
        <b>Banner Grabbing:</b> {'Enabled' if scan_data.get('banner_grab') else 'Disabled'}<br/>
        <b>OS Detection:</b> {'Enabled' if scan_data.get('os_detect') else 'Disabled'}<br/>
        <b>Timing Profile:</b> {scan_data.get('timing', 'Normal')}<br/>
        """
        
        elements.append(Paragraph(details_text, self.styles['InfoBox']))
        elements.append(Spacer(1, 0.3*inch))
        
        return elements
    
    def _create_results_table(self, scan_data):
        """Create results table"""
        elements = []
        
        elements.append(Paragraph("Scan Results", self.styles['SectionHeader']))
        
        results = scan_data.get('results', [])
        
        if not results:
            elements.append(Paragraph("No open ports found.", self.styles['Normal']))
            return elements
        
        # Table data
        data = [['Port', 'Service', 'Status', 'Banner', 'OS']]
        
        for result in results:
            port = str(result.get('port', ''))
            service = result.get('service', 'Unknown')
            status = result.get('status', 'Unknown')
            banner = result.get('banner', '')[:40] if result.get('banner') else '-'
            os_guess = result.get('os_guess', 'Unknown')[:30] if result.get('os_guess') else '-'
            
            data.append([port, service, status, banner, os_guess])
        
        # Create table
        table = Table(data, colWidths=[0.8*inch, 1.2*inch, 1*inch, 2*inch, 1.5*inch])
        
        # Table style
        table.setStyle(TableStyle([
            # Header
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#d32f2f')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, 0), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 10),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            
            # Body
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('TEXTCOLOR', (0, 1), (-1, -1), colors.black),
            ('ALIGN', (0, 1), (0, -1), 'CENTER'),
            ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 1), (-1, -1), 8),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f5f5f5')]),
            
            # Grid
            ('GRID', (0, 0), (-1, -1), 1, colors.grey),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        
        elements.append(table)
        elements.append(Spacer(1, 0.3*inch))
        
        return elements
    
    def _create_vulnerability_section(self, scan_data):
        """Create vulnerability analysis section"""
        elements = []
        
        elements.append(Paragraph("Vulnerability Analysis", self.styles['SectionHeader']))
        
        vulnerabilities = scan_data.get('vulnerabilities', {})
        
        if not vulnerabilities:
            elements.append(Paragraph("No vulnerabilities detected.", self.styles['Normal']))
            return elements
        
        # Create vulnerability table
        data = [['Port', 'CVE', 'Severity', 'CVSS', 'Description']]
        
        for port, vulns in vulnerabilities.items():
            for vuln in vulns:
                cve = vuln.get('cve', 'N/A')
                severity = vuln.get('severity', 'UNKNOWN')
                score = str(vuln.get('score', 0.0))
                desc = vuln.get('description', '')[:50]
                
                data.append([str(port), cve, severity, score, desc])
        
        table = Table(data, colWidths=[0.7*inch, 1.2*inch, 1*inch, 0.7*inch, 3*inch])
        
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#d32f2f')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, 0), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 9),
            ('GRID', (0, 0), (-1, -1), 1, colors.grey),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('FONTSIZE', (0, 1), (-1, -1), 8),
        ]))
        
        elements.append(table)
        elements.append(Spacer(1, 0.3*inch))
        
        return elements
    
    def _create_ssl_section(self, scan_data):
        """Create SSL/TLS analysis section"""
        elements = []
        
        elements.append(Paragraph("SSL/TLS Security Analysis", self.styles['SectionHeader']))
        
        ssl_results = scan_data.get('ssl_analysis', {})
        
        if not ssl_results:
            elements.append(Paragraph("No SSL/TLS services detected.", self.styles['Normal']))
            return elements
        
        for port, ssl_data in ssl_results.items():
            port_text = f"<b>Port {port}:</b> Grade {ssl_data.get('grade', 'F')} (Score: {ssl_data.get('score', 0)}/100)"
            elements.append(Paragraph(port_text, self.styles['Normal']))
            
            # Issues
            if ssl_data.get('issues'):
                issues_text = "<b>Critical Issues:</b><br/>" + "<br/>".join(
                    f"• {issue}" for issue in ssl_data['issues']
                )
                elements.append(Paragraph(issues_text, self.styles['InfoBox']))
            
            elements.append(Spacer(1, 0.2*inch))
        
        return elements
    
    def _create_footer(self, scan_data):
        """Create report footer"""
        elements = []
        
        elements.append(Spacer(1, 0.5*inch))
        
        footer_text = f"""
        <para alignment="center">
        <b>Generated by NETWORK PORT SCANNER-DGC</b><br/>
        Developed by DGC - Professional Network Security Tools<br/>
        Report generated on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}<br/>
        <font color="#d32f2f">For authorized security assessment purposes only</font>
        </para>
        """
        
        elements.append(Paragraph(footer_text, self.styles['Normal']))
        
        return elements
    
    def _add_page_number(self, canvas, doc):
        """Add page numbers to each page"""
        page_num = canvas.getPageNumber()
        text = f"Page {page_num}"
        canvas.saveState()
        canvas.setFont('Helvetica', 9)
        canvas.setFillColor(colors.grey)
        canvas.drawRightString(7.5*inch, 0.5*inch, text)
        canvas.restoreState()
    
    def _calculate_risk_level(self, scan_data):
        """Calculate overall risk level"""
        open_ports = len(scan_data.get('results', []))
        vulnerabilities = scan_data.get('vulnerabilities', {})
        
        vuln_count = sum(len(v) for v in vulnerabilities.values())
        
        if vuln_count > 5 or open_ports > 20:
            return "CRITICAL"
        elif vuln_count > 2 or open_ports > 10:
            return "HIGH"
        elif vuln_count > 0 or open_ports > 5:
            return "MEDIUM"
        elif open_ports > 0:
            return "LOW"
        else:
            return "MINIMAL"
    
    def _get_risk_color(self, risk_level):
        """Get color for risk level"""
        colors_map = {
            'CRITICAL': '#d32f2f',
            'HIGH': '#f57c00',
            'MEDIUM': '#fbc02d',
            'LOW': '#388e3c',
            'MINIMAL': '#1976d2'
        }
        return colors_map.get(risk_level, '#757575')


# Singleton instance
_pdf_generator = None

def get_pdf_generator():
    """Get or create PDF generator instance"""
    global _pdf_generator
    if _pdf_generator is None:
        _pdf_generator = PDFReportGenerator()
    return _pdf_generator
