"""
Enhanced Features Integration for Network Port Scanner
Adds CVE detection, SSL analysis, PDF reports, and scheduling to GUI
"""

import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from datetime import datetime
import threading

# Import new modules
try:
    from cve_detector import get_cve_detector
    from ssl_analyzer import get_ssl_analyzer
    from pdf_report import get_pdf_generator
    from scan_scheduler import get_scheduler
except ImportError as e:
    print(f"Warning: Some advanced features may not be available: {e}")


class EnhancedFeaturesMixin:
    """Mixin class to add enhanced features to ScannerGUI"""
    
    def init_enhanced_features(self):
        """Initialize enhanced features"""
        # Feature flags
        self.var_vuln_detect = tk.BooleanVar(value=False)
        self.var_ssl_analyze = tk.BooleanVar(value=False)
        
        # Initialize modules
        try:
            self.cve_detector = get_cve_detector()
            self.ssl_analyzer = get_ssl_analyzer()
            self.pdf_generator = get_pdf_generator()
            self.scheduler = get_scheduler()
            self.features_available = True
        except Exception as e:
            print(f"Enhanced features initialization error: {e}")
            self.features_available = False
            self.cve_detector = None
            self.ssl_analyzer = None
            self.pdf_generator = None
            self.scheduler = None
        
        # Storage for analysis results
        self.current_vulnerabilities = {}
        self.current_ssl_analysis = {}
    
    def add_enhanced_options(self, parent_frame):
        """Add enhanced feature checkboxes to options panel"""
        if not self.features_available:
            return
        
        # Add new row for advanced features
        advanced_frame = ttk.Frame(parent_frame, style='Card.TFrame')
        advanced_frame.pack(fill='x', padx=14, pady=(8, 8))
        
        ttk.Label(advanced_frame, text='Advanced Features:',
                 style='Card.TLabel', font=('Segoe UI', 9, 'bold')).grid(
            row=0, column=0, sticky='w', pady=(0, 4))
        
        checks = [
            ('🔍  CVE Detection',     self.var_vuln_detect),
            ('🔒  SSL/TLS Analysis',  self.var_ssl_analyze),
        ]
        
        for i, (label, var) in enumerate(checks):
            ttk.Checkbutton(advanced_frame, text=label, variable=var,
                           style='E.TCheckbutton').grid(
                row=1, column=i, padx=(0, 20), sticky='w')
        
        ttk.Label(advanced_frame,
                 text='Detect vulnerabilities and analyze SSL certificates',
                 style='Dim.TLabel').grid(row=2, column=0, columnspan=2,
                                         sticky='w', pady=(4, 0))
    
    def add_enhanced_buttons(self, parent_frame):
        """Add PDF export and scheduler buttons"""
        if not self.features_available:
            return
        
        # PDF Export button
        self.btn_export_pdf = tk.Button(
            parent_frame, text='📄  PDF',
            command=self._export_pdf,
            bg='#ffcdd2', fg='#8b0000',
            activebackground='#d32f2f', activeforeground='#ffffff',
            font=('Segoe UI', 10, 'bold'),
            relief='flat', bd=0, padx=16, pady=8, cursor='hand2',
            state='disabled')
        self.btn_export_pdf.pack(side='right', padx=(8, 0))
        
        # Scheduler button
        self.btn_scheduler = tk.Button(
            parent_frame, text='⏰  Schedule',
            command=self._open_scheduler,
            bg='#ffcdd2', fg='#8b0000',
            activebackground='#d32f2f', activeforeground='#ffffff',
            font=('Segoe UI', 10, 'bold'),
            relief='flat', bd=0, padx=16, pady=8, cursor='hand2')
        self.btn_scheduler.pack(side='left', padx=(10, 0))
    
    def analyze_vulnerabilities(self, result):
        """Analyze port for vulnerabilities"""
        if not self.var_vuln_detect.get() or not self.cve_detector:
            return []
        
        try:
            vulns = self.cve_detector.detect_vulnerabilities(
                result['service'],
                result.get('banner', ''),
                result['port']
            )
            
            if vulns:
                self.current_vulnerabilities[result['port']] = vulns
            
            return vulns
        except Exception as e:
            print(f"Vulnerability detection error: {e}")
            return []
    
    def analyze_ssl(self, ip, port, service):
        """Analyze SSL/TLS certificate"""
        if not self.var_ssl_analyze.get() or not self.ssl_analyzer:
            return None
        
        # Only analyze SSL ports
        ssl_ports = [443, 8443, 993, 995, 465, 636, 989, 990, 992, 5061]
        if port not in ssl_ports and 'https' not in service.lower() and 'ssl' not in service.lower():
            return None
        
        try:
            ssl_result = self.ssl_analyzer.analyze_certificate(ip, port, timeout=3)
            
            if ssl_result.get('has_ssl'):
                self.current_ssl_analysis[port] = ssl_result
                return ssl_result
        except Exception as e:
            print(f"SSL analysis error for port {port}: {e}")
        
        return None
    
    def format_result_with_analysis(self, result, resolved_ip):
        """Format scan result with vulnerability and SSL analysis"""
        # Base result
        port = result['port']
        service = result['service']
        status = result['status']
        banner = result.get('banner', '')[:50] if result.get('banner') else ''
        os_guess = result.get('os_guess', '')
        
        # Analyze vulnerabilities
        vulns = self.analyze_vulnerabilities(result)
        
        # Analyze SSL
        ssl_result = self.analyze_ssl(resolved_ip, port, service)
        
        # Format display
        status_display = '✓ OPEN' if status == 'open' else '⚠ OPEN|FILTERED'
        
        # Add vulnerability indicator
        if vulns:
            critical_count = sum(1 for v in vulns if v.get('severity') == 'CRITICAL')
            high_count = sum(1 for v in vulns if v.get('severity') == 'HIGH')
            
            if critical_count > 0:
                status_display += f' 🔴{critical_count}'
            elif high_count > 0:
                status_display += f' 🟠{high_count}'
            else:
                status_display += f' 🟡{len(vulns)}'
        
        # Add SSL grade
        if ssl_result:
            grade = ssl_result.get('grade', 'F')
            status_display += f' [SSL:{grade}]'
        
        return {
            'port': port,
            'ip': resolved_ip,
            'service': service,
            'status': status_display,
            'banner': banner,
            'os_guess': os_guess,
            'vulnerabilities': vulns,
            'ssl_analysis': ssl_result
        }
    
    def show_port_details(self, event, tree):
        """Show detailed information for selected port"""
        try:
            item = tree.selection()[0]
            values = tree.item(item, 'values')
            
            if not values:
                return
            
            port = int(values[0])
            
            # Create details window
            details_win = tk.Toplevel(self)
            details_win.title(f"Port {port} Details - NETWORK PORT SCANNER-DGC")
            details_win.geometry("700x500")
            details_win.transient(self)
            
            # Create notebook for tabs
            notebook = ttk.Notebook(details_win)
            notebook.pack(fill='both', expand=True, padx=10, pady=10)
            
            # Basic info tab
            basic_frame = ttk.Frame(notebook)
            notebook.add(basic_frame, text="Basic Info")
            
            info_text = tk.Text(basic_frame, wrap='word', font=('Consolas', 10))
            info_text.pack(fill='both', expand=True, padx=5, pady=5)
            
            info_content = f"""Port: {values[0]}
IP Address: {values[1]}
Service: {values[3]}
Status: {values[4]}
Banner: {values[5]}
Operating System: {values[6]}
Access URL: {values[2]}
"""
            info_text.insert('1.0', info_content)
            info_text.config(state='disabled')
            
            # Vulnerabilities tab
            if port in self.current_vulnerabilities:
                vuln_frame = ttk.Frame(notebook)
                notebook.add(vuln_frame, text="Vulnerabilities")
                
                vuln_text = tk.Text(vuln_frame, wrap='word', font=('Consolas', 9))
                vuln_text.pack(fill='both', expand=True, padx=5, pady=5)
                
                vulns = self.current_vulnerabilities[port]
                vuln_content = f"Found {len(vulns)} vulnerability/vulnerabilities:\n\n"
                
                for vuln in vulns:
                    cve = vuln.get('cve', 'N/A')
                    severity = vuln.get('severity', 'UNKNOWN')
                    score = vuln.get('score', 0.0)
                    desc = vuln.get('description', 'No description')
                    
                    vuln_content += f"[{severity}] {cve} (CVSS: {score})\n"
                    vuln_content += f"Description: {desc}\n\n"
                
                vuln_text.insert('1.0', vuln_content)
                vuln_text.config(state='disabled')
            
            # SSL Analysis tab
            if port in self.current_ssl_analysis:
                ssl_frame = ttk.Frame(notebook)
                notebook.add(ssl_frame, text="SSL/TLS Analysis")
                
                ssl_text = tk.Text(ssl_frame, wrap='word', font=('Consolas', 9))
                ssl_text.pack(fill='both', expand=True, padx=5, pady=5)
                
                ssl_data = self.current_ssl_analysis[port]
                ssl_content = self.ssl_analyzer.format_ssl_report(ssl_data)
                
                ssl_text.insert('1.0', ssl_content)
                ssl_text.config(state='disabled')
            
            # Close button
            btn_close = ttk.Button(details_win, text="Close",
                                  command=details_win.destroy,
                                  style='Secondary.TButton')
            btn_close.pack(pady=10)
            
        except (IndexError, tk.TclError, ValueError) as e:
            print(f"Error showing details: {e}")
    
    def _export_pdf(self):
        """Export scan results to PDF"""
        if not self.pdf_generator:
            messagebox.showerror('PDF Export', 'PDF generator not available')
            return
        
        data = self._get_current_data()
        if not data:
            messagebox.showinfo('Export', 'No data to export.')
            return
        
        path = filedialog.asksaveasfilename(
            title='Export PDF Report - NETWORK PORT SCANNER-DGC',
            defaultextension='.pdf',
            initialfile=f'DGC_scan_report_{int(datetime.now().timestamp())}.pdf',
            filetypes=[('PDF', '*.pdf'), ('All', '*.*')])
        
        if not path:
            return
        
        try:
            # Prepare scan data for PDF
            scan_data = {
                'target': self.var_target.get(),
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'profile': self.var_profile.get(),
                'protocol': 'UDP' if self.var_udp.get() else 'TCP',
                'total_ports_scanned': len(self._parse_ports(self.var_ports.get())),
                'results': data,
                'vulnerabilities': self.current_vulnerabilities,
                'ssl_analysis': self.current_ssl_analysis,
                'banner_grab': self.var_banner.get(),
                'os_detect': self.var_os.get(),
                'timing': self.var_timing.get(),
                'scan_duration': 0  # Will be calculated
            }
            
            # Calculate scan duration
            if hasattr(self, 'start_time') and self.start_time:
                scan_data['scan_duration'] = datetime.now().timestamp() - self.start_time
            
            # Generate PDF
            self.pdf_generator.generate_report(
                scan_data, path,
                include_vulnerabilities=bool(self.current_vulnerabilities),
                include_ssl=bool(self.current_ssl_analysis)
            )
            
            messagebox.showinfo('Exported', f'PDF report exported to:\n{path}')
            
            # Enable export button
            if hasattr(self, 'btn_export_pdf'):
                self.btn_export_pdf.configure(state='normal')
        
        except Exception as e:
            messagebox.showerror('PDF Export Error', f'Failed to generate PDF:\n{str(e)}')
    
    def _open_scheduler(self):
        """Open scan scheduler window"""
        if not self.scheduler:
            messagebox.showerror('Scheduler', 'Scheduler not available')
            return
        
        # Create scheduler window
        scheduler_win = tk.Toplevel(self)
        scheduler_win.title("Scan Scheduler - NETWORK PORT SCANNER-DGC")
        scheduler_win.geometry("800x600")
        scheduler_win.transient(self)
        
        # Title
        title_frame = ttk.Frame(scheduler_win, style='BG.TFrame')
        title_frame.pack(fill='x', padx=20, pady=10)
        
        ttk.Label(title_frame, text='⏰  Scan Scheduler',
                 style='Title.TLabel').pack(side='left')
        
        # Notebook for schedules and new schedule
        notebook = ttk.Notebook(scheduler_win)
        notebook.pack(fill='both', expand=True, padx=20, pady=10)
        
        # Existing schedules tab
        schedules_frame = ttk.Frame(notebook)
        notebook.add(schedules_frame, text="Scheduled Scans")
        
        # Schedule list
        columns = ('Name', 'Target', 'Frequency', 'Next Run', 'Status')
        schedule_tree = ttk.Treeview(schedules_frame, columns=columns, show='headings', height=15)
        
        for col in columns:
            schedule_tree.heading(col, text=col)
            schedule_tree.column(col, width=150)
        
        schedule_tree.pack(fill='both', expand=True, side='left', padx=5, pady=5)
        
        # Scrollbar
        scrollbar = ttk.Scrollbar(schedules_frame, orient='vertical', command=schedule_tree.yview)
        scrollbar.pack(side='right', fill='y')
        schedule_tree.configure(yscrollcommand=scrollbar.set)
        
        # Load existing schedules
        def refresh_schedules():
            schedule_tree.delete(*schedule_tree.get_children())
            schedules = self.scheduler.get_schedules()
            
            for sched in schedules:
                status = 'Enabled' if sched.get('enabled') else 'Disabled'
                next_run = sched.get('next_run', 'N/A')
                if next_run != 'N/A':
                    try:
                        next_run = datetime.fromisoformat(next_run).strftime('%Y-%m-%d %H:%M')
                    except:
                        pass
                
                schedule_tree.insert('', 'end', values=(
                    sched['name'],
                    sched['target'],
                    sched['frequency'],
                    next_run,
                    status
                ))
        
        refresh_schedules()
        
        # Schedule control buttons
        btn_frame = ttk.Frame(schedules_frame)
        btn_frame.pack(fill='x', padx=5, pady=5)
        
        ttk.Button(btn_frame, text="Refresh", command=refresh_schedules,
                  style='Secondary.TButton').pack(side='left', padx=5)
        
        ttk.Button(btn_frame, text="Delete Selected",
                  command=lambda: self._delete_schedule(schedule_tree, refresh_schedules),
                  style='Secondary.TButton').pack(side='left', padx=5)
        
        # New schedule tab
        new_schedule_frame = ttk.Frame(notebook)
        notebook.add(new_schedule_frame, text="New Schedule")
        
        # Form for new schedule
        form_frame = ttk.Frame(new_schedule_frame, style='Card.TFrame')
        form_frame.pack(fill='both', expand=True, padx=20, pady=20)
        
        # Schedule name
        ttk.Label(form_frame, text='Schedule Name:', style='Card.TLabel').grid(
            row=0, column=0, sticky='w', pady=5, padx=5)
        schedule_name_var = tk.StringVar()
        ttk.Entry(form_frame, textvariable=schedule_name_var, width=40,
                 style='E.TEntry').grid(row=0, column=1, pady=5, padx=5)
        
        # Target
        ttk.Label(form_frame, text='Target:', style='Card.TLabel').grid(
            row=1, column=0, sticky='w', pady=5, padx=5)
        schedule_target_var = tk.StringVar(value=self.var_target.get())
        ttk.Entry(form_frame, textvariable=schedule_target_var, width=40,
                 style='E.TEntry').grid(row=1, column=1, pady=5, padx=5)
        
        # Ports
        ttk.Label(form_frame, text='Ports:', style='Card.TLabel').grid(
            row=2, column=0, sticky='w', pady=5, padx=5)
        schedule_ports_var = tk.StringVar(value=self.var_ports.get())
        ttk.Entry(form_frame, textvariable=schedule_ports_var, width=40,
                 style='E.TEntry').grid(row=2, column=1, pady=5, padx=5)
        
        # Profile
        ttk.Label(form_frame, text='Profile:', style='Card.TLabel').grid(
            row=3, column=0, sticky='w', pady=5, padx=5)
        schedule_profile_var = tk.StringVar(value=self.var_profile.get())
        ttk.Combobox(form_frame, textvariable=schedule_profile_var,
                    values=['Quick', 'Full', 'Intense', 'Stealth', 'Web', 'Database', 'Mail'],
                    state='readonly', width=37, style='E.TCombobox').grid(
            row=3, column=1, pady=5, padx=5)
        
        # Frequency
        ttk.Label(form_frame, text='Frequency:', style='Card.TLabel').grid(
            row=4, column=0, sticky='w', pady=5, padx=5)
        schedule_freq_var = tk.StringVar(value='daily')
        ttk.Combobox(form_frame, textvariable=schedule_freq_var,
                    values=['hourly', 'daily', 'weekly'],
                    state='readonly', width=37, style='E.TCombobox').grid(
            row=4, column=1, pady=5, padx=5)
        
        # Time of day
        ttk.Label(form_frame, text='Time (HH:MM):', style='Card.TLabel').grid(
            row=5, column=0, sticky='w', pady=5, padx=5)
        schedule_time_var = tk.StringVar(value='00:00')
        ttk.Entry(form_frame, textvariable=schedule_time_var, width=40,
                 style='E.TEntry').grid(row=5, column=1, pady=5, padx=5)
        
        # Add schedule button
        def add_schedule():
            try:
                self.scheduler.add_schedule(
                    name=schedule_name_var.get(),
                    target=schedule_target_var.get(),
                    ports=schedule_ports_var.get(),
                    profile=schedule_profile_var.get(),
                    frequency=schedule_freq_var.get(),
                    time_of_day=schedule_time_var.get() if schedule_time_var.get() else None,
                    enabled=True
                )
                
                messagebox.showinfo('Success', 'Schedule added successfully')
                refresh_schedules()
                notebook.select(0)  # Switch to schedules tab
            except Exception as e:
                messagebox.showerror('Error', f'Failed to add schedule:\n{str(e)}')
        
        ttk.Button(form_frame, text="Add Schedule", command=add_schedule,
                  style='Primary.TButton').grid(row=6, column=0, columnspan=2, pady=20)
        
        # Start scheduler if not running
        if not self.scheduler.running:
            self.scheduler.set_scan_callback(self._scheduled_scan_callback)
            self.scheduler.start()
    
    def _delete_schedule(self, tree, refresh_callback):
        """Delete selected schedule"""
        selection = tree.selection()
        if not selection:
            messagebox.showwarning('No Selection', 'Please select a schedule to delete')
            return
        
        if messagebox.askyesno('Confirm Delete', 'Delete selected schedule?'):
            try:
                # Get schedule name from selection
                item = selection[0]
                values = tree.item(item, 'values')
                schedule_name = values[0]
                
                # Find and delete schedule
                schedules = self.scheduler.get_schedules()
                for sched in schedules:
                    if sched['name'] == schedule_name:
                        self.scheduler.remove_schedule(sched['id'])
                        break
                
                refresh_callback()
                messagebox.showinfo('Success', 'Schedule deleted')
            except Exception as e:
                messagebox.showerror('Error', f'Failed to delete schedule:\n{str(e)}')
    
    def _scheduled_scan_callback(self, scan_params):
        """Callback for scheduled scans"""
        # This would trigger a scan with the specified parameters
        # For now, just log it
        print(f"Scheduled scan triggered: {scan_params}")
        # In a full implementation, this would call _start() with the parameters
    
    def enable_enhanced_export_buttons(self):
        """Enable enhanced export buttons after scan"""
        if hasattr(self, 'btn_export_pdf') and self.features_available:
            n = len(self.scanner.open_ports) if self.scanner else 0
            self.btn_export_pdf.configure(state='normal' if n else 'disabled')
    
    def clear_enhanced_data(self):
        """Clear enhanced analysis data"""
        self.current_vulnerabilities = {}
        self.current_ssl_analysis = {}
