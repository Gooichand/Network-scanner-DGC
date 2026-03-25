"""
Scan Scheduler Module
Manages scheduled and recurring scans
"""

import schedule
import threading
import time
import json
from datetime import datetime, timedelta
import os

class ScanScheduler:
    """Schedule and manage automated scans"""
    
    def __init__(self, config_file="scan_schedules.json"):
        self.config_file = config_file
        self.schedules = self._load_schedules()
        self.running = False
        self.scheduler_thread = None
        self.scan_callback = None
    
    def _load_schedules(self):
        """Load scheduled scans from file"""
        try:
            if os.path.exists(self.config_file):
                with open(self.config_file, 'r') as f:
                    return json.load(f)
            return []
        except (FileNotFoundError, json.JSONDecodeError):
            return []
    
    def _save_schedules(self):
        """Save scheduled scans to file"""
        try:
            with open(self.config_file, 'w') as f:
                json.dump(self.schedules, f, indent=2)
        except Exception as e:
            print(f"Error saving schedules: {e}")
    
    def add_schedule(self, name, target, ports, profile, frequency, time_of_day=None, 
                     enabled=True, options=None):
        """
        Add a new scheduled scan
        
        Args:
            name: Schedule name
            target: Target IP/hostname
            ports: Port specification
            profile: Scan profile
            frequency: 'daily', 'weekly', 'hourly', 'custom'
            time_of_day: Time to run (HH:MM format) for daily/weekly
            enabled: Whether schedule is active
            options: Additional scan options dict
        """
        schedule_id = self._generate_schedule_id()
        
        schedule_data = {
            'id': schedule_id,
            'name': name,
            'target': target,
            'ports': ports,
            'profile': profile,
            'frequency': frequency,
            'time_of_day': time_of_day,
            'enabled': enabled,
            'options': options or {},
            'created_at': datetime.now().isoformat(),
            'last_run': None,
            'next_run': self._calculate_next_run(frequency, time_of_day),
            'run_count': 0
        }
        
        self.schedules.append(schedule_data)
        self._save_schedules()
        
        # Register with schedule library
        if enabled:
            self._register_schedule(schedule_data)
        
        return schedule_id
    
    def remove_schedule(self, schedule_id):
        """Remove a scheduled scan"""
        self.schedules = [s for s in self.schedules if s['id'] != schedule_id]
        self._save_schedules()
        
        # Clear and re-register all schedules
        schedule.clear()
        for sched in self.schedules:
            if sched.get('enabled'):
                self._register_schedule(sched)
    
    def update_schedule(self, schedule_id, **kwargs):
        """Update an existing schedule"""
        for sched in self.schedules:
            if sched['id'] == schedule_id:
                sched.update(kwargs)
                sched['next_run'] = self._calculate_next_run(
                    sched['frequency'], 
                    sched.get('time_of_day')
                )
                self._save_schedules()
                
                # Re-register schedule
                schedule.clear()
                for s in self.schedules:
                    if s.get('enabled'):
                        self._register_schedule(s)
                break
    
    def enable_schedule(self, schedule_id):
        """Enable a schedule"""
        self.update_schedule(schedule_id, enabled=True)
    
    def disable_schedule(self, schedule_id):
        """Disable a schedule"""
        self.update_schedule(schedule_id, enabled=False)
    
    def get_schedules(self):
        """Get all schedules"""
        return self.schedules
    
    def get_schedule(self, schedule_id):
        """Get specific schedule by ID"""
        for sched in self.schedules:
            if sched['id'] == schedule_id:
                return sched
        return None
    
    def set_scan_callback(self, callback):
        """Set callback function to execute scans"""
        self.scan_callback = callback
    
    def start(self):
        """Start the scheduler"""
        if self.running:
            return
        
        self.running = True
        
        # Register all enabled schedules
        schedule.clear()
        for sched in self.schedules:
            if sched.get('enabled'):
                self._register_schedule(sched)
        
        # Start scheduler thread
        self.scheduler_thread = threading.Thread(target=self._run_scheduler, daemon=True)
        self.scheduler_thread.start()
    
    def stop(self):
        """Stop the scheduler"""
        self.running = False
        schedule.clear()
        if self.scheduler_thread:
            self.scheduler_thread.join(timeout=2)
    
    def _run_scheduler(self):
        """Run the scheduler loop"""
        while self.running:
            schedule.run_pending()
            time.sleep(1)
    
    def _register_schedule(self, schedule_data):
        """Register a schedule with the schedule library"""
        frequency = schedule_data['frequency']
        time_of_day = schedule_data.get('time_of_day')
        
        job_func = lambda: self._execute_scan(schedule_data)
        
        if frequency == 'hourly':
            schedule.every().hour.do(job_func)
        elif frequency == 'daily':
            if time_of_day:
                schedule.every().day.at(time_of_day).do(job_func)
            else:
                schedule.every().day.do(job_func)
        elif frequency == 'weekly':
            if time_of_day:
                schedule.every().monday.at(time_of_day).do(job_func)
            else:
                schedule.every().monday.do(job_func)
        elif frequency == 'custom':
            # Custom interval in minutes
            interval = schedule_data.get('options', {}).get('interval_minutes', 60)
            schedule.every(interval).minutes.do(job_func)
    
    def _execute_scan(self, schedule_data):
        """Execute a scheduled scan"""
        try:
            # Update schedule info
            schedule_data['last_run'] = datetime.now().isoformat()
            schedule_data['run_count'] += 1
            schedule_data['next_run'] = self._calculate_next_run(
                schedule_data['frequency'],
                schedule_data.get('time_of_day')
            )
            self._save_schedules()
            
            # Execute scan via callback
            if self.scan_callback:
                scan_params = {
                    'target': schedule_data['target'],
                    'ports': schedule_data['ports'],
                    'profile': schedule_data['profile'],
                    'options': schedule_data.get('options', {}),
                    'schedule_name': schedule_data['name']
                }
                self.scan_callback(scan_params)
        
        except Exception as e:
            print(f"Error executing scheduled scan: {e}")
    
    def _calculate_next_run(self, frequency, time_of_day=None):
        """Calculate next run time"""
        now = datetime.now()
        
        if frequency == 'hourly':
            next_run = now + timedelta(hours=1)
        elif frequency == 'daily':
            next_run = now + timedelta(days=1)
            if time_of_day:
                hour, minute = map(int, time_of_day.split(':'))
                next_run = next_run.replace(hour=hour, minute=minute, second=0)
        elif frequency == 'weekly':
            next_run = now + timedelta(weeks=1)
            if time_of_day:
                hour, minute = map(int, time_of_day.split(':'))
                next_run = next_run.replace(hour=hour, minute=minute, second=0)
        else:
            next_run = now + timedelta(hours=1)
        
        return next_run.isoformat()
    
    def _generate_schedule_id(self):
        """Generate unique schedule ID"""
        import random
        import string
        return ''.join(random.choices(string.ascii_letters + string.digits, k=12))
    
    def get_upcoming_scans(self, limit=10):
        """Get list of upcoming scheduled scans"""
        upcoming = []
        
        for sched in self.schedules:
            if not sched.get('enabled'):
                continue
            
            try:
                next_run = datetime.fromisoformat(sched.get('next_run', ''))
                upcoming.append({
                    'id': sched['id'],
                    'name': sched['name'],
                    'target': sched['target'],
                    'next_run': next_run,
                    'frequency': sched['frequency']
                })
            except (ValueError, TypeError):
                pass
        
        # Sort by next run time
        upcoming.sort(key=lambda x: x['next_run'])
        
        return upcoming[:limit]
    
    def get_schedule_history(self, schedule_id, limit=20):
        """Get execution history for a schedule"""
        # This would require a separate history database
        # For now, return basic info
        sched = self.get_schedule(schedule_id)
        if sched:
            return {
                'schedule_id': schedule_id,
                'name': sched['name'],
                'run_count': sched.get('run_count', 0),
                'last_run': sched.get('last_run'),
                'next_run': sched.get('next_run')
            }
        return None


# Singleton instance
_scheduler = None

def get_scheduler():
    """Get or create scheduler instance"""
    global _scheduler
    if _scheduler is None:
        _scheduler = ScanScheduler()
    return _scheduler
