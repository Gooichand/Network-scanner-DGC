"""
Distributed Scanning Module
Coordinates multiple scanner instances for faster scanning
"""

import json
import socket
import threading
import queue
import time
from datetime import datetime
import hashlib


class DistributedScanner:
    """Coordinate distributed scanning across multiple nodes"""
    
    def __init__(self, node_id=None):
        self.node_id = node_id or self._generate_node_id()
        self.nodes = {}  # Other scanner nodes
        self.tasks = queue.Queue()
        self.results = queue.Queue()
        self.active = False
        self.role = 'worker'  # 'coordinator' or 'worker'
    
    def _generate_node_id(self):
        """Generate unique node ID"""
        hostname = socket.gethostname()
        timestamp = str(time.time())
        return hashlib.md5(f"{hostname}{timestamp}".encode()).hexdigest()[:12]
    
    def register_node(self, node_id, host, port, capabilities=None):
        """Register a scanner node"""
        self.nodes[node_id] = {
            'id': node_id,
            'host': host,
            'port': port,
            'capabilities': capabilities or {},
            'status': 'idle',
            'last_seen': datetime.now().isoformat(),
            'tasks_completed': 0
        }
    
    def distribute_scan(self, targets, ports, options=None):
        """
        Distribute scan across multiple nodes
        
        Args:
            targets: List of targets
            ports: List of ports
            options: Scan options
        
        Returns:
            Scan job ID
        """
        if self.role != 'coordinator':
            raise ValueError("Only coordinator can distribute scans")
        
        # Create scan job
        job_id = self._generate_job_id()
        
        # Split work among nodes
        work_units = self._create_work_units(targets, ports)
        
        # Assign work to nodes
        assignments = self._assign_work(work_units)
        
        # Send tasks to nodes
        for node_id, tasks in assignments.items():
            self._send_tasks_to_node(node_id, tasks, options)
        
        return job_id
    
    def _create_work_units(self, targets, ports):
        """Create work units for distribution"""
        work_units = []
        
        # Split by target
        for target in targets:
            # Further split ports into chunks
            chunk_size = 100
            for i in range(0, len(ports), chunk_size):
                port_chunk = ports[i:i + chunk_size]
                work_units.append({
                    'target': target,
                    'ports': port_chunk,
                    'id': f"{target}_{i}"
                })
        
        return work_units
    
    def _assign_work(self, work_units):
        """Assign work units to nodes"""
        if not self.nodes:
            raise ValueError("No worker nodes available")
        
        # Simple round-robin assignment
        assignments = {node_id: [] for node_id in self.nodes}
        
        node_ids = list(self.nodes.keys())
        for i, unit in enumerate(work_units):
            node_id = node_ids[i % len(node_ids)]
            assignments[node_id].append(unit)
        
        return assignments
    
    def _send_tasks_to_node(self, node_id, tasks, options):
        """Send tasks to a worker node"""
        node = self.nodes[node_id]
        
        # In a real implementation, this would use network communication
        # For now, we'll use a simplified approach
        
        message = {
            'type': 'scan_tasks',
            'tasks': tasks,
            'options': options,
            'coordinator_id': self.node_id
        }
        
        # Simulate sending (in real implementation, use sockets/HTTP)
        self.tasks.put((node_id, message))
    
    def process_worker_tasks(self):
        """Process tasks as a worker node"""
        if self.role != 'worker':
            return
        
        while self.active:
            try:
                node_id, message = self.tasks.get(timeout=1)
                
                if message['type'] == 'scan_tasks':
                    # Process each task
                    for task in message['tasks']:
                        result = self._execute_scan_task(task, message['options'])
                        
                        # Send result back to coordinator
                        self.results.put({
                            'task_id': task['id'],
                            'node_id': self.node_id,
                            'result': result
                        })
                
            except queue.Empty:
                continue
    
    def _execute_scan_task(self, task, options):
        """Execute a single scan task"""
        from portscanergui import PortScanner
        
        try:
            scanner = PortScanner(
                target=task['target'],
                ports=task['ports'],
                udp_mode=options.get('udp', False),
                banner_grab=options.get('banner', False),
                ping_first=options.get('ping', True),
                os_detect=options.get('os', False),
                timing=options.get('timing', 'normal')
            )
            
            # Resolve target
            resolved_ip = scanner.resolve()
            
            # Run scan
            scanner.run()
            
            # Collect results
            results = []
            while True:
                try:
                    kind, a, b = scanner.q.get(timeout=0.1)
                    if kind == 'open':
                        results.append(a)
                    elif kind == 'done':
                        break
                except queue.Empty:
                    break
            
            return {
                'target': task['target'],
                'resolved_ip': resolved_ip,
                'results': results,
                'status': 'completed'
            }
        
        except Exception as e:
            return {
                'target': task['target'],
                'error': str(e),
                'status': 'failed'
            }
    
    def collect_results(self, timeout=300):
        """Collect results from all nodes"""
        if self.role != 'coordinator':
            return []
        
        all_results = []
        start_time = time.time()
        
        while time.time() - start_time < timeout:
            try:
                result = self.results.get(timeout=1)
                all_results.append(result)
            except queue.Empty:
                # Check if all tasks are complete
                if self._all_tasks_complete():
                    break
        
        return all_results
    
    def _all_tasks_complete(self):
        """Check if all tasks are complete"""
        # In real implementation, track task completion
        return self.tasks.empty()
    
    def _generate_job_id(self):
        """Generate unique job ID"""
        timestamp = str(time.time())
        return hashlib.md5(f"{self.node_id}{timestamp}".encode()).hexdigest()[:16]
    
    def start_coordinator(self, port=9000):
        """Start as coordinator node"""
        self.role = 'coordinator'
        self.active = True
        print(f"[Coordinator] Started on port {port}")
        print(f"[Coordinator] Node ID: {self.node_id}")
    
    def start_worker(self, coordinator_host, coordinator_port=9000):
        """Start as worker node"""
        self.role = 'worker'
        self.active = True
        
        # Register with coordinator
        print(f"[Worker] Started - Node ID: {self.node_id}")
        print(f"[Worker] Connecting to coordinator at {coordinator_host}:{coordinator_port}")
        
        # Start processing tasks
        worker_thread = threading.Thread(target=self.process_worker_tasks, daemon=True)
        worker_thread.start()
    
    def stop(self):
        """Stop scanner node"""
        self.active = False
        print(f"[{self.role.title()}] Stopped")
    
    def get_node_status(self):
        """Get status of this node"""
        return {
            'node_id': self.node_id,
            'role': self.role,
            'active': self.active,
            'registered_nodes': len(self.nodes),
            'pending_tasks': self.tasks.qsize(),
            'completed_results': self.results.qsize()
        }
    
    def get_cluster_status(self):
        """Get status of entire cluster"""
        if self.role != 'coordinator':
            return None
        
        return {
            'coordinator_id': self.node_id,
            'total_nodes': len(self.nodes) + 1,  # +1 for coordinator
            'worker_nodes': len(self.nodes),
            'nodes': [
                {
                    'id': node['id'],
                    'host': node['host'],
                    'status': node['status'],
                    'tasks_completed': node['tasks_completed']
                }
                for node in self.nodes.values()
            ]
        }


class DistributedScanManager:
    """Manage distributed scanning operations"""
    
    def __init__(self):
        self.scanner = DistributedScanner()
        self.jobs = {}
    
    def create_distributed_scan(self, targets, ports, num_workers=3, options=None):
        """
        Create and execute distributed scan
        
        Args:
            targets: List of targets
            ports: Port specification
            num_workers: Number of worker nodes to simulate
            options: Scan options
        
        Returns:
            Scan results
        """
        # Start coordinator
        self.scanner.start_coordinator()
        
        # Register worker nodes (simulated)
        for i in range(num_workers):
            worker_id = f"worker_{i+1}"
            self.scanner.register_node(
                worker_id,
                f"worker{i+1}.local",
                9000 + i + 1,
                {'max_threads': 50}
            )
        
        # Distribute scan
        job_id = self.scanner.distribute_scan(targets, ports, options)
        self.jobs[job_id] = {
            'id': job_id,
            'targets': targets,
            'status': 'running',
            'started': datetime.now().isoformat()
        }
        
        # Collect results
        results = self.scanner.collect_results()
        
        # Update job status
        self.jobs[job_id]['status'] = 'completed'
        self.jobs[job_id]['completed'] = datetime.now().isoformat()
        self.jobs[job_id]['results'] = results
        
        return results
    
    def get_job_status(self, job_id):
        """Get status of a distributed scan job"""
        return self.jobs.get(job_id)


# Singleton instance
_distributed_scanner = None

def get_distributed_scanner():
    """Get or create distributed scanner instance"""
    global _distributed_scanner
    if _distributed_scanner is None:
        _distributed_scanner = DistributedScanner()
    return _distributed_scanner
