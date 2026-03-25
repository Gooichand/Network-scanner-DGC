"""
Plugin System Module
Extensible plugin architecture for custom scanning checks
"""

import os
import importlib.util
import inspect
from abc import ABC, abstractmethod
from datetime import datetime
import json


class ScanPlugin(ABC):
    """Base class for scan plugins"""
    
    def __init__(self):
        self.name = self.__class__.__name__
        self.version = "1.0"
        self.description = "Base plugin"
        self.author = "Unknown"
        self.enabled = True
    
    @abstractmethod
    def execute(self, target, port, service, banner=None):
        """
        Execute plugin check
        
        Args:
            target: Target IP/hostname
            port: Port number
            service: Service name
            banner: Service banner (optional)
        
        Returns:
            Dictionary with check results
        """
        pass
    
    def get_info(self):
        """Get plugin information"""
        return {
            'name': self.name,
            'version': self.version,
            'description': self.description,
            'author': self.author,
            'enabled': self.enabled
        }


class PluginManager:
    """Manage scanning plugins"""
    
    def __init__(self, plugin_dir="plugins"):
        self.plugin_dir = plugin_dir
        self.plugins = {}
        self.plugin_results = {}
        
        # Create plugin directory if it doesn't exist
        if not os.path.exists(plugin_dir):
            os.makedirs(plugin_dir)
        
        # Load plugins
        self.load_plugins()
    
    def load_plugins(self):
        """Load all plugins from plugin directory"""
        if not os.path.exists(self.plugin_dir):
            return
        
        for filename in os.listdir(self.plugin_dir):
            if filename.endswith('.py') and not filename.startswith('_'):
                plugin_path = os.path.join(self.plugin_dir, filename)
                self._load_plugin_file(plugin_path)
    
    def _load_plugin_file(self, filepath):
        """Load a single plugin file"""
        try:
            # Load module
            spec = importlib.util.spec_from_file_location("plugin", filepath)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            
            # Find plugin classes
            for name, obj in inspect.getmembers(module):
                if inspect.isclass(obj) and issubclass(obj, ScanPlugin) and obj != ScanPlugin:
                    # Instantiate plugin
                    plugin = obj()
                    self.plugins[plugin.name] = plugin
                    print(f"[PluginManager] Loaded plugin: {plugin.name} v{plugin.version}")
        
        except Exception as e:
            print(f"[PluginManager] Error loading plugin {filepath}: {e}")
    
    def register_plugin(self, plugin):
        """Register a plugin instance"""
        if not isinstance(plugin, ScanPlugin):
            raise ValueError("Plugin must inherit from ScanPlugin")
        
        self.plugins[plugin.name] = plugin
        print(f"[PluginManager] Registered plugin: {plugin.name}")
    
    def unregister_plugin(self, plugin_name):
        """Unregister a plugin"""
        if plugin_name in self.plugins:
            del self.plugins[plugin_name]
            print(f"[PluginManager] Unregistered plugin: {plugin_name}")
    
    def enable_plugin(self, plugin_name):
        """Enable a plugin"""
        if plugin_name in self.plugins:
            self.plugins[plugin_name].enabled = True
    
    def disable_plugin(self, plugin_name):
        """Disable a plugin"""
        if plugin_name in self.plugins:
            self.plugins[plugin_name].enabled = False
    
    def execute_plugins(self, target, port, service, banner=None):
        """
        Execute all enabled plugins for a target
        
        Returns:
            Dictionary of plugin results
        """
        results = {}
        
        for plugin_name, plugin in self.plugins.items():
            if not plugin.enabled:
                continue
            
            try:
                result = plugin.execute(target, port, service, banner)
                results[plugin_name] = {
                    'status': 'success',
                    'result': result,
                    'timestamp': datetime.now().isoformat()
                }
            except Exception as e:
                results[plugin_name] = {
                    'status': 'error',
                    'error': str(e),
                    'timestamp': datetime.now().isoformat()
                }
        
        return results
    
    def get_plugin_list(self):
        """Get list of all plugins"""
        return [plugin.get_info() for plugin in self.plugins.values()]
    
    def get_plugin(self, plugin_name):
        """Get specific plugin"""
        return self.plugins.get(plugin_name)
    
    def export_plugin_results(self, output_file):
        """Export plugin results to file"""
        with open(output_file, 'w') as f:
            json.dump(self.plugin_results, f, indent=2)


# Built-in example plugins

class DefaultCredentialsPlugin(ScanPlugin):
    """Check for default credentials"""
    
    def __init__(self):
        super().__init__()
        self.description = "Check for common default credentials"
        self.author = "DGC"
        
        # Common default credentials
        self.default_creds = {
            'ftp': [('anonymous', 'anonymous'), ('ftp', 'ftp')],
            'ssh': [('admin', 'admin'), ('root', 'root')],
            'telnet': [('admin', 'admin'), ('root', 'root')],
            'mysql': [('root', ''), ('root', 'root')],
            'postgresql': [('postgres', 'postgres')],
        }
    
    def execute(self, target, port, service, banner=None):
        """Check for default credentials"""
        service_lower = service.lower()
        
        findings = []
        
        # Check if service has known default credentials
        for svc, creds in self.default_creds.items():
            if svc in service_lower:
                findings.append({
                    'service': service,
                    'port': port,
                    'risk': 'HIGH',
                    'message': f'Service may have default credentials: {", ".join([c[0] for c in creds])}',
                    'recommendation': 'Change default credentials immediately'
                })
        
        return {
            'findings': findings,
            'checked': True
        }


class WeakProtocolPlugin(ScanPlugin):
    """Check for weak/insecure protocols"""
    
    def __init__(self):
        super().__init__()
        self.description = "Detect weak or insecure protocols"
        self.author = "DGC"
        
        self.weak_protocols = {
            21: ('FTP', 'Unencrypted file transfer'),
            23: ('Telnet', 'Unencrypted remote access'),
            80: ('HTTP', 'Unencrypted web traffic'),
            69: ('TFTP', 'Unauthenticated file transfer'),
            161: ('SNMP', 'Weak community strings'),
        }
    
    def execute(self, target, port, service, banner=None):
        """Check for weak protocols"""
        findings = []
        
        if port in self.weak_protocols:
            protocol, risk = self.weak_protocols[port]
            findings.append({
                'service': service,
                'port': port,
                'protocol': protocol,
                'risk': 'MEDIUM',
                'message': f'Weak protocol detected: {risk}',
                'recommendation': f'Use encrypted alternative (e.g., SFTP instead of FTP, SSH instead of Telnet)'
            })
        
        return {
            'findings': findings,
            'checked': True
        }


class BannerDisclosurePlugin(ScanPlugin):
    """Check for information disclosure in banners"""
    
    def __init__(self):
        super().__init__()
        self.description = "Detect version information disclosure"
        self.author = "DGC"
    
    def execute(self, target, port, service, banner=None):
        """Check banner for version disclosure"""
        findings = []
        
        if banner:
            # Check for version numbers
            import re
            version_pattern = r'\d+\.\d+\.?\d*'
            versions = re.findall(version_pattern, banner)
            
            if versions:
                findings.append({
                    'service': service,
                    'port': port,
                    'risk': 'LOW',
                    'message': f'Version information disclosed in banner: {", ".join(versions)}',
                    'recommendation': 'Configure service to hide version information',
                    'banner': banner[:100]
                })
        
        return {
            'findings': findings,
            'checked': True,
            'banner_analyzed': banner is not None
        }


class OpenPortRiskPlugin(ScanPlugin):
    """Assess risk level of open ports"""
    
    def __init__(self):
        super().__init__()
        self.description = "Assess security risk of open ports"
        self.author = "DGC"
        
        self.high_risk_ports = {
            21: 'FTP - File transfer',
            23: 'Telnet - Remote access',
            135: 'RPC - Windows service',
            139: 'NetBIOS - Windows sharing',
            445: 'SMB - File sharing',
            3389: 'RDP - Remote desktop',
            5900: 'VNC - Remote desktop',
        }
    
    def execute(self, target, port, service, banner=None):
        """Assess port risk"""
        findings = []
        
        if port in self.high_risk_ports:
            description = self.high_risk_ports[port]
            findings.append({
                'service': service,
                'port': port,
                'risk': 'HIGH',
                'message': f'High-risk port open: {description}',
                'recommendation': 'Close port if not required, or restrict access with firewall'
            })
        
        return {
            'findings': findings,
            'risk_level': 'HIGH' if findings else 'LOW',
            'checked': True
        }


# Singleton instance
_plugin_manager = None

def get_plugin_manager():
    """Get or create plugin manager instance"""
    global _plugin_manager
    if _plugin_manager is None:
        _plugin_manager = PluginManager()
        
        # Register built-in plugins
        _plugin_manager.register_plugin(DefaultCredentialsPlugin())
        _plugin_manager.register_plugin(WeakProtocolPlugin())
        _plugin_manager.register_plugin(BannerDisclosurePlugin())
        _plugin_manager.register_plugin(OpenPortRiskPlugin())
    
    return _plugin_manager


def create_plugin_template(plugin_name, output_file):
    """Create a plugin template file"""
    template = f'''"""
{plugin_name} Plugin
Custom scanning plugin
"""

from plugin_system import ScanPlugin


class {plugin_name}(ScanPlugin):
    """Custom plugin: {plugin_name}"""
    
    def __init__(self):
        super().__init__()
        self.description = "Description of {plugin_name}"
        self.author = "Your Name"
        self.version = "1.0"
    
    def execute(self, target, port, service, banner=None):
        """
        Execute plugin check
        
        Args:
            target: Target IP/hostname
            port: Port number
            service: Service name
            banner: Service banner (optional)
        
        Returns:
            Dictionary with check results
        """
        findings = []
        
        # Your custom check logic here
        # Example:
        # if port == 8080:
        #     findings.append({{
        #         'service': service,
        #         'port': port,
        #         'risk': 'MEDIUM',
        #         'message': 'Custom check found something',
        #         'recommendation': 'Fix the issue'
        #     }})
        
        return {{
            'findings': findings,
            'checked': True
        }}
'''
    
    with open(output_file, 'w') as f:
        f.write(template)
    
    print(f"Plugin template created: {output_file}")
