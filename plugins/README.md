# Plugins Directory

This directory contains custom scanning plugins for the Network Port Scanner-DGC.

## Built-in Plugins

The following plugins are built into the `plugin_system.py` module:

1. **DefaultCredentialsPlugin** - Checks for common default credentials
2. **WeakProtocolPlugin** - Detects weak or insecure protocols
3. **BannerDisclosurePlugin** - Checks for version information disclosure
4. **OpenPortRiskPlugin** - Assesses security risk of open ports

## Creating Custom Plugins

### Quick Start

Use the template generator:

```python
from plugin_system import create_plugin_template

create_plugin_template('MyCustomPlugin', 'plugins/my_plugin.py')
```

### Manual Creation

Create a new Python file in this directory:

```python
"""
My Custom Plugin
Description of what this plugin does
"""

from plugin_system import ScanPlugin


class MyCustomPlugin(ScanPlugin):
    """Custom scanning plugin"""
    
    def __init__(self):
        super().__init__()
        self.description = "Description of my plugin"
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
        
        # Your custom logic here
        if port == 8080:
            findings.append({
                'service': service,
                'port': port,
                'risk': 'MEDIUM',
                'message': 'Custom check found something',
                'recommendation': 'Fix the issue'
            })
        
        return {
            'findings': findings,
            'checked': True
        }
```

## Plugin Structure

### Required Methods

- `__init__()` - Initialize plugin with metadata
- `execute(target, port, service, banner)` - Main plugin logic

### Return Format

```python
{
    'findings': [
        {
            'service': 'HTTP',
            'port': 80,
            'risk': 'HIGH',  # CRITICAL, HIGH, MEDIUM, LOW, INFO
            'message': 'Description of finding',
            'recommendation': 'How to fix'
        }
    ],
    'checked': True,
    'additional_data': {}  # Optional
}
```

## Using Plugins

### In Python Code

```python
from plugin_system import get_plugin_manager

# Get plugin manager
pm = get_plugin_manager()

# List plugins
plugins = pm.get_plugin_list()

# Execute plugins
results = pm.execute_plugins('192.168.1.1', 80, 'HTTP', banner='Apache/2.4.49')

# Process results
for plugin_name, result in results.items():
    if result['status'] == 'success':
        findings = result['result'].get('findings', [])
        for finding in findings:
            print(f"[{finding['risk']}] {finding['message']}")
```

### In GUI

Plugins are automatically loaded and executed when scanning with the plugin system enabled.

### In CLI

```bash
python cli_scanner.py -t target.com -p 1-1000 --plugins
```

## Plugin Examples

### Example 1: Port Range Check

```python
class PortRangePlugin(ScanPlugin):
    def execute(self, target, port, service, banner=None):
        findings = []
        
        # Check for high-numbered ports
        if port > 49152:
            findings.append({
                'port': port,
                'risk': 'LOW',
                'message': f'Ephemeral port {port} is open',
                'recommendation': 'Review if this port should be accessible'
            })
        
        return {'findings': findings, 'checked': True}
```

### Example 2: Banner Analysis

```python
class BannerAnalysisPlugin(ScanPlugin):
    def execute(self, target, port, service, banner=None):
        findings = []
        
        if banner:
            # Check for specific keywords
            if 'admin' in banner.lower():
                findings.append({
                    'port': port,
                    'risk': 'MEDIUM',
                    'message': 'Banner contains "admin" keyword',
                    'recommendation': 'Review banner for information disclosure'
                })
        
        return {'findings': findings, 'checked': True}
```

### Example 3: Service-Specific Check

```python
class HTTPSecurityPlugin(ScanPlugin):
    def execute(self, target, port, service, banner=None):
        findings = []
        
        if 'http' in service.lower() and port != 443:
            findings.append({
                'port': port,
                'risk': 'MEDIUM',
                'message': 'HTTP service not using HTTPS',
                'recommendation': 'Enable HTTPS for encrypted communication'
            })
        
        return {'findings': findings, 'checked': True}
```

## Plugin Best Practices

1. **Keep it Simple**: Focus on one specific check per plugin
2. **Error Handling**: Wrap risky operations in try-except blocks
3. **Performance**: Avoid long-running operations
4. **Documentation**: Document what your plugin checks for
5. **Risk Levels**: Use appropriate risk levels (CRITICAL, HIGH, MEDIUM, LOW, INFO)
6. **Recommendations**: Always provide actionable recommendations

## Plugin Lifecycle

1. **Loading**: Plugins are loaded from this directory on startup
2. **Registration**: Plugin manager registers each plugin
3. **Execution**: Plugins execute for each open port found
4. **Results**: Results are collected and displayed

## Troubleshooting

### Plugin Not Loading

- Check file is in `plugins/` directory
- Ensure file ends with `.py`
- Verify class inherits from `ScanPlugin`
- Check for syntax errors

### Plugin Errors

- Check plugin returns correct format
- Verify all required methods are implemented
- Review error messages in console

## Advanced Features

### Plugin Configuration

```python
class ConfigurablePlugin(ScanPlugin):
    def __init__(self):
        super().__init__()
        self.config = {
            'threshold': 100,
            'enabled_checks': ['check1', 'check2']
        }
    
    def execute(self, target, port, service, banner=None):
        # Use self.config in your logic
        pass
```

### Plugin Dependencies

```python
class AdvancedPlugin(ScanPlugin):
    def __init__(self):
        super().__init__()
        try:
            import requests
            self.has_requests = True
        except ImportError:
            self.has_requests = False
    
    def execute(self, target, port, service, banner=None):
        if not self.has_requests:
            return {'findings': [], 'checked': False, 'error': 'requests module required'}
        # Use requests library
        pass
```

## Contributing

To contribute a plugin:

1. Create your plugin in this directory
2. Test thoroughly
3. Document what it checks for
4. Submit for review

## Support

For plugin development help:
- See `plugin_system.py` for base class
- Check built-in plugins for examples
- Read [COMPLETE_FEATURES_GUIDE.md](../COMPLETE_FEATURES_GUIDE.md)

---

**Developed by DGC - Professional Network Security Tools**
