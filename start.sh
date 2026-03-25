#!/bin/bash
# NETWORK PORT SCANNER-DGC
# Developed by DGC

echo "========================================"
echo "NETWORK PORT SCANNER-DGC"
echo "Professional Network Security Tool"
echo "========================================"
echo ""

# Check Python
if ! command -v python3 &> /dev/null; then
    echo "ERROR: Python 3 not found"
    echo "Install Python 3.8+ from python.org"
    exit 1
fi

# Install dependencies if needed
if [ ! -f "cve_detector.py" ]; then
    echo "Installing dependencies..."
    pip3 install -r requirements.txt --quiet
fi

# Launch GUI
echo "Starting GUI..."
echo ""
python3 portscanergui.py

if [ $? -ne 0 ]; then
    echo ""
    echo "ERROR: Failed to start"
    read -p "Press Enter to exit..."
fi
