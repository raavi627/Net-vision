# NetVision - Ultimate Nmap Scanner

## Description
NetVision is a powerful, user-friendly graphical interface that wraps around Nmap and Scapy to perform a variety of network scanning tasks. It allows users to scan hosts, detect services, discover OS versions, and even perform stealthy SYN scans using Scapy — all from an elegant and functional GUI.

## Features
- GUI-based Nmap frontend built using PySide6
- Supports multiple scan types: ping, version, OS, aggressive, and port scans
- Integrated Scapy SYN scanning module
- Real-time scan output and progress bar
- Scan history and result saving
- Advanced logs and auto-save features
- Supports NSE scripts

## Technologies
- Python 3.x
- PySide6
- Scapy
- Nmap (CLI tool)
- Subprocess, IPAddress, QThread

## Installation

### Linux Setup

```bash
sudo apt install python3 -y
sudo apt install python3-pip -y
sudo apt install python3.12-venv -y
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
```

Make sure `nmap` is installed and accessible from the command line:

```bash
sudo apt install nmap -y
```

### Windows

Install Python, then use:

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

## Usage

```bash
python netvision_scanner.py
```

> Note: Scapy-based scans might require admin/root privileges.

## License
This project was developed for academic purposes.
