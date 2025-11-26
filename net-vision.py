import subprocess
import ipaddress
import re
import sys
import socket
from threading import Thread

from PySide6.QtWidgets import (
    QApplication,
    QMainWindow,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
    QTextEdit,
    QComboBox,
    QLineEdit,
    QMessageBox,
    QHBoxLayout,
    QProgressBar,
    QListWidget,
    QTabWidget,
    QFileDialog,
    QMenuBar,
    QMenu,
    QStatusBar,
    QSplitter,
    QDockWidget,
    QGroupBox,
    QFormLayout,
    QCheckBox,
)
from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QIcon, QAction

# Import scapy; note that scapy might require root privileges.
from scapy.all import IP, TCP, sr1, conf

# ----------------------------
# Worker using Nmap (existing code)
# ----------------------------
class ScanWorker(QThread):
    result_signal = Signal(str)
    progress_signal = Signal(int)

    def __init__(self, command):
        super().__init__()
        self.command = command

    def run(self):
        try:
            process = subprocess.Popen(
                self.command,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            # Iterate over output lines from nmap
            for i, line in enumerate(iter(process.stdout.readline, "")):
                if line:
                    self.result_signal.emit(line.strip())
                    self.progress_signal.emit(i % 100)  # Simulated progress
            process.wait()
            self.progress_signal.emit(100)  # Scan complete
        except subprocess.CalledProcessError as e:
            self.result_signal.emit(f"Error during scan: {e.output}")
        except Exception as e:
            self.result_signal.emit(f"Unexpected error: {e}")

# ----------------------------
# Worker using Scapy for TCP SYN scanning
# ----------------------------
class ScapyScanWorker(QThread):
    result_signal = Signal(str)
    progress_signal = Signal(int)

    def __init__(self, target, ports):
        super().__init__()
        self.target = target
        self.ports = ports

    def run(self):
        total = len(self.ports)
        for i, port in enumerate(self.ports):
            # Create a TCP SYN packet
            pkt = IP(dst=self.target) / TCP(dport=port, flags="S")
            try:
                # sr1 sends packet and receives 1 response; timeout=1 sec.
                resp = sr1(pkt, timeout=1, verbose=0)
            except Exception as e:
                self.result_signal.emit(f"Error scanning port {port}: {e}")
                continue

            if resp is not None and resp.haslayer(TCP):
                tcp_layer = resp.getlayer(TCP)
                # Check if SYN-ACK is returned (0x12) meaning the port is open.
                if tcp_layer.flags == 0x12:
                    self.result_signal.emit(f"Port {port} is open")
                    # Optionally, send a RST packet to close the connection politely.
                    rst_pkt = IP(dst=self.target) / TCP(dport=port, flags="R")
                    sr1(rst_pkt, timeout=1, verbose=0)
                else:
                    self.result_signal.emit(f"Port {port} is closed or filtered")
            else:
                self.result_signal.emit(f"Port {port} is closed or filtered")
            progress = int(((i + 1) / total) * 100)
            self.progress_signal.emit(progress)
        self.progress_signal.emit(100)

# ----------------------------
# Main Application Window
# ----------------------------
class EnhancedNmapScanner(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("NetVision - Ultimate Nmap Scanner ")
        self.setGeometry(100, 100, 1300, 900)
        self.setStyleSheet(
            "background-color: #1e1e1e; color: #ffffff; font-family: Arial;"
        )
        self.init_ui()
        self.create_menu()
        self.create_advanced_dock()

    def init_ui(self):
        # Main vertical layout
        main_layout = QVBoxLayout()

        # Title Label
        title_label = QLabel("NetVision - Ultimate Nmap Scanner", self)
        title_label.setAlignment(Qt.AlignCenter)
        title_label.setStyleSheet(
            "font-size: 28px; font-weight: bold; color: cyan; margin: 20px 0;"
        )
        title_label.setToolTip("Welcome to NetVision")
        main_layout.addWidget(title_label)

        # Upper Controls: Form layout for scan options
        options_group = QGroupBox("Scan Configuration")
        options_group.setStyleSheet(
            "QGroupBox { border: 1px solid #007ACC; margin: 10px; padding: 10px; }"
        )
        form_layout = QFormLayout()

        # Target Input
        self.target_input = QLineEdit(self)
        self.target_input.setPlaceholderText("Enter target IP address or domain 🌐")
        self.target_input.setStyleSheet("padding: 8px; font-size: 16px;")
        self.target_input.setToolTip("Enter a valid IP address or domain name")
        form_layout.addRow("Target:", self.target_input)

        # Port Input (Visible only for scans that require port input)
        self.port_input = QLineEdit(self)
        self.port_input.setPlaceholderText(
            "80,443,22 (or leave blank for default ports)"
        )
        self.port_input.setStyleSheet("padding: 8px; font-size: 16px;")
        self.port_input.setToolTip(
            "Enter ports as numbers separated by commas (e.g., 80,443,22). For Scapy scans, leave blank for default ports."
        )
        # Initially hide port input if not needed
        self.port_input.setVisible(False)
        form_layout.addRow("Ports (if required):", self.port_input)

        # Scan Type Selection
        self.scan_type = QComboBox(self)
        self.scan_type.setStyleSheet("padding: 8px; font-size: 16px;")
        self.scan_type.addItems(
            [
                "Basic Host Discovery",
                "Multiple Targets Scan",
                "Range of IPs Scan",
                "Subnet Scan",
                "Ping Scan (Live Hosts)",
                "Service and Version Detection",
                "Operating System Detection",
                "Aggressive Scan",
                "Specific Ports Scan",
                "Scan All Ports",
                "Stealth Scan (SYN Scan)",
                "No DNS Resolution",
                "Scapy TCP SYN Scan",  # New option using Scapy
            ]
        )
        self.scan_type.setToolTip("Select the type of scan you wish to perform")
        self.scan_type.currentIndexChanged.connect(self.toggle_port_input)
        form_layout.addRow("Scan Type:", self.scan_type)

        # NSE Script Selection
        self.nse_script = QComboBox(self)
        self.nse_script.setStyleSheet("padding: 8px; font-size: 16px;")
        self.nse_script.addItems(
            [
                "None (Default)",
                "http-enum",
                "smb-os-discovery",
                "vulners",
                "ftp-anon",
                "dns-brute",
                "http-sql-injection",
                "ssh-brute",
                "telnet-auth-bypass",
                "mysql-enum",
                "ssl-cert",
            ]
        ) 
        self.nse_script.setToolTip("Select an NSE script to enhance your scan")
        form_layout.addRow("NSE Script:", self.nse_script)

        options_group.setLayout(form_layout)
        main_layout.addWidget(options_group)

        # Horizontal Layout for Action Buttons
        button_layout = QHBoxLayout()
        scan_button = QPushButton("Start Scan 🔍", self)
        scan_button.setStyleSheet(
            """
            QPushButton {
                padding: 10px;
                font-size: 18px;
                background-color: #007ACC;
                color: white;
                border-radius: 5px;
            }
            QPushButton:hover {
                background-color: #005f99;
            }
            """
        )
        scan_button.setToolTip("Click to start the scan")
        scan_button.clicked.connect(self.start_scan)
        button_layout.addWidget(scan_button)

        export_button = QPushButton("Save Results 💾", self)
        export_button.setStyleSheet(
            """
            QPushButton {
                padding: 10px;
                font-size: 18px;
                background-color: #28A745;
                color: white;
                border-radius: 5px;
            }
            QPushButton:hover {
                background-color: #1e7e34;
            }
            """
        )
        export_button.setToolTip("Click to save the scan results to a file")
        export_button.clicked.connect(self.save_results)
        button_layout.addWidget(export_button)

        main_layout.addLayout(button_layout)

        # Progress Bar
        self.progress_bar = QProgressBar(self)
        self.progress_bar.setStyleSheet(
            "background-color: #333; color: white; border-radius: 5px;"
        )
        self.progress_bar.setToolTip("Scan progress")
        main_layout.addWidget(self.progress_bar)

        # Splitter to manage resizable areas for results & history
        splitter = QSplitter(Qt.Horizontal)

        # Tabbed Interface for Results and History
        self.tab_widget = QTabWidget(self)
        self.tab_widget.setStyleSheet(
            "background-color: #2b2b2b; color: #ffffff; font-size: 14px;"
        )
        self.tab_widget.setToolTip("View your scan results and history")

        # Scan Results Tab
        self.result_display = QTextEdit(self)
        self.result_display.setReadOnly(True)
        self.result_display.setStyleSheet(
            "background-color: #2b2b2b; color: #00FF00; padding: 10px; font-size: 14px;"
        )
        self.result_display.setToolTip("Displays the output of your scan")
        self.tab_widget.addTab(self.result_display, "Scan Results")

        # Scan History Tab
        self.scan_history = QListWidget(self)
        self.scan_history.setStyleSheet(
            "background-color: #2b2b2b; color: #FFD700; padding: 10px; font-size: 14px;"
        )
        self.scan_history.setToolTip("Displays the history of your scans")
        self.tab_widget.addTab(self.scan_history, "Scan History")

        splitter.addWidget(self.tab_widget)
        splitter.setStretchFactor(0, 3)
        main_layout.addWidget(splitter)

        # Set central widget
        container = QWidget()
        container.setLayout(main_layout)
        self.setCentralWidget(container)

        # Status Bar for Feedback
        self.status_bar = QStatusBar(self)
        self.status_bar.setStyleSheet("background-color: #333; color: #ffffff;")
        self.setStatusBar(self.status_bar)
        self.status_bar.showMessage("Ready")

    def create_menu(self):
        menu_bar = QMenuBar(self)
        menu_bar.setStyleSheet(
            "background-color: #2b2b2b; color: white; font-size: 14px;"
        )
        self.setMenuBar(menu_bar)

        # File Menu
        file_menu = QMenu("File", self)
        file_menu.setToolTip("File operations")
        menu_bar.addMenu(file_menu)

        save_action = QAction("Save Results", self)
        save_action.setIcon(QIcon.fromTheme("document-save"))
        save_action.triggered.connect(self.save_results)
        file_menu.addAction(save_action)

        exit_action = QAction("Exit", self)
        exit_action.setIcon(QIcon.fromTheme("application-exit"))
        exit_action.triggered.connect(self.close)
        file_menu.addAction(exit_action)

        # Help Menu
        help_menu = QMenu("Help", self)
        help_menu.setToolTip("Get help or about information")
        menu_bar.addMenu(help_menu)

        about_action = QAction("About", self)
        about_action.setIcon(QIcon.fromTheme("help-about"))
        about_action.triggered.connect(self.show_about)
        help_menu.addAction(about_action)

    def create_advanced_dock(self):
        # Create a dock widget for advanced options and logs.
        self.advanced_dock = QDockWidget("Advanced Options & Log", self)
        self.advanced_dock.setAllowedAreas(Qt.LeftDockWidgetArea | Qt.RightDockWidgetArea)
        self.advanced_dock.setStyleSheet("background-color: #2b2b2b; color: #ffffff;")
        dock_container = QWidget()
        dock_layout = QVBoxLayout()

        # Advanced options group
        adv_group = QGroupBox("Advanced Settings")
        adv_group.setStyleSheet(
            "QGroupBox { border: 1px solid #28A745; margin: 5px; padding: 5px; }"
        )
        adv_layout = QFormLayout()

        self.auto_save_checkbox = QCheckBox("Auto-save scan results")
        self.auto_save_checkbox.setStyleSheet("font-size: 14px;")
        self.auto_save_checkbox.setToolTip("Automatically save results after scan completion")
        adv_layout.addRow("Auto-save:", self.auto_save_checkbox)

        self.detailed_log_checkbox = QCheckBox("Detailed log output")
        self.detailed_log_checkbox.setStyleSheet("font-size: 14px;")
        self.detailed_log_checkbox.setToolTip("Display detailed log information during scans")
        adv_layout.addRow("Detailed Logs:", self.detailed_log_checkbox)

        adv_group.setLayout(adv_layout)
        dock_layout.addWidget(adv_group)

        # Advanced log display
        self.advanced_log = QTextEdit(self)
        self.advanced_log.setReadOnly(True)
        self.advanced_log.setStyleSheet(
            "background-color: #1e1e1e; color: #FFA500; font-size: 12px;"
        )
        self.advanced_log.setToolTip("Advanced real-time logging output")
        dock_layout.addWidget(self.advanced_log)

        dock_container.setLayout(dock_layout)
        self.advanced_dock.setWidget(dock_container)
        self.addDockWidget(Qt.RightDockWidgetArea, self.advanced_dock)

    def show_about(self):
        QMessageBox.information(
            self,
            "About",
            "NetVision - Ultimate Nmap Scanner\n\n"
            "An advanced network scanning tool.",
        )

    def toggle_port_input(self):
        # Show port input for scans that require ports. For Scapy scans, we allow optional ports.
        option = self.scan_type.currentText()
        if option in ["Specific Ports Scan", "Scapy TCP SYN Scan"]:
            self.port_input.setVisible(True)
        else:
            self.port_input.setVisible(False)

    def start_scan(self):
        target = self.target_input.text().strip()
        if not self.validate_target(target):
            self.show_message("Invalid target. Please enter a valid IP address or domain.")
            return

        scan_option = self.scan_type.currentText()
        nse_script = self.nse_script.currentText()

        # If Scapy TCP SYN Scan is selected, use the ScapyScanWorker.
        if scan_option == "Scapy TCP SYN Scan":
            # Use provided ports if given; otherwise use a default common ports list.
            ports_input = self.port_input.text().strip()
            if ports_input:
                ports_strs = ports_input.split(",")
                try:
                    ports = [int(p.strip()) for p in ports_strs if p.strip().isdigit()]
                except ValueError:
                    self.show_message("Invalid ports provided for Scapy scan.")
                    return
            else:
                # Default list of common ports.
                ports = [22, 23, 25, 53, 80, 110, 139, 443, 445, 3389]
            self.scan_history.addItem(f"Target: {target} | Option: {scan_option} | Ports: {ports}")
            self.status_bar.showMessage("Scapy scan started...")
            self.advanced_log.append("Scapy scan initiated...")
            self.scapy_worker = ScapyScanWorker(target, ports)
            self.scapy_worker.result_signal.connect(self.handle_scan_output)
            self.scapy_worker.progress_signal.connect(self.progress_bar.setValue)
            self.scapy_worker.start()
        else:
            # Build nmap command for other scan types.
            scan_command = ["nmap"]
            if scan_option == "Ping Scan (Live Hosts)":
                scan_command.append("-sn")
            elif scan_option == "Service and Version Detection":
                scan_command.append("-sV")
            elif scan_option == "Operating System Detection":
                scan_command.append("-O")
            elif scan_option == "Aggressive Scan":
                scan_command.append("-A")
            elif scan_option == "Specific Ports Scan":
                ports = self.port_input.text().strip()
                if not ports or not self.validate_ports(ports):
                    self.show_message("Enter valid comma-separated ports (1-65535) for a specific scan.")
                    return
                scan_command.extend(["-p", ports])
            elif scan_option == "Scan All Ports":
                scan_command.append("-p-")
            elif scan_option == "Stealth Scan (SYN Scan)":
                scan_command.append("-sS")
            elif scan_option == "No DNS Resolution":
                scan_command.append("-n")
            # Add NSE script if selected.
            if nse_script != "None (Default)":
                scan_command.extend(["--script", nse_script])
            scan_command.append(target)
            self.scan_history.addItem(f"Target: {target} | Option: {scan_option}")
            self.status_bar.showMessage("Scan started...")
            self.advanced_log.append("Scan command: " + " ".join(scan_command))
            self.execute_scan(scan_command)

    def validate_target(self, target):
        try:
            ipaddress.ip_address(target)
            return True
        except ValueError:
            # Simple regex check for domain names
            if re.match(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", target):
                return True
        return False

    def validate_ports(self, ports_str):
        ports = ports_str.split(",")
        for port in ports:
            port = port.strip()
            if not port.isdigit() or not (1 <= int(port) <= 65535):
                return False
        return True

    def execute_scan(self, command):
        self.result_display.clear()
        self.advanced_log.append("Executing scan...")
        self.scan_worker = ScanWorker(command)
        self.scan_worker.result_signal.connect(self.handle_scan_output)
        self.scan_worker.progress_signal.connect(self.progress_bar.setValue)
        self.scan_worker.start()

    def handle_scan_output(self, line):
        self.result_display.append(line)
        self.advanced_log.append(line)
        self.status_bar.showMessage("Scan in progress...")

    def save_results(self):
        if self.result_display.toPlainText().strip() == "":
            self.show_message("No results to save!")
            return
        file_path, _ = QFileDialog.getSaveFileName(
            self, "Save Scan Results", "", "Text Files (*.txt);;All Files (*)"
        )
        if file_path:
            try:
                with open(file_path, "w", encoding="utf-8") as file:
                    file.write(self.result_display.toPlainText())
                QMessageBox.information(self, "Success", "Results saved successfully!")
                self.status_bar.showMessage("Results saved.", 5000)
            except Exception as e:
                self.show_message(f"Failed to save results: {e}")

    def show_message(self, message):
        QMessageBox.warning(self, "Input Error", message)
        self.status_bar.showMessage("Error: " + message, 5000)

# ----------------------------
# Main entry point
# ----------------------------
if __name__ == "__main__":
    app = QApplication(sys.argv)
    scanner = EnhancedNmapScanner()
    scanner.show()
    sys.exit(app.exec())
