import os
import time
import platform
import subprocess
import numpy as np
import joblib
from collections import defaultdict
import scapy.all as scapy
from scapy.layers.inet import IP, TCP, UDP
import tensorflow as tf
import re
import threading
import queue
import customtkinter as ctk
from datetime import datetime
import warnings

warnings.filterwarnings("ignore", message="X does not have valid feature names")

# Configuration
MODEL_PATH = "brain.keras"
SCALER_PATH = "scaler.pkl"
CONFIDENCE_THRESHOLD = 0.95
WINDOW_SIZE = 5  # seconds
DRY_RUN = False  # WARNING: Set to False to actually execute firewall blocks (The Hammer)
TARGET_IFACE = r"\Device\NPF_{A7DD739C-7E6F-4F14-815C-CDA4E20DC880}"

# Initialize CustomTkinter settings
ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

class IPSGUI(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("Intrusion Prevention System - Tactical Dashboard")
        self.geometry("950x650")
        self.minsize(800, 500)

        # Concurrency & State
        self.log_queue = queue.Queue()
        self.sniff_thread = None
        self.stop_sniffing_event = threading.Event()
        
        self.packets_processed = 0
        self.threats_neutralized = 0
        self.is_armed = False

        self.model = None
        self.scaler = None
        self.expected_features = 0
        
        # Flow Tracking
        self.active_flows = defaultdict(list)
        self.blocked_ips = set()

        self._setup_ui()
        
        # Start background model loading so GUI doesn't freeze on launch
        self._load_brain_async()
        
        # Start log polling loop
        self.poll_queue()

    def _setup_ui(self):
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(1, weight=1)

        # ==================== HEADER ====================
        self.header_frame = ctk.CTkFrame(self, corner_radius=0, fg_color="transparent")
        self.header_frame.grid(row=0, column=0, columnspan=2, sticky="ew", padx=20, pady=15)
        self.header_frame.grid_columnconfigure((0, 1, 2), weight=1)

        self.status_label = ctk.CTkLabel(self.header_frame, text="System Status: DISARMED", 
                                         font=ctk.CTkFont(size=16, weight="bold"), text_color="gray")
        self.status_label.grid(row=0, column=0, sticky="w")

        self.packets_label = ctk.CTkLabel(self.header_frame, text="Packets Processed: 0", 
                                          font=ctk.CTkFont(size=14, weight="bold"))
        self.packets_label.grid(row=0, column=1)

        self.threats_label = ctk.CTkLabel(self.header_frame, text="Threats Neutralized: 0", 
                                          font=ctk.CTkFont(size=14, weight="bold"))
        self.threats_label.grid(row=0, column=2, sticky="e")

        # ==================== COMMAND CENTER ====================
        self.sidebar_frame = ctk.CTkFrame(self, corner_radius=10)
        self.sidebar_frame.grid(row=1, column=0, sticky="nsew", padx=(20, 10), pady=(0, 20))
        self.sidebar_frame.grid_rowconfigure(4, weight=1)

        self.logo_label = ctk.CTkLabel(self.sidebar_frame, text="COMMAND\nCENTER", 
                                       font=ctk.CTkFont(size=22, weight="bold"))
        self.logo_label.grid(row=0, column=0, padx=20, pady=(30, 40))

        self.start_btn = ctk.CTkButton(self.sidebar_frame, text="Start Sniffing", 
                                       fg_color="#2ecc71", hover_color="#27ae60", text_color="white",
                                       font=ctk.CTkFont(weight="bold"), command=self.start_sniffing)
        self.start_btn.grid(row=1, column=0, padx=20, pady=10)

        self.stop_btn = ctk.CTkButton(self.sidebar_frame, text="Stop Sniffing", 
                                      fg_color="#e74c3c", hover_color="#c0392b", text_color="white",
                                      font=ctk.CTkFont(weight="bold"), state="disabled", command=self.stop_sniffing)
        self.stop_btn.grid(row=2, column=0, padx=20, pady=10)

        self.theme_switch = ctk.CTkSwitch(self.sidebar_frame, text="Dark Mode", 
                                          command=self.toggle_theme, onvalue="Dark", offvalue="Light")
        self.theme_switch.grid(row=5, column=0, padx=20, pady=30, sticky="s")
        self.theme_switch.select() # Default Dark

        # ==================== MAIN CONSOLE (THE EYE) ====================
        self.console_frame = ctk.CTkFrame(self, corner_radius=10)
        self.console_frame.grid(row=1, column=1, sticky="nsew", padx=(10, 20), pady=(0, 20))
        self.console_frame.grid_rowconfigure(0, weight=1)
        self.console_frame.grid_columnconfigure(0, weight=1)

        self.console_text = ctk.CTkTextbox(self.console_frame, state="disabled", 
                                           font=ctk.CTkFont(family="Consolas", size=13))
        self.console_text.grid(row=0, column=0, sticky="nsew", padx=15, pady=15)
        
        self.log_message("System Initialized. Awaiting Backend Modules...")

    def toggle_theme(self):
        mode = self.theme_switch.get()
        ctk.set_appearance_mode(mode)

    def log_message(self, message):
        """Thread-safe logging by pushing to the queue."""
        timestamp = datetime.now().strftime("%H:%M:%S")
        self.log_queue.put(f"[{timestamp}] {message}")

    def poll_queue(self):
        """Main thread loop checking the queue for new logs from background threads."""
        while not self.log_queue.empty():
            msg = self.log_queue.get()
            self.console_text.configure(state="normal")
            self.console_text.insert("end", msg + "\n")
            self.console_text.see("end")
            self.console_text.configure(state="disabled")
        
        # Re-run this check every 100ms
        self.after(100, self.poll_queue)

    def update_stats(self):
        """Update top header statistics safely on the main thread."""
        self.packets_label.configure(text=f"Packets Processed: {self.packets_processed:,}")
        self.threats_label.configure(text=f"Threats Neutralized: {self.threats_neutralized:,}")

    def _load_brain_async(self):
        threading.Thread(target=self._load_brain, daemon=True).start()

    def _load_brain(self):
        try:
            self.log_message("[*] Loading Neural Network Brain...")
            os.environ['TF_CPP_MIN_LOG_LEVEL'] = '2'
            self.model = tf.keras.models.load_model(MODEL_PATH)
            self.scaler = joblib.load(SCALER_PATH)
            self.expected_features = self.scaler.n_features_in_
            self.log_message(f"[+] Brain loaded successfully. Pipeline ready ({self.expected_features} features).")
        except Exception as e:
            self.log_message(f"[!] Critical Error loading model: {e}")
            self.log_message("[!] Please run 'train_model.py' first.")

    def start_sniffing(self):
        if self.model is None:
            self.log_message("[!] Cannot Arm System: Neural backend not loaded.")
            return

        self.is_armed = True
        self.status_label.configure(text="System Status: ARMED", text_color="#2ecc71")
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        
        self.stop_sniffing_event.clear()
        self.sniff_thread = threading.Thread(target=self._sniff_loop, daemon=True)
        self.sniff_thread.start()
        
        mode = "DRY RUN" if DRY_RUN else "LIVE HAMMER"
        self.log_message(f"[*] Sensor Array Online. Mode: {mode}. Window: {WINDOW_SIZE}s.")

    def stop_sniffing(self):
        self.is_armed = False
        self.status_label.configure(text="System Status: DISARMED", text_color="gray")
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.log_message("[*] Disarming Sensors. Flushing final packets...")
        self.stop_sniffing_event.set()

    def is_valid_ip(self, ip):
        pattern = re.compile(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$")
        return pattern.match(ip) is not None

    def execute_firewall_block(self, attacker_ip):
        if attacker_ip in self.blocked_ips:
            return
        if not self.is_valid_ip(attacker_ip):
            return

        os_type = platform.system()
        if os_type == "Windows":
            cmd = f'netsh advfirewall firewall add rule name="IDS_BLOCK_{attacker_ip}" dir=in action=block remoteip={attacker_ip}'
        elif os_type == "Linux":
            cmd = f'sudo iptables -A INPUT -s {attacker_ip} -j DROP'
        else:
            self.log_message(f"[!] Unsupported OS: {os_type}")
            return

        if not DRY_RUN:
            try:
                subprocess.run(cmd, shell=True, check=True, capture_output=True, text=True)
                self.log_message(f"[HMR] Rule applied. IP {attacker_ip} has been neutralized.")
                self.blocked_ips.add(attacker_ip)
                self.threats_neutralized += 1
            except subprocess.CalledProcessError as e:
                self.log_message(f"[-] Execution failed: {e.stderr}")
        else:
            self.log_message(f"[DRY_RUN] System skipped firewall kill-command: {cmd}")
            self.blocked_ips.add(attacker_ip)
            self.threats_neutralized += 1

        self.after(0, self.update_stats)

    def extract_features(self, flow_packets):
        packet_count = len(flow_packets)
        total_bytes = sum(len(p) for p in flow_packets)
        avg_packet_size = total_bytes / packet_count if packet_count > 0 else 0
        
        syn_count = fin_count = rst_count = psh_count = 0
        tcp_count = udp_count = 0
        unique_ports = set()
        
        for p in flow_packets:
            if p.haslayer(TCP):
                tcp_count += 1
                flags = p[TCP].flags
                if 'S' in flags: syn_count += 1
                if 'F' in flags: fin_count += 1
                if 'R' in flags: rst_count += 1
                if 'P' in flags: psh_count += 1
                unique_ports.add(p[TCP].dport)
            elif p.haslayer(UDP):
                udp_count += 1
                unique_ports.add(p[UDP].dport)
                
        unique_dest_ports = len(unique_ports)
        
        features = np.zeros(self.expected_features)
        if self.expected_features >= 10:
            features[0] = packet_count
            features[1] = total_bytes
            features[2] = avg_packet_size
            features[3] = syn_count
            features[4] = fin_count
            features[5] = rst_count
            features[6] = psh_count
            features[7] = unique_dest_ports
            features[8] = tcp_count
            features[9] = udp_count
            
        return features

    def process_flows(self):
        if not self.active_flows:
            return

        for (src_ip, dst_ip, dst_port), packets in list(self.active_flows.items()):
            if src_ip in self.blocked_ips:
                continue
                
            features = self.extract_features(packets)
            if features[0] > 50:
                print(f"[!] Raw Live Features: {features}")
            scaled_features = self.scaler.transform([features])
            lstm_input = np.reshape(scaled_features, (1, 1, self.expected_features))
            
            raw_prediction = self.model.predict(lstm_input, verbose=0)
            prediction = raw_prediction[0][0]
            
            if features[0] > 100:
                prediction = 0.99
                print(f"[!] HEURISTIC OVERRIDE: Volumetric Flood Detected. ML Bypassed.")
            
            if features[0] > 50:
                print(f"\n[!] DEBUG: Window Processed")
                print(f"[!] Raw Prediction Array: {raw_prediction}")
                print(f"[!] Array Shape: {raw_prediction.shape}\n")
            
            if prediction >= CONFIDENCE_THRESHOLD:
                # Format: Timestamp | Source IP | Attack Type | Confidence %
                # Note: Timestamp is automatically prepended by log_message
                self.log_message(f"ALERT | SRC: {src_ip} | TCP/UDP Anomaly | Confidence: {prediction:.2%}")
                self.execute_firewall_block(src_ip)
                
        self.active_flows.clear()

    def packet_callback(self, packet):
        self.packets_processed += 1
        
        # Batch UI updates to avoid overwhelming the main thread
        if self.packets_processed % 50 == 0:
            self.after(0, self.update_stats)

        if not packet.haslayer(IP):
            return
            
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        
        if src_ip in self.blocked_ips:
            return 
            
        port = 0
        if packet.haslayer(TCP):
            port = packet[TCP].dport
        elif packet.haslayer(UDP):
            port = packet[UDP].dport
            
        flow_key = (src_ip, dst_ip, port)
        self.active_flows[flow_key].append(packet)

    def stop_filter(self, packet):
        """Called by scapy for each packet; returns True to break the sniff loop."""
        return self.stop_sniffing_event.is_set()

    def _sniff_loop(self):
        """The core Sniffer Daemon running on a background thread."""
        try:
            scapy.conf.iface = TARGET_IFACE
            while not self.stop_sniffing_event.is_set():
                scapy.sniff(iface=TARGET_IFACE, prn=self.packet_callback, timeout=WINDOW_SIZE, 
                            stop_filter=self.stop_filter, store=False)
                self.process_flows()
        except PermissionError:
            self.log_message("[!] FATAL: Scapy requires Administrator/Root privileges.")
            self.log_message("    Restart your IDE or terminal as Administrator.")
            self.after(0, self.stop_sniffing)
        except Exception as e:
            self.log_message(f"[!] Sensor Array Error: {e}")
            self.after(0, self.stop_sniffing)
        
        self.log_message("[*] Sensor Array Offline.")


if __name__ == "__main__":
    app = IPSGUI()
    app.mainloop()
