# Host-Based Hybrid Intrusion Prevention System (HIPS)

## 📌 Executive Summary
This project is an autonomous, host-based Intrusion Prevention System (IPS) engineered to defend a Windows environment from live network attacks. Moving beyond passive detection (IDS), this system intercepts traffic at OSI Layer 2, analyzes it using a dual-engine architecture, and dynamically rewrites host firewall rules in real-time to black-hole attackers.

## 🧠 The Architecture: "Split-Brain" Analysis
Standard Machine Learning models often suffer from "Scaler Shock" or data drift during extreme volumetric floods. To solve this, the agent utilizes a Hybrid Detection Engine:

1.  **The AI Engine (LSTM Neural Network):** Hunts for stealthy, low-volume anomalies. It uses a Long Short-Term Memory (LSTM) network to evaluate time-series telemetry (packet counts, average bytes, SYN flags) over 5-second windows to detect slow-rolling port scans.
2.  **The Heuristic Engine (Volumetric Override):** Acts as a hardwired kill-switch. If the incoming packet volume shatters the predefined threshold (e.g., > 100 packets/window), it bypasses the neural network and triggers an immediate block, preventing the AI from saturating.

## ⚙️ Technical Arsenal
* **Packet Interception:** `Scapy` (Direct hardware binding to network interfaces).
* **Machine Learning Core:** `TensorFlow` / `Keras` (LSTM sequential analysis).
* **Data Transformation:** `Scikit-learn` (StandardScaler for geometric feature scaling).
* **OS Integration:** `subprocess` (Kernel-level execution of `netsh` firewall commands).
* **Tactical UI:** `CustomTkinter` (Asynchronous live dashboard).

## 🚀 Standard Operating Procedure (Deployment)
*Note: This system currently targets a closed-loop VirtualBox Host-Only network. To deploy on a physical network, interface GUIDs and target IPs must be recalibrated.*

### 1. Pre-Flight (Target Acquisition)
For testing via Kali Linux, the virtual wire must establish an initial MAC address handshake.
* On Windows: Temporarily disable **Windows Defender Firewall**.
* On Kali: Send a standard ping to populate the ARP cache:
    `ping -c 4 [WINDOWS_IP]`

### 2. Arming the Interceptor
The script requires kernel-level authority to manipulate the host firewall.
* Launch **PowerShell** as **Administrator**.
* Activate the virtual environment.
* Run the agent: `python ips_agent.py`
* Verify the GUI dashboard indicates: `Mode: LIVE HAMMER`

### 3. The Strike & Execution
To trigger the Heuristic Volumetric Override, execute a high-speed blind TCP SYN flood from the attacker machine:
```bash
sudo nmap -sS -p 1-5000 -T5 -n -Pn [WINDOWS_IP]
Expected Result: The system will detect the flood, override the AI, and instantly deploy a dynamic block rule (netsh advfirewall firewall add rule name="IDS_BLOCK_...). The attacker will immediately experience 100% packet loss.

4. Post-Engagement Reset
To restore communication with the isolated attacker IP, execute the following in an Administrator terminal:

PowerShell
netsh advfirewall firewall delete rule name="IDS_BLOCK_[ATTACKER_IP]"
⚠️ Disclaimer
This system is an educational engineering project designed for authorized, isolated testing environments.


***

### The Final Execution
Once you have pasted that into your file and saved it, run your daily Git sequence in PowerShell to lock it in:

```bash
git add README.md
git commit -m "Added professional executive summary and operational manual"
git push
