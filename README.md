# DNS Spoofing Detection Tool 🔒

A security tool that monitors DNS traffic and detects DNS spoofing attacks by verifying IP addresses with trusted DNS servers.

---

## 🤔 How It Works (Simple Explanation)

### What is DNS?
When you type "google.com" in your browser, your computer asks a DNS server "What's the IP address for google.com?" The DNS server replies "It's 142.250.185.46". Then your computer connects to that IP.

### What Does This Tool Do?
Your tool acts like a **security guard** that watches ALL DNS conversations happening on your computer. Here's what happens:

**👀 Monitoring**: The tool listens to ALL DNS traffic (UDP port 53) on your computer

**📡 Who Creates DNS Traffic?**
- Your web browser (Chrome, Edge, Firefox)
- Windows Update checking for updates
- Apps syncing data (OneDrive, Dropbox, Spotify)
- Antivirus software
- Background services
- Any program connecting to the internet

**✅ Verification**: When it sees a DNS response like "facebook.com → 192.168.1.50", it:
- Asks trusted DNS servers (Google, Cloudflare): "What's the REAL IP for facebook.com?"
- Compares the answer
- If they don't match → **ALERT! Possible DNS Spoofing!**

### Why You See Activity Without Browsing?
Even when you're not browsing, your computer is **constantly** making DNS requests in the background:
- Windows checking for updates
- Apps auto-updating
- Cloud services syncing
- Email clients checking mail
- System telemetry
- Background apps

---

## 🌟 Features

- ✅ Real-time DNS traffic monitoring
- ✅ Verifies against trusted DNS servers (Google DNS, Cloudflare)
- ✅ Beautiful color-coded alerts
- ✅ Automatic logging of suspicious activity
- ✅ Session statistics tracking
- ✅ Smart caching to reduce redundant queries

---

## 🔧 Quick Start

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Run as Administrator
**Windows**: Right-click PowerShell → "Run as Administrator"
```bash
python dnsspoofingdetection.py
```

**Linux/Mac**:
```bash
sudo python3 dnsspoofingdetection.py
```

> ⚠️ **Must run as Administrator** - Required for capturing network packets!

---

## 📊 What You'll See

### Normal Monitoring
```
[INFO] Checking: google.com → 142.250.185.46
[INFO] Checking: facebook.com → 157.240.241.35
```

### When Spoofing is Detected
```
======================================================================
[!] ALERT: Possible DNS Spoofing Detected!
======================================================================
⏰ Timestamp:     2026-02-16 14:30:45
🌐 Domain:        banking-site.com
⚠️  Suspicious IP: 192.168.1.100
✓  Trusted IP(s): 203.0.113.45
======================================================================
```

### Statistics (Press Ctrl+C to stop)
```
📊 Packets Analyzed:   1,234
🌐 Unique Domains:     567
⚠️  Alerts Triggered:  3
🚨 Spoofed Domains:    2
```

---

## 📁 Output Files

- **dns_spoofing_alerts.log** - All alerts with timestamps
- **dns_detection_stats.json** - Session statistics

---

## ⚙️ Configuration

Edit these settings in `dnsspoofingdetection.py`:
```python
TRUSTED_DNS = ['8.8.8.8', '1.1.1.1', '8.8.4.4']  # Trusted DNS servers
LOG_FILE = "dns_spoofing_alerts.log"              # Log file location
VERBOSE = True                                     # Show detailed output
```

---

## 🛠️ Troubleshooting

| Problem | Solution |
|---------|----------|
| Permission denied | Run as Administrator/Root |
| Module not found | Run `pip install -r requirements.txt` |
| No packets captured | Check internet connection, try browsing websites |

---

## 📋 Requirements

- Python 3.7+
- Administrator/Root privileges
- Active network connection

---

## ⚠️ Important Notes

- **Legal Use Only**: Use only on networks you own or have permission to monitor
- **Educational Purpose**: This tool is for learning and authorized security testing
- **Privacy**: Monitors ALL DNS traffic on your computer

---

**Made with ❤️ for network security**
