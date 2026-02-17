# Quick Start Guide - DNS Spoofing Detection Tool

## 🚀 Getting Started in 3 Steps

### Step 1: Install Dependencies
Open PowerShell as Administrator and run:
```powershell
pip install -r requirements.txt
```

### Step 2: Run the Tool
```powershell
python dnsspoofingdetection.py
```

### Step 3: Monitor DNS Traffic
The tool will now monitor all DNS traffic. You'll see:
- Real-time DNS queries being checked
- Alerts if spoofing is detected
- Statistics when you stop (Ctrl+C)

## 📖 What You'll See

### Normal Operation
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

## 💡 Tips

1. **Run as Administrator**: This tool requires admin privileges to capture network packets
2. **Generate Traffic**: Browse websites to see DNS queries being monitored
3. **Check Logs**: All alerts are saved to `dns_spoofing_alerts.log`
4. **View Statistics**: Press Ctrl+C to see session statistics

## ⚠️ Common Issues

**Issue**: "Permission denied"
**Fix**: Run PowerShell as Administrator

**Issue**: "Module not found"
**Fix**: Install dependencies: `pip install scapy dnspython colorama`

**Issue**: "No packets captured"
**Fix**: Make sure you're browsing websites to generate DNS traffic

## 🎯 Testing the Tool

To see the tool in action:
1. Start the tool
2. Open a web browser
3. Visit various websites
4. Watch the tool check each DNS query
5. Press Ctrl+C to view statistics

## 📊 Understanding Output Files

- **dns_spoofing_alerts.log**: Complete log of all events with timestamps
- **dns_detection_stats.json**: JSON file with session statistics
- Both files are created in the same directory as the script

## 🔧 Customization

Edit the `main()` function in `dnsspoofingdetection.py` to change:
- Trusted DNS servers
- Log file location
- Verbosity level

---
*For detailed documentation, see README.md*
