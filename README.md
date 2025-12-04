
---

# 📄 **README for — Simple Network Scanner**

```markdown
# 🌐 Simple Network Scanner (Python)

A basic network scanning tool built in Python to detect devices connected to your **local network** and identify open ports which might be potential vulnerabilities.

---

## 🔍 Features

- Scans devices connected to your WiFi / LAN
- Finds:
  - IP address
  - MAC address
  - Host name
- Detects open ports (21, 22, 23, 80, 443, 3389)
- Helps identify **possible vulnerabilities**
- Runs directly from terminal

---

## ⚙ Technologies Used

| Library | Purpose |
|--------|---------|
| `scapy` | ARP scanning (discover devices) |
| `socket` | Port scanning |

Install scapy:

```bash
pip install scapy
