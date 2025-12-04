from scapy.all import ARP, Ether, srp
import socket

def scan_network(ip_range):
    print(f"\nScanning network: {ip_range}\n")
    arp = ARP(pdst=ip_range)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether/arp

    result = srp(packet, timeout=2, verbose=0)[0]

    devices = []

    for sent, received in result:
        try:
            hostname = socket.getfqdn(received.psrc)
        except:
            hostname = "Unknown"

        devices.append({'ip': received.psrc, 'mac': received.hwsrc, 'name': hostname})

    return devices

def check_open_ports(ip):
    print(f"\nChecking open ports on {ip}...\n")
    common_ports = [21, 22, 23, 80, 443, 3389]  # FTP, SSH, Telnet, HTTP, HTTPS, RDP
    open_ports = []
    
    for port in common_ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.5)
        result = sock.connect_ex((ip, port))
        if result == 0:
            open_ports.append(port)
        sock.close()
    return open_ports

def main():
    print("=== NETWORK SCANNER TOOL ===")
    ip_range = input("Enter IP range to scan (example: 192.168.1.1/24): ")
    
    devices = scan_network(ip_range)

    if devices:
        print("\nDiscovered Devices:")
        print("IP Address\t\tMAC Address\t\tDevice Name")
        print("-" * 60)
        for device in devices:
            print(f"{device['ip']}\t{device['mac']}\t{device['name']}")
        
        for device in devices:
            open_ports = check_open_ports(device['ip'])
            if open_ports:
                print(f"\n⚠ ALERT | {device['ip']} has open ports: {open_ports}")
            else:
                print(f"\n {device['ip']} has no common open vulnerabilities.")
    else:
        print("No devices found.")

if __name__ == "__main__":
    main()
