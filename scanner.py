from scapy.all import *
def scan_port(target, port):
    packet = IP(dst=target)/TCP(dport=port, flags="S")
    response = sr1(packet, timeout=1, verbose=0)

    if response:
        if response.haslayer(TCP):
            if response[TCP].flags == 0x12:
                print(f"Port {port} is OPEN")
                send(IP(dst=target)/TCP(dport=port, flags="R"), verbose=0)
        elif response.haslayer(ICMP):
            print(f"Port {port} is FILTERED")

def port_scan(target):
    print(f"Scanning {target}...")
    for port in range(1, 1025):
        scan_port(target, port)

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python3 scanner.py <IP>")
        sys.exit(1)

    target = sys.argv[1]
    port_scan(target)