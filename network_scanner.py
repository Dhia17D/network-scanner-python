#!/usr/bin/env python3
"""
Network Scanner - Scans for open ports and discovers devices on a network.
"""

import socket
import subprocess
import platform
import concurrent.futures
import ipaddress
from typing import List, Tuple, Dict
import argparse
import sys


def ping_host(ip: str, timeout: int = 1) -> bool:
    """Ping a host to check if it's alive."""
    system = platform.system().lower()
    if system == "windows":
        cmd = ["ping", "-n", "1", "-w", str(timeout * 1000), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(timeout), ip]
    
    try:
        result = subprocess.run(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout + 1
        )
        return result.returncode == 0
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return False


def scan_port(ip: str, port: int, timeout: float = 0.5) -> Tuple[int, bool]:
    """Scan a single port on a given IP."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            return port, result == 0
    except socket.error:
        return port, False


def get_common_ports() -> List[int]:
    """Return list of commonly scanned ports."""
    return [
        20, 21,    # FTP
        22,        # SSH
        23,        # Telnet
        25,        # SMTP
        53,        # DNS
        80,        # HTTP
        110,       # POP3
        143,       # IMAP
        443,       # HTTPS
        445,       # SMB
        3306,      # MySQL
        3389,      # RDP
        5432,      # PostgreSQL
        5900,      # VNC
        8080,      # HTTP Proxy/Alt HTTP
        8443,      # HTTPS Alt
    ]


def scan_ports(ip: str, ports: List[int] = None, max_workers: int = 100) -> List[int]:
    """Scan multiple ports on a target IP using threading."""
    if ports is None:
        ports = get_common_ports()
    
    open_ports = []
    
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_port = {
            executor.submit(scan_port, ip, port): port 
            for port in ports
        }
        
        for future in concurrent.futures.as_completed(future_to_port):
            port, is_open = future.result()
            if is_open:
                open_ports.append(port)
                print(f"  [OPEN] Port {port}")
    
    return sorted(open_ports)


def scan_port_range(ip: str, start_port: int, end_port: int, max_workers: int = 100) -> List[int]:
    """Scan a range of ports on a target IP."""
    ports = list(range(start_port, end_port + 1))
    return scan_ports(ip, ports, max_workers)


def get_network_devices(network_cidr: str, max_workers: int = 50) -> List[Dict]:
    """Discover active devices on a network using ping sweep."""
    try:
        network = ipaddress.ip_network(network_cidr, strict=False)
    except ValueError as e:
        print(f"Error: Invalid network CIDR - {e}")
        return []
    
    hosts = list(network.hosts())
    active_devices = []
    
    print(f"\n[*] Scanning {len(hosts)} hosts in {network_cidr}...")
    
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_ip = {
            executor.submit(ping_host, str(ip)): str(ip) 
            for ip in hosts
        }
        
        for future in concurrent.futures.as_completed(future_to_ip):
            ip = future_to_ip[future]
            try:
                if future.result():
                    device = {"ip": ip, "status": "Active"}
                    active_devices.append(device)
                    print(f"  [ACTIVE] {ip}")
            except Exception:
                pass
    
    return active_devices


def get_service_name(port: int) -> str:
    """Get common service name for a port."""
    services = {
        20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet",
        25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
        143: "IMAP", 443: "HTTPS", 445: "SMB", 3306: "MySQL",
        3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
        8080: "HTTP-Proxy", 8443: "HTTPS-Alt"
    }
    return services.get(port, "Unknown")


def print_results(ip: str, open_ports: List[int], devices: List[Dict] = None):
    """Print scan results in a formatted way."""
    print("\n" + "=" * 50)
    print("SCAN RESULTS")
    print("=" * 50)
    
    if devices is not None:
        print(f"\n[+] Network: Device Discovery")
        print(f"    Found {len(devices)} active devices")
        for device in devices:
            print(f"    - {device['ip']} ({device['status']})")
    
    print(f"\n[+] Target: {ip}")
    if open_ports:
        print(f"    Open Ports: {len(open_ports)} found")
        print("    " + "-" * 30)
        for port in open_ports:
            service = get_service_name(port)
            print(f"    Port {port:<5} | {service}")
    else:
        print("    No open ports found")
    
    print("=" * 50)


def main():
    parser = argparse.ArgumentParser(
        description="Network Scanner - Port and Device Discovery",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s -i 192.168.1.1          Scan common ports on single IP
  %(prog)s -i 192.168.1.1 -p 1-1000  Scan port range
  %(prog)s -n 192.168.1.0/24     Discover devices on network
  %(prog)s -i 192.168.1.1 -n 192.168.1.0/24  Both operations
        """
    )
    
    parser.add_argument(
        "-i", "--ip",
        help="Target IP address to scan for open ports"
    )
    parser.add_argument(
        "-p", "--ports",
        help="Port range to scan (e.g., 1-1000) or 'common' for common ports (default)"
    )
    parser.add_argument(
        "-n", "--network",
        help="Network CIDR to scan for devices (e.g., 192.168.1.0/24)"
    )
    parser.add_argument(
        "-t", "--threads",
        type=int,
        default=100,
        help="Number of threads to use (default: 100)"
    )
    
    args = parser.parse_args()
    
    # Interactive mode if no arguments provided
    if len(sys.argv) == 1:
        print("=" * 50)
        print("       NETWORK SCANNER")
        print("=" * 50)
        print()
        
        print("Select operation:")
        print("1. Scan ports on a specific IP")
        print("2. Discover devices on a network")
        print("3. Both (port scan + device discovery)")
        
        choice = input("\nEnter your choice (1-3): ").strip()
        
        devices = None
        
        if choice in ["2", "3"]:
            network = input("Enter network CIDR (e.g., 192.168.1.0/24): ").strip()
            devices = get_network_devices(network, args.threads)
        
        if choice in ["1", "3"]:
            if choice == "1":
                ip = input("Enter target IP: ").strip()
            else:
                ip = input("Enter target IP for port scan: ").strip()
            
            port_choice = input("Scan common ports only? (y/n, default: y): ").strip().lower()
            
            if port_choice == "n":
                range_input = input("Enter port range (e.g., 1-1000): ").strip()
                try:
                    start, end = map(int, range_input.split("-"))
                    open_ports = scan_port_range(ip, start, end, args.threads)
                except ValueError:
                    print("Invalid range. Scanning common ports instead.")
                    open_ports = scan_ports(ip, max_workers=args.threads)
            else:
                open_ports = scan_ports(ip, max_workers=args.threads)
            
            print_results(ip, open_ports, devices)
        elif choice == "2":
            print(f"\n[+] Found {len(devices)} active devices")
            for device in devices:
                print(f"    - {device['ip']}")
        else:
            print("Invalid choice.")
            return
    else:
        # Command line mode
        devices = None
        
        if args.network:
            devices = get_network_devices(args.network, args.threads)
        
        if args.ip:
            print(f"\n[*] Scanning ports on {args.ip}...")
            
            if args.ports and args.ports != "common":
                try:
                    start, end = map(int, args.ports.split("-"))
                    open_ports = scan_port_range(args.ip, start, end, args.threads)
                except ValueError:
                    print("Invalid port range format. Use: start-end (e.g., 1-1000)")
                    return
            else:
                open_ports = scan_ports(args.ip, max_workers=args.threads)
            
            print_results(args.ip, open_ports, devices)
        elif args.network:
            print(f"\n[+] Found {len(devices)} active devices")
            for device in devices:
                print(f"    - {device['ip']}")
        else:
            parser.print_help()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n[!] Scan interrupted by user.")
        sys.exit(0)
