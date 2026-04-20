# Network Scanner

A simple yet powerful Python network scanner for port scanning and device discovery. Built with only Python standard library - no external dependencies required.

## Features

- **Port Scanning**: Scan common ports or custom ranges on any IP address
- **Device Discovery**: Find active devices on your network using ping sweep
- **Multi-threaded**: Fast scanning with configurable thread count
- **Interactive & CLI modes**: Use interactively or with command-line arguments
- **Cross-platform**: Works on Windows, macOS, and Linux

## Requirements

- Python 3.7 or higher
- No external dependencies (uses only standard library)

## Installation

1. Clone this repository:
```bash
git clone https://github.com/YOUR_USERNAME/network-scanner-python.git
cd network-scanner-python
```

2. No installation needed - just run the script!

## Usage

### Interactive Mode

Run without arguments for an interactive prompt:

```bash
python network_scanner.py
```

### Command Line Usage

**Scan common ports on a target IP:**
```bash
python network_scanner.py -i 192.168.1.1
```

**Scan a specific port range:**
```bash
python network_scanner.py -i 192.168.1.1 -p 1-1000
```

**Discover devices on a network:**
```bash
python network_scanner.py -n 192.168.1.0/24
```

**Both port scan and device discovery:**
```bash
python network_scanner.py -i 192.168.1.1 -n 192.168.1.0/24
```

**Adjust thread count for faster/slower scanning:**
```bash
python network_scanner.py -i 192.168.1.1 -t 200
```

## Options

| Option | Description |
|--------|-------------|
| `-i, --ip` | Target IP address for port scanning |
| `-p, --ports` | Port range (e.g., 1-1000) or 'common' for common ports |
| `-n, --network` | Network CIDR for device discovery (e.g., 192.168.1.0/24) |
| `-t, --threads` | Number of threads (default: 100) |
| `-h, --help` | Show help message |

## Common Ports Scanned

- 20/21: FTP
- 22: SSH
- 23: Telnet
- 25: SMTP
- 53: DNS
- 80: HTTP
- 110: POP3
- 143: IMAP
- 443: HTTPS
- 445: SMB
- 3306: MySQL
- 3389: RDP
- 5432: PostgreSQL
- 5900: VNC
- 8080: HTTP Proxy
- 8443: HTTPS Alt

## Legal Disclaimer

This tool is for educational and authorized testing purposes only. Always obtain proper authorization before scanning networks you do not own. Unauthorized scanning may violate laws in your jurisdiction.

## License

MIT License
