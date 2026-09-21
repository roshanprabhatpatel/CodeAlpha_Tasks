# CodeAlpha Basic Network Sniffer 

A basic network packet sniffer developed in Python using Scapy. The project captures network packets from the active network interface and displays useful packet information such as MAC addresses, IP addresses, protocols, ports, DNS information, TCP flags, packet length, and available raw payload data.

## Project Objective

The objective of this project is to understand how network packets can be captured and analyzed programmatically.

The sniffer demonstrates:

- Packet capture using Scapy
- Network interface selection
- Ethernet frame information
- IPv4 and IPv6 packet information
- TCP, UDP, and ICMP protocol identification
- Source and destination ports
- DNS query and answer analysis
- DNS record type identification
- Raw payload inspection when available
- Human-readable packet summaries

## Technologies Used

- Python 3
- Scapy
- Npcap
- Windows 11

## Requirements

Before running the project, install:

1. Python 3
2. Scapy
3. Npcap

The program uses Scapy for packet capture and analysis. Npcap provides packet-capture support on Windows.

## Installation

### 1. Check Python

Open PowerShell or Command Prompt:

```powershell
python --version
```

Confirm that Python is installed.

### 2. Install Scapy

Run:

```powershell
pip install scapy
```

### 3. Install Npcap

Install Npcap on Windows with packet-capture support enabled.

## Project Structure

```text
CodeAlpha_BasicNetworkSniffer/
│
├── network_sniffer.py
├── README.md
└── screenshots/
    ├── screenshot1.png
    ├── screenshot2.png
    └── screenshot3.png
```

## How to Run

Open PowerShell inside the project directory:

```powershell
cd CodeAlpha_BasicNetworkSniffer
```

Run the program:

```powershell
python network_sniffer.py
```

The program automatically attempts to select the interface used by the default Internet route.

It then captures 10 packets and analyzes them.

While packets are being captured, opening or refreshing a website can generate network traffic for testing.

## How the Program Works

The basic workflow is:

```text
Network Traffic
       ↓
     Npcap
       ↓
     Scapy
       ↓
Packet Capture
       ↓
Packet Analysis
       ↓
Readable Terminal Output
```

For every captured packet, the program checks which protocol and layers are present and displays relevant information.

## Information Displayed

### Ethernet

When an Ethernet layer is available:

- Source MAC address
- Destination MAC address

### IPv4

When an IPv4 layer is available:

- Source IP
- Destination IP
- TTL

### IPv6

When an IPv6 layer is available:

- Source IPv6
- Destination IPv6
- Hop Limit

### TCP

For TCP packets:

- Source port
- Destination port
- TCP flags

### UDP

For UDP packets:

- Source port
- Destination port

### ICMP

For ICMP packets:

- ICMP type
- ICMP code

### DNS

For DNS packets:

- Query or Answer
- Queried domain
- Query type
- DNS answer records

The program converts common DNS query type numbers into readable names:

| Type | Meaning |
|---|---|
| A | IPv4 address |
| AAAA | IPv6 address |
| CNAME | Canonical name |
| MX | Mail exchange |
| TXT | Text record |
| SRV | Service record |
| HTTPS | HTTPS service information |
| SVCB | Service binding |

### Raw Payload

If a `Raw` layer is available, the program displays its raw payload.

Some packets may show:

```text
Raw Payload : Not available
```

This is normal because not every packet contains a Scapy `Raw` layer.

Also, HTTPS/TLS traffic can contain encrypted binary data. The sniffer captures the packet but does not decrypt encrypted application traffic.

## Example Output

```text
======================================================================
             CODEALPHA BASIC NETWORK SNIFFER
======================================================================

Selected Interface:
[automatically selected interface]

Capturing 10 packets...

======================================================================
PACKET 1
======================================================================
Packet Length    : 75 bytes

[ IPv4 / IPv6 ]
Source IP        : ...
Destination IP   : ...

[ Protocol ]
Protocol         : TCP

[ TCP ]
Source Port      : 52702
Destination Port : 443
Flags            : PA

[ Payload ]
Raw Payload      : ...

[ Summary ]
Ether / IPv6 / TCP ... / Raw
```

A DNS packet can contain information similar to:

```text
[ Protocol ]
Protocol         : UDP

[ UDP ]
Source Port      : 62896
Destination Port : 53

[ DNS ]
DNS Packet       : Yes
DNS Type         : Query
DNS Query        : www.youtube.com.
Query Type       : AAAA (IPv6)

[ Payload ]
Raw Payload      : Not available
```

## Testing Performed

The program was tested on Windows 11 with a Wi-Fi network interface.

The testing successfully demonstrated:

- Automatic network interface selection
- Capture of multiple packets
- IPv4 traffic
- IPv6 traffic
- TCP traffic
- UDP traffic
- TCP source and destination ports
- UDP source and destination ports
- TCP flags
- DNS queries
- DNS query type identification
- Raw payload detection
- Packet summaries

A successful test captured 10 packets without errors.

## Screenshots / Evidence

The project includes screenshots showing:

1. The sniffer starting and selecting the network interface.
2. A detailed TCP packet containing IP information, ports, flags, and payload information.
3. A DNS packet showing the query and DNS record type.
4. Successful completion of packet capture.

For publicly shared screenshots, unnecessary personal network information such as real MAC addresses, public IP/IPv6 addresses, Windows usernames, and interface-specific identifiers should be redacted.

## Limitations

This is a basic educational network sniffer.

- It captures a limited number of packets per run.
- It displays packet metadata rather than providing full network forensic analysis.
- Encrypted HTTPS/TLS payloads are not decrypted.
- Not every packet contains a raw payload.
- The information visible depends on the traffic generated during capture.
- Network interface availability can vary between systems.

## Learning Outcomes

This project helps demonstrate practical concepts including:

- Ethernet frames
- IP addressing
- IPv4 and IPv6
- TCP and UDP
- Ports
- DNS
- Packet capture
- Packet analysis
- Network traffic observation
- Basic cybersecurity/networking concepts

## Ethical Use

Use this tool only on systems and networks where you have permission to capture and analyze traffic.

Do not use it to intercept or inspect other people's private network traffic without authorization.

## Project Status

**Status: Completed**

The basic network sniffer successfully captures and analyzes network packets and displays useful packet information in the terminal.
