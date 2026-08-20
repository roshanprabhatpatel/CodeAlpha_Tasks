from scapy.all import (
    sniff,
    Ether,
    IP,
    IPv6,
    TCP,
    UDP,
    ICMP,
    DNS,
    DNSRR,
    Raw,
    conf
)


# ---------------------------------------------------------
# Configuration
# ---------------------------------------------------------

PACKET_COUNT = 10


# ---------------------------------------------------------
# Helper Functions
# ---------------------------------------------------------

def get_interface():
    """
    Automatically selects the interface used for
    the default Internet route.
    """

    try:
        interface = conf.route.route("8.8.8.8")[0]

        if interface:
            return interface

    except Exception:
        pass

    return None


def get_protocol_name(packet):
    """
    Returns a readable protocol name.
    """

    if TCP in packet:
        return "TCP"

    if UDP in packet:
        return "UDP"

    if ICMP in packet:
        return "ICMP"

    if IP in packet:
        protocol_number = packet[IP].proto

        protocol_names = {
            1: "ICMP",
            6: "TCP",
            17: "UDP"
        }

        return protocol_names.get(
            protocol_number,
            f"IP Protocol {protocol_number}"
        )

    if IPv6 in packet:
        return "IPv6"

    return "Other"


def get_query_type_name(qtype):
    """
    Converts DNS query type numbers into readable names.
    """

    query_types = {
        1: "A (IPv4)",
        28: "AAAA (IPv6)",
        5: "CNAME",
        15: "MX",
        16: "TXT",
        33: "SRV",
        65: "HTTPS",
        64: "SVCB"
    }

    return query_types.get(
        qtype,
        f"Type {qtype}"
    )


def get_dns_answers(packet):
    """
    Extracts readable DNS answer records.
    """

    answers = []

    if DNS not in packet:
        return answers

    dns = packet[DNS]

    if not dns.an:
        return answers

    current = dns.an

    for _ in range(dns.ancount):

        if not isinstance(current, DNSRR):
            break

        name = current.rrname
        record_type = current.type
        data = current.rdata

        type_name = get_query_type_name(record_type)

        answers.append(
            f"{name} -> {type_name} -> {data}"
        )

        current = current.payload

    return answers


def display_packet(packet, number):
    """
    Displays useful information from one packet.
    """

    print("\n" + "=" * 70)
    print(f"PACKET {number}")
    print("=" * 70)

    # -----------------------------------------------------
    # Packet length
    # -----------------------------------------------------

    print("Packet Length    :", len(packet), "bytes")

    # -----------------------------------------------------
    # Ethernet
    # -----------------------------------------------------

    if Ether in packet:

        print("\n[ Ethernet ]")

        print("Source MAC       :", packet[Ether].src)
        print("Destination MAC  :", packet[Ether].dst)

    # -----------------------------------------------------
    # IP
    # -----------------------------------------------------

    if IP in packet:

        print("\n[ IPv4 ]")

        print("Source IP        :", packet[IP].src)
        print("Destination IP   :", packet[IP].dst)
        print("TTL              :", packet[IP].ttl)

    elif IPv6 in packet:

        print("\n[ IPv6 ]")

        print("Source IPv6      :", packet[IPv6].src)
        print("Destination IPv6 :", packet[IPv6].dst)
        print("Hop Limit        :", packet[IPv6].hlim)

    else:

        print("\n[ IP ]")
        print("No IP layer detected")

    # -----------------------------------------------------
    # Protocol
    # -----------------------------------------------------

    protocol = get_protocol_name(packet)

    print("\n[ Protocol ]")
    print("Protocol         :", protocol)

    # -----------------------------------------------------
    # TCP
    # -----------------------------------------------------

    if TCP in packet:

        print("\n[ TCP ]")

        print("Source Port      :", packet[TCP].sport)
        print("Destination Port :", packet[TCP].dport)
        print("Flags            :", packet[TCP].flags)

    # -----------------------------------------------------
    # UDP
    # -----------------------------------------------------

    elif UDP in packet:

        print("\n[ UDP ]")

        print("Source Port      :", packet[UDP].sport)
        print("Destination Port :", packet[UDP].dport)

    # -----------------------------------------------------
    # ICMP
    # -----------------------------------------------------

    elif ICMP in packet:

        print("\n[ ICMP ]")

        print("Type             :", packet[ICMP].type)
        print("Code             :", packet[ICMP].code)

    # -----------------------------------------------------
    # DNS
    # -----------------------------------------------------

    if DNS in packet:

        print("\n[ DNS ]")

        dns = packet[DNS]

        print("DNS Packet       : Yes")

        if dns.qr == 0:
            print("DNS Type         : Query")
        else:
            print("DNS Type         : Answer")

        # DNS Query
        if dns.qd:

            query_name = dns.qd.qname

            if isinstance(query_name, bytes):
                query_name = query_name.decode(
                    "utf-8",
                    errors="replace"
                )

            print("DNS Query        :", query_name)
            print(
                "Query Type       :",
                get_query_type_name(dns.qd.qtype)
            )

        # DNS Answers
        answers = get_dns_answers(packet)

        if answers:

            print("DNS Answers      :")

            for answer in answers:
                print("  ", answer)

        else:

            print("DNS Answers      : None")

    # -----------------------------------------------------
    # Raw Payload
    # -----------------------------------------------------

    print("\n[ Payload ]")

    if Raw in packet:

        payload = packet[Raw].load

        print("Raw Payload      :", repr(payload))

    else:

        print("Raw Payload      : Not available")

    # -----------------------------------------------------
    # Packet Summary
    # -----------------------------------------------------

    print("\n[ Summary ]")
    print(packet.summary())


# ---------------------------------------------------------
# Main Program
# ---------------------------------------------------------

def main():

    print("=" * 70)
    print("             CODEALPHA BASIC NETWORK SNIFFER")
    print("=" * 70)

    interface = get_interface()

    if interface is None:

        print("\nCould not automatically detect the network interface.")
        print("Run 'conf.ifaces' in Python to check available interfaces.")

        return

    print("\nSelected Interface:")
    print(interface)

    print("\nCapturing", PACKET_COUNT, "packets...")
    print("Open/refresh a website while packets are being captured.")
    print()

    try:

        packets = sniff(
            iface=interface,
            count=PACKET_COUNT
        )

    except PermissionError:

        print("\nPermission error.")
        print("Try running the terminal as Administrator.")

        return

    except Exception as error:

        print("\nPacket capture error:")
        print(error)

        return

    print("\nCapture completed.")

    # -----------------------------------------------------
    # Analyze captured packets
    # -----------------------------------------------------

    for number, packet in enumerate(packets, 1):

        display_packet(packet, number)

    # -----------------------------------------------------
    # Final message
    # -----------------------------------------------------

    print("\n" + "=" * 70)
    print("              PACKET CAPTURE COMPLETED")
    print("=" * 70)

    print("\nTotal packets captured:", len(packets))


# ---------------------------------------------------------
# Start Program
# ---------------------------------------------------------

if __name__ == "__main__":
    main()