from collections import deque
from scapy.all import sniff, ARP, DNS, DNSQR, TCP, Raw, packet
from packet_sniffer import PacketSniffer
import ifaddr

# Filter string for the sniff function
bpf_filter = "arp or port 53 or (tcp and (port 21 or port 80 or port 8080))"

def handle(sniffer: PacketSniffer, pkt: packet):
    """Hander function for the 'sniff' function"""
    # Dispatches the packets to the correct check
    if pkt.haslayer(ARP):
        sniffer.check_arp(pkt)
    if pkt.haslayer(DNS) and pkt.haslayer(DNSQR) and pkt[DNS].qr == 0:
        sniffer.track_dns_query(pkt)
    if pkt.haslayer(TCP) and pkt.haslayer(Raw):
        sniffer.check_plaintext(pkt)

def main():
    # Stores the usable adapters as a dict for direct key lookup
    usable_adapters = {}

    # Stores a counter starting at 1
    counter = 1

    # Loops over the list of usable adapters
    for adapter in ifaddr.get_adapters():
        # Outputs the adapter name
        print(f"{counter}.) {adapter.name}")

        # Maps the counter number directly to the adapter name
        usable_adapters[counter] = adapter.name

        counter += 1

    # Exits early if no adapters were found
    if not usable_adapters:
        print("No network adapters found.")
        return

    # Calculates the highest valid option number
    max_choice = counter - 1

    # Starts a loop until a valid option is entered
    while True:
        interface = input("Please enter your choice: ").strip()

        # Validates that input is not empty
        if not interface:
            print("Please enter a value")
            continue

        # Validates that input contains only digits
        if not interface.isdigit():
            print("Input must be a number")
            continue

        # Converts the validated input to an integer and checks the range
        choice = int(interface)
        if choice < 1 or choice > max_choice:
            print(f"Please enter a number between 1 and {max_choice}")
            continue

        # Selects the chosen adapter and exits the loop
        chosen_interface = usable_adapters[choice]
        break

    # Keeps only the most recent alerts in memory
    sniffer = PacketSniffer(chosen_interface, logs=deque(maxlen=1000))

    sniff(
        iface=chosen_interface, 
        prn=lambda pkt: handle(sniffer, pkt), 
        store=False,
        filter=bpf_filter
    )  # store=False keeps memory flat

if __name__ == "__main__":
    main()