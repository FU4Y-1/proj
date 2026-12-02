import time
from collections import defaultdict, deque
from threading import Event

from .events import emit, recommend


def monitor_packets(
    interface: str,
    stop: Event,
    port_threshold: int = 15,
    window_seconds: int = 60,
) -> None:
    try:
        from scapy.all import ARP, IP, TCP, sniff
    except ImportError as error:
        raise RuntimeError("Packet monitoring requires the installed scapy dependency.") from error

    syn_attempts: dict[str, deque[tuple[float, int]]] = defaultdict(deque)
    arp_mappings: dict[str, str] = {}
    alerted_sources: set[str] = set()
    emit("network_monitor_started", interface=interface)

    def inspect(packet: object) -> None:
        if ARP in packet and packet[ARP].op == 2:
            address, mac = packet[ARP].psrc, packet[ARP].hwsrc
            previous_mac = arp_mappings.get(address)
            if previous_mac is not None and previous_mac != mac:
                recommend("arp_mapping_changed", ip_address=address, old_mac=previous_mac, new_mac=mac)
            arp_mappings[address] = mac

        if IP in packet and TCP in packet:
            tcp = packet[TCP]
            if tcp.flags & 0x02 and not tcp.flags & 0x10:
                source = packet[IP].src
                now = time.monotonic()
                attempts = syn_attempts[source]
                attempts.append((now, int(tcp.dport)))
                while attempts and now - attempts[0][0] > window_seconds:
                    attempts.popleft()
                ports = {port for _, port in attempts}
                if len(ports) >= port_threshold and source not in alerted_sources:
                    alerted_sources.add(source)
                    recommend(
                        "possible_port_scan",
                        source_ip=source,
                        distinct_destination_ports=len(ports),
                        window_seconds=window_seconds,
                        suggested_action="Review packet and firewall logs before taking action.",
                    )
                elif len(ports) < port_threshold:
                    alerted_sources.discard(source)

    while not stop.is_set():
        sniff(
            iface=interface,
            filter="arp or tcp",
            prn=inspect,
            store=False,
            timeout=1,
        )
