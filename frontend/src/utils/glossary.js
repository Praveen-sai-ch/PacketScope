/**
 * Plain-language glossary used by TermTooltip across the UI so learners
 * can hover networking terms and understand them immediately.
 */

export const GLOSSARY = {
  PCAP: "Packet Capture file format (.pcap/.pcapng) used to save raw network frames for offline analysis in tools like PacketScope or Wireshark.",
  NIC: "Network Interface Card (Wi-Fi, Ethernet, or loopback) that sends and receives frames on your machine.",
  Npcap: "Windows packet capture driver required so tools like Scapy and Wireshark can read live traffic from network adapters.",
  Protocol: "Agreed-upon set of rules for formatting and exchanging data (for example TCP, UDP, DNS, or HTTP).",
  IP: "Internet Protocol address that identifies a device on a network (e.g., 192.168.1.10 or IPv6).",
  Port: "Number (0-65535) that routes traffic to a specific app or service on a device, such as 80 for HTTP or 443 for HTTPS.",
  TCP: "Transmission Control Protocol — reliable, connection-oriented transport that verifies packets arrive in order.",
  UDP: "User Datagram Protocol — lightweight, connectionless transport favored by DNS, gaming, and streaming.",
  DNS: "Domain Name System — translates human-readable names like example.com into IP addresses.",
  HTTP: "Hypertext Transfer Protocol — unencrypted web requests and responses (headers/payloads are readable on the wire).",
  TLS: "Transport Layer Security — encrypts traffic (such as HTTPS) so eavesdroppers cannot read the contents.",
  ICMP: "Internet Control Message Protocol — diagnostic messages like ping (Echo Request/Reply) and unreachable errors.",
  ARP: "Address Resolution Protocol — maps a local IPv4 address to its hardware MAC address on the LAN.",
  TTL: "Time To Live — hop counter preventing packets from looping forever; each router decrements it by 1.",
  SYN: "TCP Synchronize flag — sent to start a new connection (first step of the 3-way handshake).",
  ACK: "TCP Acknowledgment flag — confirms receipt of data or handshake messages.",
  PPS: "Packets Per Second — how many individual frames cross the interface each second.",
  BPS: "Bytes (or Bits) Per Second — total network throughput over time.",
  "Port Scan": "Pattern where one host probes many different destination ports on a target in a short window, often checking which services are open.",
  "Traffic Spike": "Sudden surge in packets/sec or bytes/sec well above the recent baseline.",
  WAL: "Write-Ahead Logging — SQLite mode allowing readers to query data smoothly while batched writes occur.",
};
