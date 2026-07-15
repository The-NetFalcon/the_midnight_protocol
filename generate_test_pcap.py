"""
Generates a small synthetic PCAP for testing the ingestion pipeline, since
we don't have network access to pull real samples from malware-traffic-
analysis.net in this sandbox. Includes:
  - normal DNS query/response
  - a normal HTTP GET
  - a normal TCP handshake + FIN
  - a run of suspicious DNS queries with oversized base64-looking TXT-style
    subdomains (mimics DNS tunneling / exfil for downstream testing)
"""

import argparse
import base64
import os
import random

from scapy.all import wrpcap, Ether, IP, TCP, UDP, DNS, DNSQR, DNSRR, Raw

random.seed(42)
packets = []
t = 1750000000.0


def parse_args():
    parser = argparse.ArgumentParser(description="Generate a synthetic PCAP for demo/testing")
    parser.add_argument("--output", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample.pcap"), help="Path to write the generated PCAP")
    return parser.parse_args()

def add(pkt, dt=0.01):
    global t
    pkt.time = t
    t += dt
    packets.append(pkt)

# --- normal DNS query/response ---
dns_q = Ether()/IP(src="192.168.1.10", dst="8.8.8.8")/UDP(sport=51000, dport=53)/DNS(rd=1, qd=DNSQR(qname="example.com"))
add(dns_q)
dns_r = Ether()/IP(src="8.8.8.8", dst="192.168.1.10")/UDP(sport=53, dport=51000)/DNS(qr=1, qd=DNSQR(qname="example.com"), an=DNSRR(rrname="example.com", rdata="93.184.216.34"))
add(dns_r)

# --- normal TCP handshake + HTTP GET + FIN ---
syn = Ether()/IP(src="192.168.1.10", dst="93.184.216.34")/TCP(sport=52000, dport=80, flags="S", seq=100)
add(syn)
synack = Ether()/IP(src="93.184.216.34", dst="192.168.1.10")/TCP(sport=80, dport=52000, flags="SA", seq=500, ack=101)
add(synack)
ack = Ether()/IP(src="192.168.1.10", dst="93.184.216.34")/TCP(sport=52000, dport=80, flags="A", seq=101, ack=501)
add(ack)
http_get = Ether()/IP(src="192.168.1.10", dst="93.184.216.34")/TCP(sport=52000, dport=80, flags="PA", seq=101, ack=501)/Raw(load=b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)\r\n\r\n")
add(http_get)
fin = Ether()/IP(src="192.168.1.10", dst="93.184.216.34")/TCP(sport=52000, dport=80, flags="FA", seq=140, ack=501)
add(fin)

# --- payload signature test: EICAR test string riding on an otherwise plain TCP session ---
eicar = Ether()/IP(src="192.168.1.10", dst="198.51.100.20")/TCP(sport=52500, dport=8080, flags="PA")/Raw(load=b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
add(eicar)

# --- suspicious DNS tunneling pattern: many oversized TXT-style queries to one external resolver ---
exfil_domain = "185.220.101.9"
secret_chunk = os.urandom(40)
for i in range(15):
    encoded = base64.b32encode(secret_chunk + bytes([i])).decode().rstrip("=").lower()
    qname = f"{encoded}.tunnel.badc2.net"
    q = Ether()/IP(src="192.168.1.45", dst=exfil_domain)/UDP(sport=random.randint(50000, 60000), dport=53)/DNS(rd=1, qd=DNSQR(qname=qname, qtype="TXT"))
    add(q, dt=0.05)

# --- a scan-like burst of ICMP (unrelated host) ---
for i in range(5):
    icmp_pkt = Ether()/IP(src="192.168.1.102", dst=f"192.168.1.{20+i}")/TCP(sport=40000+i, dport=22, flags="S")
    add(icmp_pkt, dt=0.005)

# --- normal SMTP session ---
smtp_lines = [
    (True,  b"220 mail.example.com ESMTP Postfix\r\n"),
    (False, b"EHLO client.example.org\r\n"),
    (True,  b"250-mail.example.com\r\n250 STARTTLS\r\n"),
    (False, b"MAIL FROM:<alice@example.org>\r\n"),
    (True,  b"250 2.1.0 Ok\r\n"),
    (False, b"RCPT TO:<bob@example.com>\r\n"),
    (True,  b"250 2.1.5 Ok\r\n"),
    (False, b"DATA\r\n"),
    (True,  b"354 End data with <CR><LF>.<CR><LF>\r\n"),
    (False, b"QUIT\r\n"),
]
for is_server, line in smtp_lines:
    if is_server:
        p = Ether()/IP(src="203.0.113.5", dst="192.168.1.10")/TCP(sport=25, dport=53000, flags="PA")/Raw(load=line)
    else:
        p = Ether()/IP(src="192.168.1.10", dst="203.0.113.5")/TCP(sport=53000, dport=25, flags="PA")/Raw(load=line)
    add(p, dt=0.02)

# --- C2 beaconing pattern: near-perfectly-regular check-ins to one host ---
beacon_dst = "203.0.113.99"
for i in range(8):
    beacon_pkt = Ether()/IP(src="192.168.1.77", dst=beacon_dst)/TCP(sport=random.randint(50000, 60000), dport=443, flags="PA")/Raw(load=b"checkin")
    add(beacon_pkt, dt=2.0)  # near-constant 2s interval -- the signature of automated beaconing

args = parse_args()
output_path = os.path.abspath(args.output)
os.makedirs(os.path.dirname(output_path), exist_ok=True)
wrpcap(output_path, packets)
print(f"Wrote {len(packets)} packets to {output_path}")
