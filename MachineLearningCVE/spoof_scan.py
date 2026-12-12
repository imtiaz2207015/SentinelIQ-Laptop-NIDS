from scapy.all import IP, TCP, send, conf

conf.iface = "WiFi"
spoof_src = "10.164.218.99"   # fake second attacker IP
target = "10.164.218.207"

for port in range(1, 31):
    pkt = IP(src=spoof_src, dst=target) / TCP(dport=port, flags="S")
    send(pkt, verbose=0)

print("done")