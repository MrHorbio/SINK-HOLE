import socket
from dnslib import DNSRecord, A, RR, QTYPE, AAAA
import datetime

# Configuration  
UPSTREAM_DNS = "8.8.8.8" 
# TIP: Use just the name without .net to catch more variations
with open("blocked_hosts.txt") as file: 
     BLOCK_LIST = file.read().split()
     
PORT = 53

def get_upstream_response(data):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2.0) # Prevent script from hanging
        try:
            sock.sendto(data, (UPSTREAM_DNS, 53))
            return sock.recv(4096)
        except socket.timeout:
            return None

def dns_handler(data, addr, server_socket):
    try:
        request = DNSRecord.parse(data)
        # Convert to lowercase and strip dots for better matching
        qname = str(request.q.qname).lower().strip(".")
        

        #identify client ip 
        client_ip = addr[0]
                         
        # Check if the domain (or any part of it) is in our blocklist
        is_blocked = any(ad_domain in qname for ad_domain in BLOCK_LIST)

        if is_blocked:
            print(f"[{datetime.datetime.now().strftime('%H:%M:%S')}] !!! [BLOCK] {qname} requested by {client_ip} !!!")
            reply = request.reply()
            # Block IPv4
            reply.add_answer(RR(qname, QTYPE.A, rdata=A("0.0.0.0")))
            # Block IPv6 (Crucial for Windows)
            
            reply.add_answer(RR(qname, QTYPE.AAAA, rdata=AAAA("::")))
            server_socket.sendto(reply.pack(), addr)
        else: 
            print(f"[ALLOW] {qname}")
            real_response = get_upstream_response(data)
            if real_response:
                server_socket.sendto(real_response, addr)
    except Exception as e:
        print(f"Handler Error: {e}")

def start_server():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    
    # FIX for WinError 10054: Prevents crash when a remote DNS server rejects a packet
    if hasattr(socket, 'SIO_UDP_CONNRESET'):
        sock.ioctl(socket.SIO_UDP_CONNRESET, False)
        
    sock.bind(("0.0.0.0", PORT))
    print(f"DNS Sinkhole started on port {PORT}....")
    
    while True:
        try:
            data, addr = sock.recvfrom(4096)
            dns_handler(data, addr, sock)
        except ConnectionResetError:
            continue # Simply ignore and keep the loop running
        except Exception as e:
            print(f"Server Error: {e}")

if __name__ == "__main__":
    start_server()