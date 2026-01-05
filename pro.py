import socket
import threading
import datetime
from dnslib import DNSRecord, A, RR, QTYPE, AAAA

# Configuration
UPSTREAM_DNS = "8.8.8.8"
PORT = 53
BLOCK_LIST = set()

# Shared log for the UI to read
dns_logs = []

def load_blocks():
    global BLOCK_LIST
    try:
        with open("blocked_hosts.txt", "r") as f:
            BLOCK_LIST = set(line.strip().lower() for line in f if line.strip())
        print(f"Loaded {len(BLOCK_LIST)} blocked domains.")
    except FileNotFoundError:
        print("blocked_hosts.txt not found!")

def get_upstream_response(data):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2.0)
        try:
            sock.sendto(data, (UPSTREAM_DNS, 53))
            return sock.recv(4096)
        except:
            return None

def dns_handler(data, addr, server_socket):
    try:
        request = DNSRecord.parse(data)
        qname = str(request.q.qname).lower().strip(".")
        client_ip = addr[0]
        
        # Logic for blocking
        is_blocked = qname in BLOCK_LIST or any(bad in qname for bad in ["porn", "sex", "ads"])

        log_entry = {
            "time": datetime.datetime.now().strftime('%H:%M:%S'),
            "client": client_ip,
            "domain": qname,
            "status": "BLOCKED" if is_blocked else "ALLOWED"
        }
        dns_logs.append(log_entry) # Future UI will read this list
        
        if is_blocked:
            print(f"!!! [BLOCK] {qname} for {client_ip}")
            reply = request.reply()
            reply.add_answer(RR(qname, QTYPE.A, rdata=A("0.0.0.0")))
            reply.add_answer(RR(qname, QTYPE.AAAA, rdata=AAAA("::")))
            server_socket.sendto(reply.pack(), addr)
        else:
            print(f"[ALLOW] {qname} for {client_ip}")
            real_response = get_upstream_response(data)
            if real_response:
                server_socket.sendto(real_response, addr)
    except Exception as e:
        print(f"Handler Error: {e}")

def run_dns_server():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if hasattr(socket, 'SIO_UDP_CONNRESET'):
        sock.ioctl(socket.SIO_UDP_CONNRESET, False)
    sock.bind(("0.0.0.0", PORT))
    
    while True:
        try:
            data, addr = sock.recvfrom(4096)
            dns_handler(data, addr, sock)
        except ConnectionResetError:
            continue

if __name__ == "__main__":
    load_blocks()
    
    # Start DNS server in BACKGROUND
    dns_thread = threading.Thread(target=run_dns_server, daemon=True)
    dns_thread.start()
    
    print("DNS Server is running in the background...")
    
    # YOUR UI CODE GOES HERE (e.g., app.run() for Flask)
    # For now, we'll just keep the main thread alive
    try:
        while True:
            import time
            time.sleep(1)
    except KeyboardInterrupt:
        print("Shutting down...")