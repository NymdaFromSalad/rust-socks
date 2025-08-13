import socks
import socket
import requests
import dns.resolver
import dns.message
import dns.query
import dns.flags
import time

SOCKS5_HOST = '127.0.0.1'
SOCKS5_PORT = 1080

def test_http():
    print("Testing HTTP through SOCKS5...")
    try:
        session = requests.Session()
        session.proxies = {
            'http': f'socks5h://{SOCKS5_HOST}:{SOCKS5_PORT}',
            'https': f'socks5h://{SOCKS5_HOST}:{SOCKS5_PORT}',
        }
        resp = session.get('http://ifconfig.me/ip', timeout=10)
        print("HTTP test response IP:", resp.text.strip())
        return True
    except Exception as e:
        print("HTTP test failed:", e)
        return False

def test_https():
    print("Testing HTTPS through SOCKS5...")
    try:
        session = requests.Session()
        session.proxies = {
            'http': f'socks5h://{SOCKS5_HOST}:{SOCKS5_PORT}',
            'https': f'socks5h://{SOCKS5_HOST}:{SOCKS5_PORT}',
        }
        resp = session.get('https://ifconfig.me/ip', timeout=10)
        print("HTTPS test response IP:", resp.text.strip())
        return True
    except Exception as e:
        print("HTTPS test failed:", e)
        return False

def test_udp():
    print("Testing UDP through SOCKS5 (DNS query)...")
    try:
        # Create a socksocket with UDP support
        s = socks.socksocket(socket.AF_INET, socket.SOCK_DGRAM)
        s.set_proxy(socks.SOCKS5, SOCKS5_HOST, SOCKS5_PORT)

        # We will try a DNS query for "example.com" to a public DNS server
        dns_server = '8.8.8.8'
        dns_port = 53

        # Build DNS query packet
        query = dns.message.make_query('example.com', dns.rdatatype.A)
        packet = query.to_wire()

        s.settimeout(5)

        # Send DNS query via UDP through SOCKS5 proxy
        s.sendto(packet, (dns_server, dns_port))

        # Receive response
        data, _ = s.recvfrom(4096)

        response = dns.message.from_wire(data)
        ips = []
        for answer in response.answer:
            for item in answer.items:
                if item.rdtype == dns.rdatatype.A:
                    ips.append(item.address)
        print("UDP DNS query resolved IPs:", ips)
        return True
    except Exception as e:
        print("UDP test failed:", e)
        return False

if __name__ == "__main__":
    print("SOCKS5 proxy test script\n")

    http_ok = test_http()
    https_ok = test_https()
    udp_ok = test_udp()

    print("\nSummary:")
    print(f"HTTP test: {'PASS' if http_ok else 'FAIL'}")
    print(f"HTTPS test: {'PASS' if https_ok else 'FAIL'}")
    print(f"UDP test: {'PASS' if udp_ok else 'FAIL'}")
