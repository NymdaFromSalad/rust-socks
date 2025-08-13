import socket
import struct
import asyncio

PROXY_HOST = '127.0.0.1'
PROXY_PORT = 1080

DST_HOST = '8.8.8.8'  # Example UDP target (Google DNS)
DST_PORT = 53

async def recv_all(reader, n):
    data = b''
    while len(data) < n:
        more = await reader.read(n - len(data))
        if not more:
            raise ConnectionError("Socket closed prematurely")
        data += more
    return data

async def socks5_udp_test():
    reader, writer = await asyncio.open_connection(PROXY_HOST, PROXY_PORT)

    # 1. SOCKS5 handshake (no auth)
    writer.write(b'\x05\x01\x00')
    await writer.drain()
    resp = await reader.read(2)
    if resp != b'\x05\x00':
        print("SOCKS5 handshake failed:", resp)
        writer.close()
        await writer.wait_closed()
        return

    # 2. UDP ASSOCIATE request
    # Request: VER=5, CMD=3 (UDP ASSOCIATE), RSV=0, ATYP=1 (IPv4), ADDR=0.0.0.0, PORT=0
    writer.write(b'\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00')
    await writer.drain()

    resp = await recv_all(reader, 10)
    if resp[1] != 0x00:
        print("UDP ASSOCIATE failed:", resp)
        writer.close()
        await writer.wait_closed()
        return

    # Parse UDP relay address and port
    atyp = resp[3]
    if atyp == 1:  # IPv4
        udp_host = socket.inet_ntoa(resp[4:8])
        udp_port = struct.unpack('!H', resp[8:10])[0]
    elif atyp == 3:  # domain
        length = resp[4]
        udp_host = resp[5:5+length].decode()
        udp_port = struct.unpack('!H', resp[5+length:7+length])[0]
    else:
        print("Unsupported ATYP in UDP ASSOCIATE reply:", atyp)
        writer.close()
        await writer.wait_closed()
        return

    print(f"UDP relay endpoint: {udp_host}:{udp_port}")

    # 3. Prepare UDP socket for sending/receiving
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.settimeout(3)

    # 4. Build a simple DNS query packet (bare payload)
    dns_query = (
        b'\x12\x34'      # Transaction ID
        b'\x01\x00'      # Flags: standard query
        b'\x00\x01'      # Questions: 1
        b'\x00\x00'      # Answer RRs: 0
        b'\x00\x00'      # Authority RRs: 0
        b'\x00\x00'      # Additional RRs: 0
        b'\x07example'   # Query: example
        b'\x03com'
        b'\x00'          # Null terminator of domain name
        b'\x00\x01'      # Type: A
        b'\x00\x01'      # Class: IN
    )

    # 5. Build SOCKS5 UDP request packet:
    # +----+------+------+----------+----------+----------+
    # |RSV | FRAG | ATYP | DST.ADDR | DST.PORT |   DATA   |
    # +----+------+------+----------+----------+----------+
    # | 2  |  1   |  1   | Variable |    2     | Variable |
    # +----+------+------+----------+----------+----------+

    rsv = b'\x00\x00'
    frag = b'\x00'  # no fragmentation
    atyp = b'\x01'  # IPv4

    dst_addr = socket.inet_aton(DST_HOST)
    dst_port = struct.pack('!H', DST_PORT)

    udp_packet = rsv + frag + atyp + dst_addr + dst_port + dns_query

    # 6. Send UDP packet via SOCKS5 proxy UDP relay
    udp_sock.sendto(udp_packet, (udp_host, udp_port))
    print("Sent DNS query via SOCKS5 UDP relay.")

    try:
        data, addr = udp_sock.recvfrom(4096)
        print(f"Received {len(data)} bytes from proxy UDP relay")
    except socket.timeout:
        print("No response received from UDP relay")

    # 7. Also send DNS query directly (bare UDP request) for comparison
    direct_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    direct_sock.settimeout(3)
    direct_sock.sendto(dns_query, (DST_HOST, DST_PORT))
    print("Sent DNS query directly (bare UDP).")

    try:
        data, addr = direct_sock.recvfrom(4096)
        print(f"Received {len(data)} bytes directly from {addr}")
    except socket.timeout:
        print("No response received from direct UDP")

    udp_sock.close()
    direct_sock.close()
    writer.close()
    await writer.wait_closed()

if __name__ == "__main__":
    asyncio.run(socks5_udp_test())
