import asyncio
import struct
import socket
import sys

if sys.platform == 'win32':
    asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())

async def recv_all(reader: asyncio.StreamReader, n: int) -> bytes:
    data = b''
    while len(data) < n:
        more = await reader.read(n - len(data))
        if not more:
            raise ConnectionError("Socket closed prematurely")
        data += more
    return data

async def udp_relay(udp_sock, client_addr):
    loop = asyncio.get_running_loop()
    # Create socket for outgoing UDP packets to targets
    target_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    target_sock.setblocking(False)

    while True:
        try:
            data, addr = await loop.sock_recvfrom(udp_sock, 65535)
            # Parse SOCKS5 UDP header:
            # +----+------+------+----------+----------+----------+
            # |RSV | FRAG | ATYP | DST.ADDR | DST.PORT |   DATA   |
            # +----+------+------+----------+----------+----------+
            # | 2  |  1   |  1   | Variable |    2     | Variable |
            # +----+------+------+----------+----------+----------+
            if len(data) < 4:
                continue
            rsv, frag, atyp = struct.unpack('!HBB', data[:4])
            if rsv != 0 or frag != 0:
                # We don’t support fragmentation
                continue

            offset = 4
            if atyp == 1:  # IPv4
                if len(data) < offset + 4 + 2:
                    continue
                dst_addr = socket.inet_ntoa(data[offset:offset+4])
                offset += 4
            elif atyp == 3:  # Domain
                domain_len = data[offset]
                offset += 1
                if len(data) < offset + domain_len + 2:
                    continue
                dst_addr = data[offset:offset+domain_len].decode()
                offset += domain_len
            elif atyp == 4:  # IPv6
                if len(data) < offset + 16 + 2:
                    continue
                dst_addr = socket.inet_ntop(socket.AF_INET6, data[offset:offset+16])
                offset += 16
            else:
                # Unsupported ATYP
                continue

            dst_port = struct.unpack('!H', data[offset:offset+2])[0]
            offset += 2
            payload = data[offset:]

            # Send payload to target
            await loop.sock_sendto(target_sock, payload, (dst_addr, dst_port))

            # Receive response from target
            try:
                resp, _ = await asyncio.wait_for(loop.sock_recvfrom(target_sock, 65535), timeout=1)
            except asyncio.TimeoutError:
                await asyncio.sleep(0)
                continue

            # Build SOCKS5 UDP response packet
            resp_pkt = b'\x00\x00' + b'\x00'  # RSV and FRAG = 0
            # ATYP + DST.ADDR + DST.PORT (echo back source of response)
            try:
                ip_packed = socket.inet_aton(dst_addr)
                resp_pkt += b'\x01' + ip_packed
            except OSError:
                # Domain name (unlikely in response, but fallback)
                resp_pkt += b'\x03' + bytes([len(dst_addr)]) + dst_addr.encode()
            resp_pkt += struct.pack('!H', dst_port)
            resp_pkt += resp

            # Send back to client UDP socket (client_addr)
            await loop.sock_sendto(udp_sock, resp_pkt, addr)

        except asyncio.CancelledError:
            # Task cancellation requested, exit loop cleanly
            print("UDP relay task cancelled")
            break
        except OSError as e:
            if e.winerror == 995:
                # This is expected when socket is closed during recv
                print("Socket closed, exiting UDP relay")
                break
            if e.winerror == 10038:
                # This is expected when socket is closed, but script continues to run
                print("Socket closed (but not caught), exiting UDP relay")
                break
            else:
                print(f"UDP relay OSError: {e}")
                break
        except Exception as e:
            print(f"UDP relay error: {e}")
            # You might want to break here if it's a fatal error,
            # or continue for recoverable ones
            # For now, continue listening:
            break
            continue

async def handle_socks_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    try:
        # 1. SOCKS5 handshake
        ver = await reader.read(1)
        if ver != b'\x05':
            writer.write(b'\x05\xff')
            await writer.drain()
            writer.close()
            await writer.wait_closed()
            return

        nmethods = (await reader.read(1))[0]
        methods = await reader.read(nmethods)

        if b'\x00' not in methods:
            writer.write(b'\x05\xff')
            await writer.drain()
            writer.close()
            await writer.wait_closed()
            return

        writer.write(b'\x05\x00')  # no authentication
        await writer.drain()

        # 2. Request details
        ver_cmd_rsv_atyp = await recv_all(reader, 4)
        ver, cmd, rsv, atyp = struct.unpack('!BBBB', ver_cmd_rsv_atyp)

        if ver != 5:
            writer.close()
            await writer.wait_closed()
            return

        if cmd not in (1, 3):  # only CONNECT supported
            # Reply: Command not supported
            writer.write(b'\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00')
            await writer.drain()
            writer.close()
            await writer.wait_closed()
            return

        if cmd == 3:  # UDP ASSOCIATE
            # Create UDP socket bound to local interface
            udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp_sock.bind(('0.0.0.0', 0))  # bind to any free port
            udp_sock.setblocking(False)
            udp_host, udp_port = udp_sock.getsockname()

            # Reply with UDP relay info
            reply = b'\x05\x00\x00\x01' + socket.inet_aton(udp_host) + struct.pack('!H', udp_port)
            writer.write(reply)
            await writer.drain()

            # Get client UDP addr from TCP socket info
            client_addr = writer.get_extra_info('peername')

            # Start UDP relay task
            asyncio.create_task(udp_relay(udp_sock, client_addr))

            # Keep TCP connection open until client closes
            try:
                while True:
                    data = await reader.read(4096)
                    if not data:
                        break
            except Exception:
                pass
            finally:
                udp_sock.close()
                writer.close()
                await writer.wait_closed()
            return

        # Parse address
        if atyp == 1:  # IPv4
            addr = socket.inet_ntoa(await recv_all(reader, 4))
        elif atyp == 3:  # Domain
            length = (await reader.read(1))[0]
            addr = (await reader.read(length)).decode()
        elif atyp == 4:  # IPv6
            addr = socket.inet_ntop(socket.AF_INET6, await recv_all(reader, 16))
        else:
            # Address type not supported
            writer.write(b'\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00')
            await writer.drain()
            writer.close()
            await writer.wait_closed()
            return

        port = struct.unpack('!H', await recv_all(reader, 2))[0]

        # 3. Connect to target
        try:
            remote_reader, remote_writer = await asyncio.open_connection(addr, port)
        except Exception:
            # Connection failed
            writer.write(b'\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00')
            await writer.drain()
            writer.close()
            await writer.wait_closed()
            return

        # 4. Reply success to client
        # Bind addr and port set to zeros (0.0.0.0:0)
        writer.write(b'\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00')
        await writer.drain()

        # 5. Relay data between client and remote
        async def _relay(reader, writer):
            try:
                while True:
                    data = await reader.read(4096)
                    if not data:
                        break
                    writer.write(data)
                    await writer.drain()
            except Exception:
                pass
            finally:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

        async def relay(reader, writer):
            try:
                while True:
                    data = await reader.read(4096)
                    if not data:
                        # Signal EOF on writer (half-close)
                        try:
                            writer.write_eof()
                        except Exception:
                            pass
                        break
                    writer.write(data)
                    await writer.drain()
            except Exception as e:
                print(f"Relay error: {e}")

        await asyncio.gather(
            relay(reader, remote_writer),
            relay(remote_reader, writer)
        )
    except Exception as e:
        print(f"SOCKS5 handler error: {e}")
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass

async def main():
    server = await asyncio.start_server(handle_socks_client, '0.0.0.0', 1080)
    print("SOCKS5 proxy running on 0.0.0.0:1080")
    async with server:
        await server.serve_forever()

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nServer shutting down.")
