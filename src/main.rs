use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::select;
use tokio::time::{timeout, Duration};
use std::net::{SocketAddr, IpAddr};
use std::error::Error;
use bytes::{BytesMut, BufMut};
use std::sync::{Arc};
use tokio::sync::Notify;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use tokio::sync::Mutex;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync + 'static>> {
    let listener = TcpListener::bind("0.0.0.0:1080").await?;
    println!("SOCKS5 proxy running on 0.0.0.0:1080");

    loop {
        let (stream, _) = listener.accept().await?;
        tokio::spawn(async move {
            if let Err(e) = handle_socks5(stream).await {
                eprintln!("Client handler error: {:?}", e);
            }
        });
    }
}

#[derive(Debug)]
enum SocksAddr {
    Ip(std::net::IpAddr),
    Domain(String),
}

impl SocksAddr {
    async fn read_from(stream: &mut TcpStream) -> Result<SocksAddr, Box<dyn std::error::Error + Send + Sync + 'static>> {
        let atyp = stream.read_u8().await?;
        match atyp {
            1 => {
                let mut buf = [0u8;4];
                stream.read_exact(&mut buf).await?;
                Ok(SocksAddr::Ip(std::net::IpAddr::V4(buf.into())))
            }
            3 => {
                let len = stream.read_u8().await?;
                let mut buf = vec![0u8; len as usize];
                stream.read_exact(&mut buf).await?;
                let domain = String::from_utf8(buf)?;
                Ok(SocksAddr::Domain(domain))
            }
            4 => {
                let mut buf = [0u8;16];
                stream.read_exact(&mut buf).await?;
                Ok(SocksAddr::Ip(std::net::IpAddr::V6(buf.into())))
            }
            _ => Err("Unsupported ATYP".into())
        }
    }

    fn write_to(&self, buf: &mut BytesMut) {
        match self {
            SocksAddr::Ip(ip) => {
                match ip {
                    IpAddr::V4(ipv4) => {
                        buf.put_u8(1);
                        buf.extend_from_slice(&ipv4.octets());
                    }
                    IpAddr::V6(ipv6) => {
                        buf.put_u8(4);
                        buf.extend_from_slice(&ipv6.octets());
                    }
                }
            }
            SocksAddr::Domain(domain) => {
                buf.put_u8(3);
                buf.put_u8(domain.len() as u8);
                buf.extend_from_slice(domain.as_bytes());
            }
        }
    }

    async fn to_socket_addr(&self, port: u16) -> Result<SocketAddr, Box<dyn std::error::Error + Send + Sync + 'static>> {
        match self {
            SocksAddr::Ip(ip) => Ok(SocketAddr::new(*ip, port)),
            SocksAddr::Domain(domain) => {
                // Resolve domain
                let addrs = tokio::net::lookup_host((domain.as_str(), port)).await?;
                addrs.into_iter().next().ok_or_else(|| "Failed to resolve domain".into())
            }
        }
    }
}

async fn handle_socks5(mut stream: TcpStream) -> Result<(), Box<dyn std::error::Error + Send + Sync + 'static>> {
    // 1. Handshake
    let ver = stream.read_u8().await?;
    if ver != 5 {
        stream.write_all(&[0x05, 0xFF]).await?;
        return Ok(());
    }
    let nmethods = stream.read_u8().await?;
    let mut methods = vec![0u8; nmethods as usize];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        stream.write_all(&[0x05, 0xFF]).await?;
        return Ok(());
    }
    // No auth method
    stream.write_all(&[0x05, 0x00]).await?;

    // 2. Request details
    let ver = stream.read_u8().await?;
    if ver != 5 {
        return Ok(());
    }
    let cmd = stream.read_u8().await?;
    let _rsv = stream.read_u8().await?;
    let atyp = stream.read_u8().await?;

    // Read address based on ATYP
    let dest_addr = match atyp {
        1 => {
            let mut ipv4 = [0u8;4];
            stream.read_exact(&mut ipv4).await?;
            SocksAddr::Ip(IpAddr::from(ipv4))
        }
        3 => {
            let len = stream.read_u8().await?;
            let mut domain = vec![0u8; len as usize];
            stream.read_exact(&mut domain).await?;
            SocksAddr::Domain(String::from_utf8(domain)?)
        }
        4 => {
            let mut ipv6 = [0u8;16];
            stream.read_exact(&mut ipv6).await?;
            SocksAddr::Ip(IpAddr::from(ipv6))
        }
        _ => {
            send_reply(&mut stream, 8, &SocksAddr::Ip(IpAddr::V4([0,0,0,0].into())), 0).await?;
            return Ok(());
        }
    };

    let dest_port = stream.read_u16().await?;

    match cmd {
        1 => {
            // CONNECT
            handle_connect(stream, dest_addr, dest_port).await?;
        }
        2 => {
            // BIND
            handle_bind(stream, dest_addr, dest_port).await?;
        }
        3 => {
            // UDP ASSOCIATE
            handle_udp_associate(stream).await?;
        }
        _ => {
            // Command not supported
            send_reply(&mut stream, 7, &SocksAddr::Ip(IpAddr::V4([0,0,0,0].into())), 0).await?;
        }
    }
    Ok(())
}

async fn send_reply(stream: &mut TcpStream, rep: u8, bnd_addr: &SocksAddr, bnd_port: u16) -> Result<(), Box<dyn std::error::Error + Send + Sync + 'static>> {
    let mut buf = BytesMut::with_capacity(10 + 255);
    buf.put_u8(5);
    buf.put_u8(rep);
    buf.put_u8(0); // RSV
    bnd_addr.write_to(&mut buf);
    buf.put_u16(bnd_port);
    stream.write_all(&buf).await?;
    Ok(())
}

async fn handle_connect(mut client_stream: TcpStream, dest_addr: SocksAddr, dest_port: u16) -> Result<(), Box<dyn std::error::Error + Send + Sync + 'static>> {
    // Resolve destination
    let remote_addr = dest_addr.to_socket_addr(dest_port).await?;

    // Connect to remote
    match TcpStream::connect(remote_addr).await {
        Ok(mut remote_stream) => {
            // Reply success, bind addr = 0.0.0.0:0
            send_reply(&mut client_stream, 0, &SocksAddr::Ip(IpAddr::V4([0,0,0,0].into())), 0).await?;

            // Relay data bidirectionally
            let (mut cr, mut cw) = client_stream.split();
            let (mut rr, mut rw) = remote_stream.split();

            let client_to_remote = tokio::io::copy(&mut cr, &mut rw);
            let remote_to_client = tokio::io::copy(&mut rr, &mut cw);

            tokio::try_join!(client_to_remote, remote_to_client)?;

            Ok(())
        }
        Err(_) => {
            // Connection failed
            send_reply(&mut client_stream, 5, &SocksAddr::Ip(IpAddr::V4([0,0,0,0].into())), 0).await?;
            Ok(())
        }
    }
}

async fn handle_bind(mut client_stream: TcpStream, _dest_addr: SocksAddr, _dest_port: u16) -> Result<(), Box<dyn std::error::Error + Send + Sync + 'static>> {
    // Create a listener on 0.0.0.0:0
    let listener = TcpListener::bind("0.0.0.0:0").await?;
    let local_addr = listener.local_addr()?;

    // Reply with bind address and port
    send_reply(&mut client_stream, 0, &SocksAddr::Ip(local_addr.ip()), local_addr.port()).await?;

    // Wait for incoming connection (timeout optional)
    let incoming = listener.accept();

    match timeout(Duration::from_secs(60), incoming).await {
        Ok(Ok((mut incoming_stream, remote_addr))) => {
            // Send success reply with remote peer addr
            send_reply(&mut client_stream, 0, &SocksAddr::Ip(remote_addr.ip()), remote_addr.port()).await?;

            // Relay data bidirectionally
            let (mut cr, mut cw) = client_stream.split();
            let (mut ir, mut iw) = incoming_stream.split();

            let client_to_incoming = tokio::io::copy(&mut cr, &mut iw);
            let incoming_to_client = tokio::io::copy(&mut ir, &mut cw);

            tokio::try_join!(client_to_incoming, incoming_to_client)?;

            Ok(())
        }
        _ => {
            // Timeout or error
            send_reply(&mut client_stream, 6, &SocksAddr::Ip(IpAddr::V4([0,0,0,0].into())), 0).await?;
            Ok(())
        }
    }
}

async fn handle_udp_associate(mut client_stream: TcpStream) -> Result<(), Box<dyn std::error::Error + Send + Sync + 'static>> {
    // Bind UDP socket on 0.0.0.0 with ephemeral port
    let udp_socket = UdpSocket::bind("0.0.0.0:0").await?;
    let local_addr = udp_socket.local_addr()?;

    // Send reply to client with UDP socket info
    send_reply(&mut client_stream, 0, &SocksAddr::Ip(local_addr.ip()), local_addr.port()).await?;

    // Get client's TCP peer addr (IP)
    let client_addr = client_stream.peer_addr()?;

    // Create a notify for shutdown signal when TCP disconnects
    let shutdown_notify = Arc::new(Notify::new());
    let shutdown_notify2 = shutdown_notify.clone();

    // Spawn task to wait for TCP disconnect
    tokio::spawn(async move {
        let mut buf = [0u8;1];
        loop {
            match timeout(Duration::from_secs(10), client_stream.read_exact(&mut buf)).await {
                Ok(Ok(_)) => continue,
                _ => {
                    // Connection closed or error
                    shutdown_notify2.notify_waiters();
                    break;
                }
            }
        }
    });

    // Run UDP relay until TCP disconnects
    udp_relay(udp_socket, client_addr, shutdown_notify).await?;

    Ok(())
}

#[derive(Clone, Hash, PartialEq, Eq)]
struct FragKey {
    client: SocketAddr,
    dst: SocketAddr,
    id: u8,
}

// UDP fragmentation buffer manager
struct FragBuffer {
    fragments: HashMap<u8, Vec<u8>>, // frag index -> payload
    total_fragments: Option<u8>,
    received: u8,
}

impl FragBuffer {
    fn new() -> Self {
        Self {
            fragments: HashMap::new(),
            total_fragments: None,
            received: 0,
        }
    }

    fn insert_fragment(&mut self, frag: u8, payload: &[u8]) {
        if !self.fragments.contains_key(&frag) {
            self.fragments.insert(frag, payload.to_vec());
            self.received += 1;
            if frag == 0 {
                // frag==0 means last fragment
                self.total_fragments = Some(self.received);
            }
        }
    }

    fn is_complete(&self) -> bool {
        match self.total_fragments {
            Some(total) => self.received >= total,
            None => false,
        }
    }

    fn assemble(&self) -> Option<Vec<u8>> {
        if !self.is_complete() {
            return None;
        }
        let mut out = Vec::new();
        // Fragments go from high frag number to 0 (per RFC 1928 fragment ordering)
        // We reverse order because frag==0 is last fragment
        let mut frags: Vec<_> = self.fragments.keys().cloned().collect();
        frags.sort_by(|a,b| b.cmp(a)); // descending
        for f in frags {
            if let Some(payload) = self.fragments.get(&f) {
                out.extend(payload);
            } else {
                return None;
            }
        }
        Some(out)
    }
}

// SOCKS5 UDP relay task with fragmentation support
async fn udp_relay(udp_sock: UdpSocket, client_addr: SocketAddr, shutdown_notify: Arc<Notify>) -> Result<(), Box<dyn std::error::Error + Send + Sync + 'static>> {
    use std::time::{Instant};
    use tokio::time::interval;

    let mut buf = [0u8; 65535];

    // Map to hold fragment buffers indexed by (client, dst, id)
    let frag_map = Arc::new(Mutex::new(HashMap::<(SocketAddr, SocketAddr, u8), (FragBuffer, Instant)>::new()));

    // Cleanup task for old fragment buffers
    let frag_map_cleanup = frag_map.clone();
    tokio::spawn(async move {
        let mut interval = interval(Duration::from_secs(30));
        loop {
            interval.tick().await;
            let mut map = frag_map_cleanup.lock().await;
            let now = Instant::now();
            map.retain(|_, (_, ts)| now.duration_since(*ts) < Duration::from_secs(60));
        }
    });

    loop {
        select! {
            _ = shutdown_notify.notified() => {
                println!("TCP connection closed, shutting down UDP relay");
                break;
            }
            recv = udp_sock.recv_from(&mut buf) => {
                let (len, addr) = recv?;
                if len < 4 {
                    continue;
                }
                let rsv = u16::from_be_bytes([buf[0], buf[1]]);
                let frag = buf[2];
                let atyp = buf[3];

                if rsv != 0 {
                    continue;
                }

                let mut offset = 4;
                let dst_addr = match atyp {
                    1 => {
                        if len < offset + 4 + 2 { continue; }
                        let ip = IpAddr::from([buf[offset], buf[offset+1], buf[offset+2], buf[offset+3]]);
                        offset += 4;
                        SocksAddr::Ip(ip)
                    }
                    3 => {
                        let domain_len = buf[offset] as usize;
                        offset += 1;
                        if len < offset + domain_len + 2 { continue; }
                        let domain = String::from_utf8_lossy(&buf[offset..offset+domain_len]).to_string();
                        offset += domain_len;
                        SocksAddr::Domain(domain)
                    }
                    4 => {
                        if len < offset + 16 + 2 { continue; }
                        let ip = IpAddr::from(<[u8;16]>::try_from(&buf[offset..offset+16]).unwrap());
                        offset += 16;
                        SocksAddr::Ip(ip)
                    }
                    _ => continue,
                };

                if len < offset + 2 {
                    continue;
                }
                let dst_port = u16::from_be_bytes([buf[offset], buf[offset+1]]);
                offset += 2;
                let payload = &buf[offset..len];

                // For fragmentation support:
                // If frag == 0 and total fragments > 1, then last fragment, otherwise buffer fragments
                if frag > 0 {
                    // Buffer fragment
                    let key = (addr, dst_addr.to_socket_addr(dst_port).await?, frag);
                    let mut map = frag_map.lock().await;
                    let entry = map.entry((addr, dst_addr.to_socket_addr(dst_port).await? ,frag)).or_insert_with(|| (FragBuffer::new(), Instant::now()));

                    entry.0.insert_fragment(frag, payload);
                    entry.1 = Instant::now();

                    if entry.0.is_complete() {
                        if let Some(full_payload) = entry.0.assemble() {
                            drop(map);
                            forward_udp_packet(&udp_sock, &addr, &dst_addr, dst_port, &full_payload).await;
                            // Remove from map
                            let mut map = frag_map.lock().await;
                            map.remove(&(addr, dst_addr.to_socket_addr(dst_port).await?, frag));
                        }
                    }
                } else {
                    // frag == 0, no fragmentation or last fragment
                    forward_udp_packet(&udp_sock, &addr, &dst_addr, dst_port, payload).await;
                }
            }
        }
    }
    Ok(())
}

async fn forward_udp_packet(
    udp_sock: &UdpSocket,
    client_addr: &SocketAddr,
    dst_addr: &SocksAddr,
    dst_port: u16,
    payload: &[u8],
) {
    if let Ok(remote_addr) = dst_addr.to_socket_addr(dst_port).await {
        if let Err(e) = udp_sock.send_to(payload, &remote_addr).await {
            eprintln!("UDP send_to target failed: {}", e);
            return;
        }

        // Receive response from target with timeout
        let mut resp_buf = [0u8; 65535];
        match timeout(Duration::from_secs(1), udp_sock.recv_from(&mut resp_buf)).await {
            Ok(Ok((resp_len, resp_src))) => {
                let mut resp_pkt = BytesMut::with_capacity(10 + resp_len);
                resp_pkt.put_u16(0); // RSV
                resp_pkt.put_u8(0); // FRAG = 0 (no fragmentation in response)

                match resp_src.ip() {
                    IpAddr::V4(ipv4) => {
                        resp_pkt.put_u8(1);
                        resp_pkt.extend_from_slice(&ipv4.octets());
                    }
                    IpAddr::V6(ipv6) => {
                        resp_pkt.put_u8(4);
                        resp_pkt.extend_from_slice(&ipv6.octets());
                    }
                }
                resp_pkt.put_u16(resp_src.port());
                resp_pkt.extend_from_slice(&resp_buf[..resp_len]);

                if let Err(e) = udp_sock.send_to(&resp_pkt, client_addr).await {
                    eprintln!("UDP send_to client failed: {}", e);
                }
            }
            _ => {}
        }
    }
}
