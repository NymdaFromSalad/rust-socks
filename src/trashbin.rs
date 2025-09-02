use tokio::net::{TcpStream, UdpSocket};
use tokio::io::{AsyncReadExt};
use tokio::select;
use tokio::time::{timeout, Duration};
use std::net::{SocketAddr, IpAddr};
use std::error::Error;
use bytes::{BytesMut, BufMut};
use std::sync::{Arc};
use tokio::sync::Notify;
use std::collections::HashMap;
//use std::hash::{Hash};
use tokio::sync::Mutex;

use crate::server::structures::fragbuff::FragBuffer;
use crate::server::structures::socksaddr::SocksAddr;

use crate::server::tcp::send_reply;

pub async fn handle_udp_associate(mut client_stream: TcpStream) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    // Bind UDP socket on 0.0.0.0 with ephemeral port
    let udp_socket = UdpSocket::bind("0.0.0.0:0").await?;
    let local_addr = udp_socket.local_addr()?;

    // Send reply to client with UDP socket info
    send_reply(&mut client_stream, 0, &SocksAddr::Ip(local_addr.ip()), local_addr.port()).await?;

    // Get client's TCP peer addr (IP)
    // let client_addr = client_stream.peer_addr()?;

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
    udp_relay(udp_socket, shutdown_notify).await?;

    Ok(())
}

// SOCKS5 UDP relay task with fragmentation support
pub async fn udp_relay(udp_sock: UdpSocket, shutdown_notify: Arc<Notify>) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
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
                // Standart procedure, no need to print line
                // println!("TCP connection closed, shutting down UDP relay");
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
                    // let key = (addr, dst_addr.to_socket_addr(dst_port).await?, frag);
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

pub async fn forward_udp_packet(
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
