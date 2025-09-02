pub mod structures;
pub mod tcp;

use std::net::IpAddr;
use std::error::Error;
use tokio::net::TcpStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::server::structures::socksaddr::SocksAddr;

use crate::trashbin::{
    handle_udp_associate
};

use crate::server::tcp::{send_reply, handle_connect, handle_bind};

pub async fn handle_socks5(mut stream: TcpStream) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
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