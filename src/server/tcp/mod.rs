use tokio::net::{TcpListener, TcpStream};
use tokio::io::AsyncWriteExt;
use tokio::time::{timeout, Duration};
use std::net::IpAddr;
use std::error::Error;
use bytes::{BytesMut, BufMut};

use crate::server::structures::socksaddr::SocksAddr;


pub async fn send_reply(stream: &mut TcpStream, rep: u8, bnd_addr: &SocksAddr, bnd_port: u16) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    let mut buf = BytesMut::with_capacity(10 + 255);
    buf.put_u8(5);
    buf.put_u8(rep);
    buf.put_u8(0); // RSV
    bnd_addr.write_to(&mut buf);
    buf.put_u16(bnd_port);
    stream.write_all(&buf).await?;
    Ok(())
}

pub async fn handle_connect(mut client_stream: TcpStream, dest_addr: SocksAddr, dest_port: u16) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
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

pub async fn handle_bind(mut client_stream: TcpStream, _dest_addr: SocksAddr, _dest_port: u16) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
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