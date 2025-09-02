use tokio::net::TcpListener;
use std::error::Error;

mod server;
use crate::server::handle_socks5;

mod trashbin;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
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

