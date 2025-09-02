use std::net::{SocketAddr, IpAddr};
use std::error::Error;
use bytes::BytesMut;
use bytes::BufMut;

#[derive(Debug)]
pub enum SocksAddr {
    Ip(std::net::IpAddr),
    Domain(String),
}

impl SocksAddr {
    pub fn write_to(&self, buf: &mut BytesMut) {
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

    pub async fn to_socket_addr(&self, port: u16) -> Result<SocketAddr, Box<dyn Error + Send + Sync + 'static>> {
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