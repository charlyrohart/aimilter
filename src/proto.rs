//! Milter wire protocol (version 6) as spoken by both Sendmail and Postfix.
//!
//! Header and body bytes are kept exactly as received: DKIM signatures cover
//! the raw bytes, so nothing here may convert them to text.

use std::io;
use std::net::IpAddr;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const VERSION: u32 = 6;
/// Largest packet accepted. MTAs send body chunks of at most 64 KiB unless a
/// milter asks for more, which this one does not.
const MAX_PACKET: usize = 1024 * 1024;

/// Modifications the milter may request (SMFIF_*).
pub mod actions {
    pub const ADD_HEADERS: u32 = 0x01;
    pub const CHANGE_HEADERS: u32 = 0x10;
}

/// Protocol behaviour flags (SMFIP_*).
pub mod flags {
    pub const NR_HEADER: u32 = 0x80;
    pub const NO_UNKNOWN: u32 = 0x100;
    pub const SKIP: u32 = 0x400;
    pub const NR_HELO: u32 = 0x2000;
    pub const NR_RCPT: u32 = 0x8000;
    pub const NR_DATA: u32 = 0x1_0000;
    pub const NR_EOH: u32 = 0x4_0000;
    /// Header values keep the whitespace that follows the colon.
    pub const HEADER_LEADING_SPACE: u32 = 0x10_0000;
}

#[derive(Debug, PartialEq)]
pub enum Client {
    Unknown,
    Local,
    Ip(IpAddr),
}

#[derive(Debug, PartialEq)]
pub enum Command {
    Negotiate { version: u32, actions: u32, protocol: u32 },
    Macros(Vec<(String, String)>),
    Connect { client: Client },
    Helo(String),
    Mail(String),
    Rcpt(String),
    Data,
    Header { name: Vec<u8>, value: Vec<u8> },
    EndOfHeaders,
    Body(Vec<u8>),
    /// End of message; may carry a last body chunk.
    EndOfMessage(Vec<u8>),
    Abort,
    Quit,
    /// The MTA reuses this connection for another SMTP client.
    QuitNewConnection,
    UnknownSmtp,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Reply {
    Negotiate { version: u32, actions: u32, protocol: u32 },
    Continue,
    Accept,
    Discard,
    /// Send no more body chunks.
    Skip,
    /// Still working: restarts the MTA's timeout.
    Progress,
    /// Complete SMTP reply such as `550 5.7.1 text`.
    Smtp(String),
    InsertHeader { index: u32, name: String, value: String },
    /// `index` counts from 1 among headers with the same name.
    DeleteHeader { index: u32, name: String },
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

/// Reads one command. `None` means the MTA closed the connection cleanly.
pub async fn read_command<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Option<Command>> {
    let mut length = [0u8; 4];
    if reader.read(&mut length[..1]).await? == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut length[1..]).await?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > MAX_PACKET {
        return Err(invalid("milter packet length out of range"));
    }
    let code = reader.read_u8().await?;
    let mut data = vec![0u8; length - 1];
    reader.read_exact(&mut data).await?;
    parse(code, data).map(Some)
}

fn u32_at(data: &[u8], at: usize) -> io::Result<u32> {
    data.get(at..at + 4)
        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| invalid("short negotiation packet"))
}

/// Splits off the bytes before the next NUL.
fn take_str<'a>(data: &mut &'a [u8]) -> io::Result<&'a [u8]> {
    let end = data.iter().position(|b| *b == 0).ok_or_else(|| invalid("missing NUL terminator"))?;
    let (head, tail) = data.split_at(end);
    *data = &tail[1..];
    Ok(head)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// First NUL-terminated argument with the angle brackets removed.
fn address(mut data: &[u8]) -> io::Result<String> {
    let raw = text(take_str(&mut data)?);
    let trimmed = raw.trim();
    Ok(trimmed.strip_prefix('<').and_then(|a| a.strip_suffix('>')).unwrap_or(trimmed).to_owned())
}

fn parse_connect(mut data: &[u8]) -> io::Result<Command> {
    take_str(&mut data)?; // host name as seen by the MTA
    let family = *data.first().ok_or_else(|| invalid("missing address family"))?;
    let client = match family {
        b'4' | b'6' => {
            let mut rest = data.get(3..).ok_or_else(|| invalid("short connect packet"))?;
            let addr = text(take_str(&mut rest)?);
            // Sendmail prefixes IPv6 addresses, Postfix does not.
            let addr = match addr.get(..5) {
                Some(prefix) if prefix.eq_ignore_ascii_case("ipv6:") => &addr[5..],
                _ => &addr,
            };
            match addr.parse::<IpAddr>() {
                Ok(ip) => Client::Ip(ip.to_canonical()),
                Err(_) => Client::Unknown,
            }
        }
        b'L' => Client::Local,
        _ => Client::Unknown,
    };
    Ok(Command::Connect { client })
}

fn parse(code: u8, data: Vec<u8>) -> io::Result<Command> {
    let mut rest = data.as_slice();
    Ok(match code {
        b'O' => Command::Negotiate {
            version: u32_at(rest, 0)?,
            actions: u32_at(rest, 4)?,
            protocol: u32_at(rest, 8)?,
        },
        b'D' => {
            rest = rest.get(1..).ok_or_else(|| invalid("empty macro packet"))?;
            let mut macros = Vec::new();
            while !rest.is_empty() {
                let name = text(take_str(&mut rest)?);
                let value = text(take_str(&mut rest)?);
                macros.push((name.trim_matches(['{', '}']).to_owned(), value));
            }
            Command::Macros(macros)
        }
        b'C' => parse_connect(rest)?,
        b'H' => Command::Helo(text(take_str(&mut rest)?)),
        b'M' => Command::Mail(address(rest)?),
        b'R' => Command::Rcpt(address(rest)?),
        b'T' => Command::Data,
        b'L' => {
            let name = take_str(&mut rest)?.to_vec();
            let value = take_str(&mut rest)?.to_vec();
            Command::Header { name, value }
        }
        b'N' => Command::EndOfHeaders,
        b'B' => Command::Body(data),
        b'E' => Command::EndOfMessage(data),
        b'A' => Command::Abort,
        b'Q' => Command::Quit,
        b'K' => Command::QuitNewConnection,
        b'U' => Command::UnknownSmtp,
        _ => return Err(invalid("unknown milter command")),
    })
}

fn push_str(out: &mut Vec<u8>, value: &str) {
    out.extend(value.bytes().filter(|b| *b != 0));
    out.push(0);
}

impl Reply {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![0u8; 4];
        match self {
            Reply::Negotiate { version, actions, protocol } => {
                out.push(b'O');
                for value in [version, actions, protocol] {
                    out.extend_from_slice(&value.to_be_bytes());
                }
            }
            Reply::Continue => out.push(b'c'),
            Reply::Accept => out.push(b'a'),
            Reply::Discard => out.push(b'd'),
            Reply::Skip => out.push(b's'),
            Reply::Progress => out.push(b'p'),
            Reply::Smtp(line) => {
                out.push(b'y');
                push_str(&mut out, line);
            }
            Reply::InsertHeader { index, name, value } => {
                out.push(b'i');
                out.extend_from_slice(&index.to_be_bytes());
                push_str(&mut out, name);
                push_str(&mut out, value);
            }
            Reply::DeleteHeader { index, name } => {
                out.push(b'm');
                out.extend_from_slice(&index.to_be_bytes());
                push_str(&mut out, name);
                push_str(&mut out, "");
            }
        }
        let length = (out.len() - 4) as u32;
        out[..4].copy_from_slice(&length.to_be_bytes());
        out
    }
}

pub async fn write_replies<W: AsyncWrite + Unpin>(writer: &mut W, replies: &[Reply]) -> io::Result<()> {
    let bytes: Vec<u8> = replies.iter().flat_map(Reply::encode).collect();
    writer.write_all(&bytes).await?;
    writer.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_bytes_are_preserved() {
        let parsed = parse(b'L', b"Subject\0 caf\xe9\n\tfolded\0".to_vec()).unwrap();
        assert_eq!(parsed, Command::Header { name: b"Subject".to_vec(), value: b" caf\xe9\n\tfolded".to_vec() });
    }

    #[test]
    fn connect_accepts_both_ipv6_spellings() {
        let expected = Command::Connect { client: Client::Ip("2001:db8::1".parse().unwrap()) };
        assert_eq!(parse(b'C', b"mx\x006\0\x19IPv6:2001:db8::1\0".to_vec()).unwrap(), expected);
        assert_eq!(parse(b'C', b"mx\x006\0\x192001:db8::1\0".to_vec()).unwrap(), expected);
    }

    #[test]
    fn mapped_ipv4_is_canonical() {
        let expected = Command::Connect { client: Client::Ip("192.0.2.1".parse().unwrap()) };
        assert_eq!(parse(b'C', b"mx\x006\0\x19::ffff:192.0.2.1\0".to_vec()).unwrap(), expected);
    }

    #[test]
    fn null_sender_and_esmtp_arguments() {
        assert_eq!(parse(b'M', b"<>\0".to_vec()).unwrap(), Command::Mail(String::new()));
        assert_eq!(parse(b'M', b"<a@b.example>\0SIZE=10\0".to_vec()).unwrap(), Command::Mail("a@b.example".into()));
    }

    #[test]
    fn malformed_packets_are_errors_not_panics() {
        for code in 0..=255u8 {
            for data in [&b""[..], b"x", b"\0", b"mx\x004", b"mx\x004\0\x19"] {
                let _ = parse(code, data.to_vec());
            }
        }
        assert!(parse(b'O', vec![0; 11]).is_err());
        assert!(parse(b'L', b"NoTerminator".to_vec()).is_err());
    }

    #[test]
    fn replies_carry_their_length() {
        assert_eq!(Reply::Continue.encode(), [0, 0, 0, 1, b'c']);
        let reply = Reply::DeleteHeader { index: 2, name: "X".into() }.encode();
        assert_eq!(reply, [0, 0, 0, 8, b'm', 0, 0, 0, 2, b'X', 0, 0]);
    }
}
