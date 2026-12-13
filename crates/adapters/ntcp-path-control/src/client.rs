//! Blocking client of the control socket (used by `ntcp-pathctl`).

use crate::protocol::{self, LENGTH_PREFIX, MAX_RESPONSE_BODY, Request, Response, Status};
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(crate::server::FRAME_SECONDS + 1);

pub struct Client { stream: UnixStream }

#[derive(Debug)]
pub enum ClientError { Io(io::Error), Protocol, Status(Status) }

impl From<io::Error> for ClientError {
    fn from(error: io::Error) -> Self { Self::Io(error) }
}

impl Client {
    pub fn connect(path: &Path) -> io::Result<Self> {
        let stream = UnixStream::connect(path)?;
        stream.set_read_timeout(Some(TIMEOUT))?;
        stream.set_write_timeout(Some(TIMEOUT))?;
        Ok(Self { stream })
    }

    /// Send one request and read its reply; if the server refused at accept
    /// (`Unauthorized`, `Busy`) and closed early, still read the reply.
    pub fn call(&mut self, request: &Request) -> Result<Response, ClientError> {
        let frame = protocol::encode_request(request).map_err(ClientError::Status)?;
        match self.stream.write_all(&frame) {
            Ok(()) => self.read_response(),
            Err(e) if matches!(e.kind(), io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset) => {
                match self.read_response() { Err(ClientError::Io(_)) => Err(ClientError::Io(e)), other => other }
            }
            Err(e) => Err(e.into()),
        }
    }

    pub fn read_response(&mut self) -> Result<Response, ClientError> {
        let mut prefix = [0u8; LENGTH_PREFIX];
        self.stream.read_exact(&mut prefix)?;
        let len = u32::from_be_bytes(prefix) as usize;
        if len > MAX_RESPONSE_BODY { return Err(ClientError::Protocol); }
        let mut body = vec![0; len];
        self.stream.read_exact(&mut body)?;
        protocol::decode_response(&body).ok_or(ClientError::Protocol)
    }

    pub fn ok(&mut self, request: &Request) -> Result<String, ClientError> {
        let r = self.call(request)?;
        if r.status != Status::Ok { return Err(ClientError::Status(r.status)); }
        Ok(r.body)
    }
}
