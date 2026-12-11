//! Blocking client of the control socket (used by `ntcp-pathctl`).

use crate::protocol::{self, LENGTH_PREFIX, MAX_RESPONSE_BODY, Request, Response, Status};
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(crate::server::FRAME_SECONDS + 1);

pub struct Client {
    stream: UnixStream,
}

#[derive(Debug)]
pub enum ClientError {
    Io(io::Error),
    Protocol,
    Status(Status),
}

impl From<io::Error> for ClientError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl Client {
    pub fn connect(path: &Path) -> io::Result<Self> {
        let stream = UnixStream::connect(path)?;
        stream.set_read_timeout(Some(TIMEOUT))?;
        stream.set_write_timeout(Some(TIMEOUT))?;
        Ok(Self { stream })
    }

    /// Send one request and read its reply. A server refusing at accept
    /// (`Unauthorized`, `Busy`) replies and closes before reading, so a
    /// `BrokenPipe` / `ConnectionReset` write still reads the delivered reply.
    pub fn call(&mut self, request: &Request) -> Result<Response, ClientError> {
        match self.stream.write_all(&protocol::encode_request(request)) {
            Ok(()) => self.read_response(),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                ) =>
            {
                match self.read_response() {
                    Err(ClientError::Io(_)) => Err(ClientError::Io(error)),
                    other => other,
                }
            }
            Err(error) => Err(error.into()),
        }
    }

    pub fn read_response(&mut self) -> Result<Response, ClientError> {
        let mut prefix = [0u8; LENGTH_PREFIX];
        self.stream.read_exact(&mut prefix)?;
        let len = u32::from_be_bytes(prefix) as usize;
        if len > MAX_RESPONSE_BODY {
            return Err(ClientError::Protocol);
        }
        let mut body = vec![0; len];
        self.stream.read_exact(&mut body)?;
        protocol::decode_response(&body).ok_or(ClientError::Protocol)
    }

    pub fn ok(&mut self, request: &Request) -> Result<String, ClientError> {
        let response = self.call(request)?;
        if response.status != Status::Ok {
            return Err(ClientError::Status(response.status));
        }
        Ok(response.body)
    }
}
