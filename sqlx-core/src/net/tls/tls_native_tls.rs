use std::io::{self, Read, Write};

use crate::io::ReadBuf;
use crate::net::tls::util::StdSocket;
use crate::net::tls::TlsConfig;
use crate::net::Socket;
use crate::Error;

use native_tls::{HandshakeError, Identity};
use std::task::{Context, Poll};

pub struct NativeTlsSocket<S: Socket> {
    stream: native_tls::TlsStream<StdSocket<S>>,
}

impl<S: Socket> Socket for NativeTlsSocket<S> {
    fn try_read(&mut self, buf: &mut dyn ReadBuf) -> io::Result<usize> {
        self.stream.read(buf.init_mut())
    }

    fn try_write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.write(buf)
    }

    fn poll_read_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream.get_mut().poll_ready(cx)
    }

    fn poll_write_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream.get_mut().poll_ready(cx)
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.stream.shutdown() {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.stream.get_mut().poll_ready(cx),
            ready => Poll::Ready(ready),
        }
    }
}

pub async fn handshake<S: Socket>(
    socket: S,
    config: TlsConfig<'_>,
) -> crate::Result<NativeTlsSocket<S>> {
    let mut builder = native_tls::TlsConnector::builder();

    builder
        .danger_accept_invalid_certs(config.accept_invalid_certs)
        .danger_accept_invalid_hostnames(config.accept_invalid_hostnames);

    if let Some(root_cert_path) = config.root_cert_path {
        let data = root_cert_path.data().await?;
        let certs = pem_certificates(&data);

        if certs.is_empty() {
            return Err(Error::Tls(
                format!("no certificates found in {root_cert_path}").into(),
            ));
        }

        // As in libpq, sslrootcert replaces the system roots: with them, any publicly trusted
        // certificate would pass verify-ca, which skips the host name.
        builder.disable_built_in_roots(true);

        for cert in certs {
            builder
                .add_root_certificate(native_tls::Certificate::from_pem(cert).map_err(Error::tls)?);
        }
    }

    // authentication using user's key-file and its associated certificate
    if let (Some(cert_path), Some(key_path)) = (config.client_cert_path, config.client_key_path) {
        let cert_path = cert_path.data().await?;
        let key_path = key_path.data().await?;
        let identity = Identity::from_pkcs8(&cert_path, &key_path).map_err(Error::tls)?;
        builder.identity(identity);
    }

    let connector = builder.build().map_err(Error::tls)?;

    let mut mid_handshake = match connector.connect(config.hostname, StdSocket::new(socket)) {
        Ok(tls_stream) => return Ok(NativeTlsSocket { stream: tls_stream }),
        Err(HandshakeError::Failure(e)) => return Err(Error::tls(e)),
        Err(HandshakeError::WouldBlock(mid_handshake)) => mid_handshake,
    };

    loop {
        mid_handshake.get_mut().ready().await?;

        match mid_handshake.handshake() {
            Ok(tls_stream) => return Ok(NativeTlsSocket { stream: tls_stream }),
            Err(HandshakeError::Failure(e)) => return Err(Error::tls(e)),
            Err(HandshakeError::WouldBlock(mid_handshake_)) => {
                mid_handshake = mid_handshake_;
            }
        }
    }
}

// `Certificate::from_pem` reads only the first certificate of a bundle with OpenSSL and rejects a
// bundle with Security.framework, so each certificate is passed to it on its own.
fn pem_certificates(data: &[u8]) -> Vec<&[u8]> {
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const END: &[u8] = b"-----END CERTIFICATE-----";

    // OpenSSL, and so libpq, skips a UTF-8 byte order mark at the start of the file.
    let data = data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data);
    let mut certs = Vec::new();
    let mut from = 0;

    while let Some(start) = find_line(data, from, BEGIN) {
        // An unterminated block is kept so that `from_pem` reports it.
        let end = find(&data[start..], END).map_or(data.len(), |end| start + end + END.len());
        certs.push(&data[start..end]);
        from = end;
    }

    certs
}

// A BEGIN marker counts only at the start of a line, as for OpenSSL and rustls: a certificate
// whose BEGIN line is commented out is not trusted.
fn find_line(data: &[u8], mut from: usize, marker: &[u8]) -> Option<usize> {
    while let Some(at) = find(&data[from..], marker).map(|at| from + at) {
        if at == 0 || data[at - 1] == b'\n' {
            return Some(at);
        }
        from = at + 1;
    }
    None
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_certificate_of_a_bundle_is_used() {
        let ca = include_bytes!("../../../../tests/certs/ca.crt");
        let server = include_bytes!("../../../../tests/certs/server.crt");
        let bundle = [&b"# comment\n"[..], server, ca].concat();
        let der = |pem: &[u8]| {
            native_tls::Certificate::from_pem(pem)
                .unwrap()
                .to_der()
                .unwrap()
        };

        let certs: Vec<_> = pem_certificates(&bundle).into_iter().map(der).collect();

        assert_eq!(certs, [der(server), der(ca)]);
    }

    #[test]
    fn a_certificate_whose_begin_line_is_commented_out_is_skipped() {
        let ca = include_bytes!("../../../../tests/certs/ca.crt");
        let server = include_bytes!("../../../../tests/certs/server.crt");
        let bundle = [&b"#"[..], server, &b"  "[..], server, ca].concat();
        let der = |pem: &[u8]| {
            native_tls::Certificate::from_pem(pem)
                .unwrap()
                .to_der()
                .unwrap()
        };

        let certs: Vec<_> = pem_certificates(&bundle).into_iter().map(der).collect();

        assert_eq!(certs, [der(ca)]);
    }

    #[test]
    fn a_file_that_starts_with_a_byte_order_mark_is_read() {
        let ca = include_bytes!("../../../../tests/certs/ca.crt");
        let file = [&b"\xEF\xBB\xBF"[..], ca].concat();
        let der = |pem: &[u8]| {
            native_tls::Certificate::from_pem(pem)
                .unwrap()
                .to_der()
                .unwrap()
        };

        let certs: Vec<_> = pem_certificates(&file).into_iter().map(der).collect();

        assert!(certs == [der(ca)], "{} certificate(s) read", certs.len());
    }
}
