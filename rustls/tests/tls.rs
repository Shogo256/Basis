// SPDX-License-Identifier: AGPL-3.0-only
//! TLS 1.3 with Basis's provider: an ML-DSA-65 certificate chain (a CA and
//! the server's certificate it signs, made by OpenSSL) and X25519MLKEM768 or
//! MLKEM768 key exchange, between two rustls ends and
//! against OpenSSL 3.5's s_server and s_client both ways. The OpenSSL parts
//! are skipped when `openssl` lacks ML-DSA.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConfig, ServerConnection};

struct Pki {
    dir: PathBuf,
    ca: CertificateDer<'static>,
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
}

fn openssl(dir: &Path, args: &[&str]) -> bool {
    Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// An ML-DSA-65 CA and the ML-DSA-65 certificate for "localhost" it signs,
/// by OpenSSL; None if this OpenSSL has no ML-DSA.
fn pki() -> Option<Pki> {
    let dir = std::env::temp_dir().join(format!("basis-rustls-{}-{}", std::process::id(), rand_suffix()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("leaf.ext"), "basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:localhost\n").unwrap();
    let ok = openssl(&dir, &["req", "-x509", "-newkey", "ML-DSA-65", "-nodes", "-days", "1", "-subj", "/CN=Basis test CA",
                             "-keyout", "ca.key", "-out", "ca.pem"])
        && openssl(&dir, &["req", "-new", "-newkey", "ML-DSA-65", "-nodes", "-subj", "/CN=localhost",
                           "-keyout", "key.pem", "-out", "leaf.csr"])
        && openssl(&dir, &["x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-days", "1",
                           "-extfile", "leaf.ext", "-out", "cert.pem"]);
    if !ok {
        eprintln!("skipped: openssl cannot make ML-DSA-65 certificates");
        return None;
    }
    let ca = CertificateDer::from_pem_file(dir.join("ca.pem")).unwrap();
    let cert = CertificateDer::from_pem_file(dir.join("cert.pem")).unwrap();
    let key = PrivateKeyDer::from_pem_file(dir.join("key.pem")).unwrap();
    Some(Pki { dir, ca, cert, key })
}

/// A name of its own for each test's directory, the tests running at once.
fn rand_suffix() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

fn provider_with(groups: &[&'static dyn SupportedKxGroup]) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider { kx_groups: groups.to_vec(), ..basis_rustls::provider() })
}

fn server_config(pki: &Pki, provider: Arc<CryptoProvider>) -> Arc<ServerConfig> {
    Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![pki.cert.clone(), pki.ca.clone()], pki.key.clone_key())
            .unwrap(),
    )
}

fn client_config(pki: &Pki, provider: Arc<CryptoProvider>) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(pki.ca.clone()).unwrap();
    Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// Everything `from` has to send, read by `to` (read_tls takes a bounded
/// amount at a time) and processed.
fn send(from: &mut dyn FnMut(&mut Vec<u8>), to: &mut dyn FnMut(&mut &[u8])) -> bool {
    let mut buf = Vec::new();
    from(&mut buf);
    let mut rest = &buf[..];
    while !rest.is_empty() {
        to(&mut rest);
    }
    !buf.is_empty()
}

/// Move records between the two ends until neither has more to say.
fn pump(client: &mut ClientConnection, server: &mut ServerConnection) {
    for _ in 0..20 {
        let c = &mut *client;
        let s = &mut *server;
        let mut moved = send(&mut |b| while c.wants_write() { c.write_tls(b).unwrap(); },
                             &mut |r| { s.read_tls(r).unwrap(); s.process_new_packets().unwrap(); });
        moved |= send(&mut |b| while s.wants_write() { s.write_tls(b).unwrap(); },
                      &mut |r| { c.read_tls(r).unwrap(); c.process_new_packets().unwrap(); });
        if !moved && !c.is_handshaking() && !s.is_handshaking() {
            return;
        }
    }
}

fn handshake(pki: &Pki, group: &'static dyn SupportedKxGroup) {
    let provider = provider_with(&[group]);
    let mut server = ServerConnection::new(server_config(pki, provider.clone())).unwrap();
    let mut client =
        ClientConnection::new(client_config(pki, provider), ServerName::try_from("localhost").unwrap()).unwrap();
    client.writer().write_all(b"hello from the client").unwrap();
    pump(&mut client, &mut server);
    assert!(!client.is_handshaking() && !server.is_handshaking());
    assert_eq!(client.negotiated_key_exchange_group().unwrap().name(), group.name());
    assert_eq!(server.negotiated_key_exchange_group().unwrap().name(), group.name());
    let mut got = vec![0u8; 21];
    server.reader().read_exact(&mut got).unwrap();
    assert_eq!(&got, b"hello from the client");
}

#[test]
fn rustls_to_rustls_with_an_ml_dsa_certificate() {
    let Some(pki) = pki() else { return };
    handshake(&pki, basis_rustls::X25519_MLKEM768);
    handshake(&pki, basis_rustls::MLKEM768);
    let _ = std::fs::remove_dir_all(&pki.dir);
}

#[test]
fn a_malformed_key_share_is_refused() {
    for group in [basis_rustls::MLKEM768, basis_rustls::X25519_MLKEM768] {
        // Short, and of the right length but not a valid ML-KEM key (its
        // coefficients all 0xfff, above q).
        assert!(group.start_and_complete(&[1, 2, 3]).is_err());
        let len = if group.name() == NamedGroup::MLKEM768 { 1184 } else { 1184 + 32 };
        assert!(group.start_and_complete(&vec![0xff; len]).is_err());
        let ours = group.start().unwrap();
        assert!(ours.complete(&[0u8; 10]).is_err());
    }
}

/// A port nothing listens on.
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn connect_retrying(port: u16) -> TcpStream {
    let start = Instant::now();
    loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(s) => return s,
            Err(e) if start.elapsed() < Duration::from_secs(10) => {
                let _ = e;
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => panic!("no server on {port}: {e}"),
        }
    }
}

fn openssl_server(dir: &Path, port: u16, group: &str) -> std::process::Child {
    Command::new("openssl")
        .args(["s_server", "-accept", &format!("127.0.0.1:{port}"), "-cert", "cert.pem", "-cert_chain", "ca.pem", "-key", "key.pem",
               "-tls1_3", "-groups", group, "-www", "-naccept", "1"])
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

#[test]
fn rustls_client_to_openssl_server() {
    let Some(pki) = pki() else { return };
    for (name, group) in [("X25519MLKEM768", basis_rustls::X25519_MLKEM768), ("MLKEM768", basis_rustls::MLKEM768)] {
        let port = free_port();
        let mut server = openssl_server(&pki.dir, port, name);
        let tcp = connect_retrying(port);
        tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let conn = ClientConnection::new(client_config(&pki, provider_with(&[group])), ServerName::try_from("localhost").unwrap())
            .unwrap();
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        tls.write_all(b"GET / HTTP/1.0\r\n\r\n").unwrap();
        // The page, to its end (s_server keeps the connection open).
        let mut page = String::new();
        let mut reader = BufReader::new(&mut tls);
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            page.push_str(&line);
            if line.contains("</HTML>") {
                break;
            }
            line.clear();
        }
        drop(reader);
        assert_eq!(tls.conn.negotiated_key_exchange_group().unwrap().name(), group.name(), "{name}");
        // s_server's -www page reports what it negotiated.
        assert!(page.contains("TLSv1.3"), "{name}: {page}");
        let _ = server.kill();
        let _ = server.wait();
    }
    let _ = std::fs::remove_dir_all(&pki.dir);
}

#[test]
fn openssl_client_to_rustls_server() {
    let Some(pki) = pki() else { return };
    for (name, group) in [("X25519MLKEM768", basis_rustls::X25519_MLKEM768), ("MLKEM768", basis_rustls::MLKEM768)] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let config = server_config(&pki, provider_with(&[group]));
        let served = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let conn = ServerConnection::new(config).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            let mut line = String::new();
            BufReader::new(&mut tls).read_line(&mut line).unwrap();
            tls.write_all(format!("rustls heard: {line}").as_bytes()).unwrap();
            tls.conn.send_close_notify();
            let _ = tls.flush();
            tls.conn.negotiated_key_exchange_group().unwrap().name()
        });
        let mut client = Command::new("openssl")
            .args(["s_client", "-connect", &format!("127.0.0.1:{port}"), "-servername", "localhost", "-tls1_3",
                   "-groups", name, "-CAfile", "ca.pem", "-verify_return_error", "-ign_eof"])
            .current_dir(&pki.dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        client.stdin.take().unwrap().write_all(b"hello from openssl\n").unwrap();
        let out = client.wait_with_output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("rustls heard: hello from openssl"), "{name}: {stdout}");
        assert!(stdout.contains("Verify return code: 0"), "{name}: {stdout}");
        assert!(stdout.contains(&format!("Negotiated TLS1.3 group: {name}")), "{name}: {stdout}");
        assert_eq!(served.join().unwrap(), group.name());
    }
    let _ = std::fs::remove_dir_all(&pki.dir);
}
