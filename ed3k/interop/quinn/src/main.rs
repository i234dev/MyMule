//! quinnpeer: independent ed3k transport peer on quinn + rustls (QUIC v1, TLS 1.3, RFC 7250 raw keys).
//!
//! Written independently of the Go code. Profile (Protocol.md 4.1): ALPN "ed3k/1", no SNI,
//! X25519 only, Ed25519 only, raw public keys in both directions, mutual authentication, no
//! tickets. After the handshake it checks what was negotiated (not just that it finished) and
//! writes a JSON report; see ../README.md.
//!
//! rustls does not expose the negotiated certificate types or key-exchange group after the
//! handshake, so those two are INFERRED, and the report says so ("inferred"): both resolvers and
//! verifiers are raw-public-key-only (a peer without RPK makes rustls fail the handshake), the
//! provider offers X25519 only, and the peer's certificate is checked to be a bare 44-byte
//! Ed25519 SubjectPublicKeyInfo (an X.509 certificate would be larger and fail the prefix check).

use std::fmt::Write as _;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::Signer as _;
use quinn::crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, SignatureAlgorithm,
    SignatureScheme,
};

const ALPN: &[u8] = b"ed3k/1";
/// DER prefix of an Ed25519 SubjectPublicKeyInfo; 32 key bytes follow.
const SPKI_PREFIX: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];

// ---------------------------------------------------------------- report

#[derive(Default)]
struct Report {
    ok: bool,
    error: String,
    alpn: String,
    curve: String,
    peer_pub: String,
    peer_node_id: String,
    cert_type_server: String,
    cert_type_client: String,
    version: String,
    role: String,
    neg: String,
    handshake_complete: bool,
    close: String,
}

fn hex(b: &[u8]) -> String {
    let mut s = String::new();
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

fn unhex(s: &str, n: usize) -> Option<Vec<u8>> {
    if s.len() != 2 * n || !s.is_ascii() {
        return None;
    }
    (0..n).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()).collect()
}

fn js(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

impl Report {
    fn fail(&mut self, msg: impl Into<String>) {
        if self.error.is_empty() {
            self.error = msg.into();
        }
        self.ok = false;
    }

    fn write(&self, path: &str) {
        let mut s = String::from("{\n");
        let _ = writeln!(s, "  \"ok\": {},", self.ok);
        let _ = writeln!(s, "  \"error\": {},", js(if self.ok { "" } else if self.error.is_empty() { "unknown failure" } else { &self.error }));
        let _ = writeln!(s, "  \"alpn\": {},", js(&self.alpn));
        let _ = writeln!(s, "  \"curve\": {},", js(&self.curve));
        let _ = writeln!(s, "  \"peer_pub\": {},", js(&self.peer_pub));
        let _ = writeln!(s, "  \"peer_node_id\": {},", js(&self.peer_node_id));
        let _ = writeln!(s, "  \"cert_type_server\": {},", js(&self.cert_type_server));
        let _ = writeln!(s, "  \"cert_type_client\": {},", js(&self.cert_type_client));
        let _ = writeln!(s, "  \"version\": {},", js(&self.version));
        let _ = writeln!(s, "  \"peer\": \"quinn\",");
        let _ = writeln!(s, "  \"role\": {},", js(&self.role));
        let _ = writeln!(s, "  \"neg\": {},", js(&self.neg));
        let _ = writeln!(s, "  \"handshake_complete\": {},", self.handshake_complete);
        let _ = writeln!(s, "  \"close\": {},", js(&self.close));
        let _ = writeln!(s, "  \"inferred\": [\"cert_type_server\", \"cert_type_client\", \"curve\"],");
        let _ = writeln!(s, "  \"rustls\": \"0.23.48\",\n  \"quinn\": \"0.11.12\"");
        s.push_str("}\n");
        if let Err(e) = std::fs::write(path, s) {
            eprintln!("quinnpeer: cannot write report {path}: {e}");
        }
    }
}

// ---------------------------------------------------------------- keys

/// node ID = BLAKE3 derive_key("ed3k v1 node id", pub)[0..16)
fn node_id(pubkey: &[u8; 32]) -> String {
    let k = blake3::derive_key("ed3k v1 node id", pubkey);
    hex(&k[..16])
}

fn load_seed(path: &str) -> Result<[u8; 32], String> {
    let b = std::fs::read(path).map_err(|e| format!("cannot read key file {path}: {e}"))?;
    if b.len() == 32 {
        return Ok(b.try_into().unwrap());
    }
    let t = String::from_utf8(b).map_err(|_| "key file is neither 32 raw bytes nor 64 hex characters".to_string())?;
    let v = unhex(t.trim(), 32).ok_or("key file is neither 32 raw bytes nor 64 hex characters")?;
    Ok(v.try_into().unwrap())
}

fn spki_of(pubkey: &[u8; 32]) -> Vec<u8> {
    let mut v = SPKI_PREFIX.to_vec();
    v.extend_from_slice(pubkey);
    v
}

/// Raw Ed25519 key out of a bare SubjectPublicKeyInfo. Rejects anything else (X.509, other
/// algorithms, undecodable or small-order points).
fn pub_of_spki(der: &[u8]) -> Result<[u8; 32], String> {
    if der.len() != 44 || der[..12] != SPKI_PREFIX {
        return Err(format!("peer sent {} bytes that are not a bare Ed25519 SubjectPublicKeyInfo", der.len()));
    }
    let k: [u8; 32] = der[12..].try_into().unwrap();
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&k).map_err(|e| format!("invalid Ed25519 key: {e}"))?;
    if vk.is_weak() {
        return Err("Ed25519 key of small order".into());
    }
    Ok(k)
}

#[derive(Debug)]
struct EdKey {
    sk: ed25519_dalek::SigningKey,
    spki: Vec<u8>,
}

#[derive(Debug)]
struct EdSigner(ed25519_dalek::SigningKey);

impl SigningKey for EdKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&SignatureScheme::ED25519) {
            Some(Box::new(EdSigner(self.sk.clone())))
        } else {
            None
        }
    }
    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki.as_slice()))
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

impl Signer for EdSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.0.sign(message).to_bytes().to_vec())
    }
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

// ---------------------------------------------------------------- verification

#[derive(Default, Debug)]
struct Seen {
    peer: Option<[u8; 32]>,
    mismatch: bool,
    bad_key: Option<String>,
}

#[derive(Debug)]
struct Verifier {
    expect: Option<[u8; 32]>,
    seen: Arc<Mutex<Seen>>,
    /// negative mode "x509": do not ask for raw public keys
    offer_x509: bool,
    /// negative mode "extra-sigalgs"
    extra_sigalgs: bool,
}

impl Verifier {
    /// Identity decision, made during the handshake: a wrong server is rejected before a client
    /// sends its own key (Protocol.md 4.1).
    fn check(&self, end_entity: &CertificateDer<'_>) -> Result<(), Error> {
        let mut seen = self.seen.lock().unwrap();
        let k = match pub_of_spki(end_entity.as_ref()) {
            Ok(k) => k,
            Err(e) => {
                seen.bad_key = Some(e);
                return Err(Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure));
            }
        };
        seen.peer = Some(k);
        if let Some(want) = self.expect {
            if want != k {
                seen.mismatch = true;
                return Err(Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure));
            }
        }
        Ok(())
    }

    /// CertificateVerify: proof that the peer holds the private key (strict Ed25519).
    fn verify_sig(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(Error::General(format!("CertificateVerify uses {:?}, not Ed25519", dss.scheme)));
        }
        let k = pub_of_spki(cert.as_ref()).map_err(Error::General)?;
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&k).map_err(|e| Error::General(e.to_string()))?;
        let sig = ed25519_dalek::Signature::from_slice(dss.signature()).map_err(|_| Error::InvalidCertificate(CertificateError::BadSignature))?;
        vk.verify_strict(message, &sig).map_err(|_| Error::InvalidCertificate(CertificateError::BadSignature))?;
        Ok(HandshakeSignatureValid::assertion())
    }

    fn schemes(&self) -> Vec<SignatureScheme> {
        let mut v = vec![SignatureScheme::ED25519];
        if self.extra_sigalgs {
            v.push(SignatureScheme::ECDSA_NISTP256_SHA256);
            v.push(SignatureScheme::RSA_PSS_SHA256);
        }
        v
    }
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, _intermediates: &[CertificateDer<'_>], _server_name: &ServerName<'_>, _ocsp: &[u8], _now: UnixTime) -> Result<ServerCertVerified, Error> {
        self.check(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _m: &[u8], _c: &CertificateDer<'_>, _d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.2 is not allowed".into()))
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        self.verify_sig(m, c, d)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes()
    }
    fn requires_raw_public_keys(&self) -> bool {
        !self.offer_x509
    }
}

impl ClientCertVerifier for Verifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(&self, end_entity: &CertificateDer<'_>, _intermediates: &[CertificateDer<'_>], _now: UnixTime) -> Result<ClientCertVerified, Error> {
        self.check(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _m: &[u8], _c: &CertificateDer<'_>, _d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.2 is not allowed".into()))
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        self.verify_sig(m, c, d)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes()
    }
    fn requires_raw_public_keys(&self) -> bool {
        !self.offer_x509
    }
}

#[derive(Debug)]
struct Identity {
    key: Arc<CertifiedKey>,
    only_raw: bool,
}

impl ResolvesServerCert for Identity {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.key.clone())
    }
    fn only_raw_public_keys(&self) -> bool {
        self.only_raw
    }
}

impl rustls::client::ResolvesClientCert for Identity {
    fn resolve(&self, _root_hint_subjects: &[&[u8]], _sigschemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        Some(self.key.clone())
    }
    fn has_certs(&self) -> bool {
        true
    }
    fn only_raw_public_keys(&self) -> bool {
        self.only_raw
    }
}

// ---------------------------------------------------------------- setup

fn provider() -> Arc<CryptoProvider> {
    let mut p = aws_lc_rs::default_provider();
    // X25519 only: drops the library's default hybrid group (Protocol.md 4.1).
    p.kx_groups = vec![aws_lc_rs::kx_group::X25519];
    Arc::new(p)
}

struct Args {
    mode: String,
    addr: String,
    key: String,
    expect: Option<[u8; 32]>,
    report: String,
    neg: String,
}

fn parse_args() -> Result<Args, String> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let (mut mode, mut addr, mut key, mut expect, mut report, mut neg) = (None, None, None, None, None, String::new());
    let mut i = 0;
    while i < a.len() {
        let v = a.get(i + 1).cloned().ok_or_else(|| format!("{} needs a value", a[i]))?;
        match a[i].as_str() {
            "-mode" => mode = Some(v),
            "-addr" => addr = Some(v),
            "-key" => key = Some(v),
            "-expect-pub" => {
                if !v.is_empty() {
                    let b = unhex(&v, 32).ok_or("-expect-pub must be 64 hex characters")?;
                    expect = Some(<[u8; 32]>::try_from(b).unwrap());
                }
            }
            "-report" => report = Some(v),
            "-neg" => neg = v,
            o => return Err(format!("unknown option {o}")),
        }
        i += 2;
    }
    Ok(Args {
        mode: mode.ok_or("missing -mode")?,
        addr: addr.ok_or("missing -addr")?,
        key: key.ok_or("missing -key")?,
        expect,
        report: report.ok_or("missing -report")?,
        neg,
    })
}

fn usage() -> ! {
    eprintln!("usage: quinnpeer -mode {{quic-server|quic-client}} -addr HOST:PORT -key SEEDFILE [-expect-pub HEX64] -report JSON [-neg x509|no-client-key|extra-sigalgs]");
    std::process::exit(2)
}

fn resolve(addr: &str) -> Result<SocketAddr, String> {
    addr.to_socket_addrs().map_err(|e| format!("cannot resolve {addr}: {e}"))?.next().ok_or_else(|| format!("no address for {addr}"))
}

struct Built {
    endpoint: quinn::Endpoint,
    seen: Arc<Mutex<Seen>>,
}

fn build(args: &Args, seed: [u8; 32], server: bool, sock_addr: SocketAddr) -> Result<Built, String> {
    let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
    let spki = spki_of(sk.verifying_key().as_bytes());
    let edkey = EdKey { sk, spki: spki.clone() };
    let certified = Arc::new(CertifiedKey::new(vec![CertificateDer::from(spki)], Arc::new(edkey)));
    let x509 = args.neg == "x509";
    let identity = Arc::new(Identity { key: certified, only_raw: !x509 });
    let seen = Arc::new(Mutex::new(Seen::default()));
    let verifier = Arc::new(Verifier { expect: args.expect, seen: seen.clone(), offer_x509: x509, extra_sigalgs: args.neg == "extra-sigalgs" });
    let versions = [&rustls::version::TLS13];

    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(Duration::from_secs(15).try_into().unwrap()));
    let transport = Arc::new(transport);

    let mut endpoint_cfg = quinn::EndpointConfig::default();
    endpoint_cfg.supported_versions(vec![1]); // QUIC v1 only

    let (server_cfg, socket_addr) = if server {
        let mut sc = rustls::ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&versions)
            .map_err(|e| e.to_string())?
            .with_client_cert_verifier(verifier.clone())
            .with_cert_resolver(identity.clone());
        sc.alpn_protocols = vec![ALPN.to_vec()];
        sc.send_tls13_tickets = 0;
        let q = QuicServerConfig::try_from(sc).map_err(|e| e.to_string())?;
        let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(q));
        cfg.transport_config(transport.clone());
        (Some(cfg), sock_addr)
    } else {
        (None, if sock_addr.is_ipv6() { "[::]:0".parse().unwrap() } else { "0.0.0.0:0".parse().unwrap() })
    };

    let socket = UdpSocket::bind(socket_addr).map_err(|e| format!("cannot bind {socket_addr}: {e}"))?;
    let mut endpoint = quinn::Endpoint::new(endpoint_cfg, server_cfg, socket, Arc::new(quinn::TokioRuntime)).map_err(|e| e.to_string())?;

    if !server {
        let builder = rustls::ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&versions)
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(verifier);
        let mut cc = if args.neg == "no-client-key" { builder.with_no_client_auth() } else { builder.with_client_cert_resolver(identity) };
        cc.alpn_protocols = vec![ALPN.to_vec()];
        cc.enable_sni = false; // no SNI
        cc.resumption = rustls::client::Resumption::disabled();
        let q = QuicClientConfig::try_from(cc).map_err(|e| e.to_string())?;
        let mut cfg = quinn::ClientConfig::new(Arc::new(q));
        cfg.transport_config(transport);
        endpoint.set_default_client_config(cfg);
    }
    Ok(Built { endpoint, seen })
}

// ---------------------------------------------------------------- checks

/// What the handshake negotiated, not just that it finished (CONTRACT Rule 3).
fn post_checks(conn: &quinn::Connection, server: bool, seen: &Seen, expect: Option<[u8; 32]>, r: &mut Report) {
    r.version = "TLSv1.3".into(); // QUIC mandates it; rustls is built with TLS13 only
    let mut ok = true;

    match conn.handshake_data().and_then(|d| d.downcast::<HandshakeData>().ok()) {
        Some(h) => {
            r.alpn = h.protocol.as_deref().map(|p| String::from_utf8_lossy(p).into_owned()).unwrap_or_default();
            if r.alpn.as_bytes() != ALPN {
                r.fail(format!("ALPN is \"{}\", not ed3k/1", r.alpn));
                ok = false;
            }
            if server && h.server_name.is_some() {
                r.fail("client sent an SNI");
                ok = false;
            }
        }
        None => {
            r.fail("no handshake data");
            ok = false;
        }
    }

    match conn.peer_identity().and_then(|d| d.downcast::<Vec<CertificateDer<'static>>>().ok()) {
        Some(chain) if chain.len() == 1 => match pub_of_spki(chain[0].as_ref()) {
            Ok(k) => {
                r.peer_pub = hex(&k);
                r.peer_node_id = node_id(&k);
                if seen.peer != Some(k) {
                    r.fail("peer key differs from the one the verifier saw");
                    ok = false;
                }
                if expect.is_some_and(|e| e != k) {
                    r.fail("peer key differs from the expected one");
                    ok = false;
                }
            }
            Err(e) => {
                r.fail(e);
                ok = false;
            }
        },
        _ => {
            r.fail("peer did not present exactly one raw public key");
            ok = false;
        }
    }

    if ok {
        // inferred, see the file header
        r.cert_type_server = "rpk".into();
        r.cert_type_client = "rpk".into();
        r.curve = "X25519".into();
    }
    r.ok = ok;
}

async fn run(args: &Args, r: &mut Report) {
    let server = args.mode == "quic-server";
    r.role = if server { "server" } else { "client" }.into();
    r.neg = args.neg.clone();

    let seed = match load_seed(&args.key) {
        Ok(s) => s,
        Err(e) => return r.fail(e),
    };
    let addr = match resolve(&args.addr) {
        Ok(a) => a,
        Err(e) => return r.fail(e),
    };
    let built = match build(args, seed, server, addr) {
        Ok(b) => b,
        Err(e) => return r.fail(format!("setup: {e}")),
    };
    let ep = built.endpoint;

    let conn = if server {
        println!("listening {}", args.addr);
        let _ = std::io::Write::flush(&mut std::io::stdout());
        let incoming = match tokio::time::timeout(Duration::from_secs(60), ep.accept()).await {
            Ok(Some(i)) => i,
            _ => return r.fail("no connection within 60 s"),
        };
        match incoming.accept() {
            Ok(c) => c.await,
            Err(e) => Err(e),
        }
    } else {
        match ep.connect(addr, "ed3k") {
            Ok(c) => match tokio::time::timeout(Duration::from_secs(10), c).await {
                Ok(res) => res,
                Err(_) => return r.fail("handshake timed out"),
            },
            Err(e) => return r.fail(format!("connect: {e}")),
        }
    };

    let conn = match conn {
        Ok(c) => c,
        Err(e) => {
            let seen = built.seen.lock().unwrap();
            if let Some(p) = seen.peer {
                r.peer_pub = hex(&p);
            }
            let why = if seen.mismatch {
                "peer key differs from the expected one (rejected during the handshake)".to_string()
            } else if let Some(b) = &seen.bad_key {
                format!("peer key rejected: {b}")
            } else {
                format!("handshake failed: {e}")
            };
            return r.fail(why);
        }
    };
    r.handshake_complete = true;
    let seen = Seen {
        peer: built.seen.lock().unwrap().peer,
        ..Seen::default()
    };
    post_checks(&conn, server, &seen, args.expect, r);

    // A TLS 1.3 client finishes before the server has judged its key: give the peer the chance
    // to reject us. A transport/crypto close is a failure; silence or an application close is not.
    if r.ok {
        match tokio::time::timeout(Duration::from_secs(3), conn.closed()).await {
            Err(_) => {}
            Ok(quinn::ConnectionError::ApplicationClosed(c)) => r.close = format!("application close {}", c.error_code),
            Ok(e) => {
                r.close = e.to_string();
                r.fail(format!("after the handshake the peer closed the connection: {e}"));
            }
        }
    }
    conn.close(0u32.into(), b"done");
    let _ = tokio::time::timeout(Duration::from_secs(2), ep.wait_idle()).await;
}

#[tokio::main]
async fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("quinnpeer: {e}");
            usage()
        }
    };
    if args.mode != "quic-server" && args.mode != "quic-client" {
        eprintln!("quinnpeer: mode {} is not supported (QUIC only)", args.mode);
        std::process::exit(2);
    }
    let mut r = Report::default();
    run(&args, &mut r).await;
    r.write(&args.report);
    if !r.ok {
        eprintln!("quinnpeer: FAIL: {}", if r.error.is_empty() { "unknown failure" } else { &r.error });
        std::process::exit(1);
    }
}
