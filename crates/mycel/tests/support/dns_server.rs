//! An authoritative DNS server for tests: takes RFC 2136 updates of TXT
//! records in one zone (signed with one TSIG key, checked like a real
//! server: BADKEY, BADSIG, BADTIME, REFUSED, NOTZONE), answers TXT and
//! CNAME queries, over UDP and TCP on the same port. It can mirror its TXT
//! records into pebble-challtestsrv (management API), which Pebble asks.

use std::{
    collections::{BTreeMap, HashMap},
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicI64, Ordering},
    },
};

use mycel::dns::{
    Builder, CLASS_ANY, CLASS_IN, CLASS_NONE, FLAG_QR, Message, OPCODE_UPDATE, Rdata, TYPE_CNAME,
    TYPE_TSIG, TYPE_TXT, put_name,
    tsig::{self, Invalid, Key},
    txt_rdata,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
};

pub struct TestDns {
    pub addr: SocketAddr,
    pub state: Arc<State>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for TestDns {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

pub struct State {
    zone: String,
    key: Key,
    /// TXT values by name.
    pub txt: Mutex<BTreeMap<String, Vec<String>>>,
    /// CNAMEs by name.
    pub cnames: Mutex<HashMap<String, String>>,
    /// Seconds added to this server's clock.
    pub skew: AtomicI64,
    /// Refuse every update (as a server whose policy leaves the key out).
    pub refuse: AtomicBool,
    /// Updates over TCP and UDP, applied or not.
    pub updates: Mutex<Vec<&'static str>>,
    /// pebble-challtestsrv's management address, to mirror TXT records to.
    mirror: Option<String>,
}

impl TestDns {
    pub async fn start(zone: &str, key: Key, mirror: Option<String>) -> Self {
        // The UDP port the kernel picks may be taken for TCP by another test;
        // then try another.
        let mut tries = 0;
        let (udp, tcp, addr) = loop {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = udp.local_addr().unwrap();
            match TcpListener::bind(addr).await {
                Ok(tcp) => break (udp, tcp, addr),
                Err(err) if err.kind() == std::io::ErrorKind::AddrInUse && tries < 50 => {
                    tries += 1;
                }
                Err(err) => panic!("TCP on {addr}: {err}"),
            }
        };
        let state = Arc::new(State {
            zone: zone.to_owned(),
            key,
            txt: Mutex::default(),
            cnames: Mutex::default(),
            skew: AtomicI64::new(0),
            refuse: AtomicBool::new(false),
            updates: Mutex::default(),
            mirror,
        });
        let udp_state = state.clone();
        let udp_task = tokio::spawn(async move {
            let mut buf = vec![0; 65_535];
            loop {
                let Ok((n, peer)) = udp.recv_from(&mut buf).await else {
                    return;
                };
                if let Some(answer) = udp_state.handle(&buf[..n], "udp").await {
                    let _ = udp.send_to(&answer, peer).await;
                }
            }
        });
        let tcp_state = state.clone();
        let tcp_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = tcp.accept().await else {
                    return;
                };
                let state = tcp_state.clone();
                tokio::spawn(async move {
                    while let Ok(len) = stream.read_u16().await {
                        let mut msg = vec![0; len as usize];
                        if stream.read_exact(&mut msg).await.is_err() {
                            return;
                        }
                        let Some(answer) = state.handle(&msg, "tcp").await else {
                            return;
                        };
                        let mut framed = (answer.len() as u16).to_be_bytes().to_vec();
                        framed.extend(answer);
                        if stream.write_all(&framed).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        Self {
            addr,
            state,
            tasks: vec![udp_task, tcp_task],
        }
    }

    pub fn txt(&self, name: &str) -> Vec<String> {
        let txt = self.state.txt.lock().unwrap();
        txt.get(name).cloned().unwrap_or_default()
    }

    pub fn set_cname(&self, name: &str, target: &str) {
        let mut cnames = self.state.cnames.lock().unwrap();
        cnames.insert(name.to_owned(), target.to_owned());
    }
}

const NOERROR: u16 = 0;
const FORMERR: u16 = 1;
const REFUSED: u16 = 5;
const NOTAUTH: u16 = 9;
const NOTZONE: u16 = 10;

impl State {
    async fn handle(&self, msg: &[u8], transport: &'static str) -> Option<Vec<u8>> {
        let request = Message::parse(msg).ok()?;
        if request.flags & FLAG_QR != 0 {
            return None;
        }
        let (qname, qtype, _) = request.questions.first()?.clone();
        if request.opcode() == OPCODE_UPDATE >> 11 {
            self.updates.lock().unwrap().push(transport);
            return Some(self.update(msg, &request, &qname).await);
        }
        let header = |rcode: u16| Builder::new(request.id, FLAG_QR | 0x0400 | rcode);
        let mut answer = header(NOERROR).question(&qname, qtype, CLASS_IN);
        let cname = self.cnames.lock().unwrap().get(&qname).cloned();
        if let Some(target) = cname {
            let mut rdata = Vec::new();
            put_name(&mut rdata, &target);
            answer = answer.answer(&qname, TYPE_CNAME, CLASS_IN, 60, &rdata);
        } else if qtype == TYPE_TXT {
            let values = self.txt.lock().unwrap().get(&qname).cloned();
            for value in values.unwrap_or_default() {
                answer = answer.answer(&qname, TYPE_TXT, CLASS_IN, 60, &txt_rdata(&value));
            }
        }
        Some(answer.finish())
    }

    fn now(&self) -> u64 {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        now.saturating_add_signed(self.skew.load(Ordering::Relaxed))
    }

    async fn update(&self, msg: &[u8], request: &Message, zone: &str) -> Vec<u8> {
        let header = |rcode: u16| {
            Builder::new(request.id, FLAG_QR | OPCODE_UPDATE | rcode)
                .question(zone, mycel::dns::TYPE_SOA, CLASS_IN)
                .finish()
        };
        let Some((record, tsig)) = request.tsig() else {
            return header(REFUSED);
        };
        let now = self.now();
        match tsig::verify(msg, record.offset, tsig, &record.name, &self.key, None, now) {
            Ok(()) => {}
            Err(Invalid::BadTime) => {
                // Signed, with this server's time.
                let (answer, _) = tsig::sign(
                    &header(NOTAUTH),
                    &self.key,
                    Some(&tsig.mac),
                    now,
                    Invalid::BadTime.code(),
                    &now.to_be_bytes()[2..],
                );
                return answer;
            }
            Err(invalid) => return unsigned_error(header(NOTAUTH), &record.name, tsig, invalid),
        }
        let sign = |answer: Vec<u8>| tsig::sign(&answer, &self.key, Some(&tsig.mac), now, 0, &[]).0;
        if zone != self.zone {
            return sign(header(NOTAUTH));
        }
        if self.refuse.load(Ordering::Relaxed) {
            return sign(header(REFUSED));
        }
        let suffix = format!(".{}", self.zone);
        let mut touched = Vec::new();
        {
            let mut txt = self.txt.lock().unwrap();
            let mut next = txt.clone();
            for change in &request.authority {
                if !change.name.ends_with(&suffix) {
                    return sign(header(NOTZONE));
                }
                let (Rdata::Txt(value), TYPE_TXT) = (&change.data, change.rtype) else {
                    return sign(header(FORMERR));
                };
                let values = next.entry(change.name.clone()).or_default();
                match change.class {
                    CLASS_IN if !values.contains(value) => values.push(value.clone()),
                    CLASS_IN => {}
                    CLASS_NONE => values.retain(|v| v != value),
                    _ => return sign(header(FORMERR)),
                }
                touched.push(change.name.clone());
            }
            next.retain(|_, values| !values.is_empty());
            *txt = next;
        }
        touched.dedup();
        if let Some(mirror) = &self.mirror {
            for name in touched {
                let values = self.txt.lock().unwrap().get(&name).cloned();
                mirror_txt(mirror, &name, &values.unwrap_or_default()).await;
            }
        }
        sign(header(NOERROR))
    }
}

/// A NOTAUTH answer with an unsigned TSIG record carrying the error (the
/// server cannot sign with a key it does not have or did not verify).
fn unsigned_error(
    mut answer: Vec<u8>,
    key_name: &str,
    tsig: &tsig::TsigRecord,
    invalid: Invalid,
) -> Vec<u8> {
    put_name(&mut answer, key_name);
    answer.extend(TYPE_TSIG.to_be_bytes());
    answer.extend(CLASS_ANY.to_be_bytes());
    answer.extend(0u32.to_be_bytes());
    let mut rdata = Vec::new();
    put_name(&mut rdata, &tsig.algorithm);
    rdata.extend(&tsig.time_signed.to_be_bytes()[2..]);
    rdata.extend(tsig.fudge.to_be_bytes());
    rdata.extend(0u16.to_be_bytes());
    rdata.extend(tsig.original_id.to_be_bytes());
    rdata.extend(invalid.code().to_be_bytes());
    rdata.extend(0u16.to_be_bytes());
    answer.extend((rdata.len() as u16).to_be_bytes());
    answer.extend(rdata);
    answer[11] += 1;
    answer
}

/// Replaces the TXT values of `name` in challtestsrv.
async fn mirror_txt(management: &str, name: &str, values: &[String]) {
    post(
        management,
        "/clear-txt",
        &format!(r#"{{"host":"{name}."}}"#),
    )
    .await;
    for value in values {
        post(
            management,
            "/set-txt",
            &format!(r#"{{"host":"{name}.","value":"{value}"}}"#),
        )
        .await;
    }
}

/// A POST to challtestsrv's management API (HTTP/1.1, JSON body).
pub async fn post(management: &str, path: &str, body: &str) {
    let mut stream = tokio::net::TcpStream::connect(management).await.unwrap();
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {management}\r\nContent-Type: \
         application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{path}: {response}");
}
