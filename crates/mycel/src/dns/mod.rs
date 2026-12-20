//! A small DNS client for ACME DNS-01: dynamic updates (RFC 2136) signed
//! with TSIG (RFC 8945), and the few queries the issuer needs (CNAME, NS,
//! TXT). Not a resolver: it asks one server and reads its answer.
//!
//! Messages are built without name compression; answers may use it.

mod client;
pub mod tsig;

pub use client::{Change, Client, DnsError, query, resolve};

/// Record types and classes used here.
pub const TYPE_NS: u16 = 2;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_TSIG: u16 = 250;
pub const CLASS_IN: u16 = 1;
pub const CLASS_NONE: u16 = 254;
pub const CLASS_ANY: u16 = 255;

/// Header flags.
pub const FLAG_QR: u16 = 0x8000;
pub const FLAG_TC: u16 = 0x0200;
pub const FLAG_RD: u16 = 0x0100;
pub const OPCODE_UPDATE: u16 = 5 << 11;

/// A name as used here: lowercase, no trailing dot.
pub fn normalize(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// Checks a name for the wire: labels of 1-63 bytes, at most 255 in all.
/// Letters, digits, `-` and `_` (`_acme-challenge`, key names).
pub fn check_name(name: &str) -> Result<(), String> {
    let name = name.trim_end_matches('.');
    let ok = !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        });
    if ok {
        Ok(())
    } else {
        Err(format!("bad DNS name {name:?}"))
    }
}

/// Appends `name` in wire format, lowercase and uncompressed (the
/// canonical form TSIG needs).
pub fn put_name(buf: &mut Vec<u8>, name: &str) {
    let name = name.trim_end_matches('.');
    if !name.is_empty() {
        for label in name.split('.') {
            buf.push(label.len() as u8);
            buf.extend(label.bytes().map(|b| b.to_ascii_lowercase()));
        }
    }
    buf.push(0);
}

/// A message being built: header, then sections in order.
pub struct Builder {
    buf: Vec<u8>,
}

impl Builder {
    pub fn new(id: u16, flags: u16) -> Self {
        let mut buf = Vec::with_capacity(512);
        buf.extend(id.to_be_bytes());
        buf.extend(flags.to_be_bytes());
        buf.extend([0; 8]);
        Self { buf }
    }

    fn bump(&mut self, section: usize) {
        let at = 4 + 2 * section;
        let count = u16::from_be_bytes([self.buf[at], self.buf[at + 1]]) + 1;
        self.buf[at..at + 2].copy_from_slice(&count.to_be_bytes());
    }

    /// A question (the zone section of an UPDATE).
    pub fn question(mut self, name: &str, rtype: u16, class: u16) -> Self {
        put_name(&mut self.buf, name);
        self.buf.extend(rtype.to_be_bytes());
        self.buf.extend(class.to_be_bytes());
        self.bump(0);
        self
    }

    /// A record in the answer section (all before any [`Self::update`]).
    pub fn answer(self, name: &str, rtype: u16, class: u16, ttl: u32, rdata: &[u8]) -> Self {
        self.record(1, name, rtype, class, ttl, rdata)
    }

    /// A record in the authority section (the update section of an
    /// UPDATE).
    pub fn update(self, name: &str, rtype: u16, class: u16, ttl: u32, rdata: &[u8]) -> Self {
        self.record(2, name, rtype, class, ttl, rdata)
    }

    fn record(
        mut self,
        section: usize,
        name: &str,
        rtype: u16,
        class: u16,
        ttl: u32,
        rdata: &[u8],
    ) -> Self {
        put_name(&mut self.buf, name);
        self.buf.extend(rtype.to_be_bytes());
        self.buf.extend(class.to_be_bytes());
        self.buf.extend(ttl.to_be_bytes());
        self.buf.extend((rdata.len() as u16).to_be_bytes());
        self.buf.extend(rdata);
        self.bump(section);
        self
    }

    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

/// TXT RDATA for one value: character strings of at most 255 bytes.
pub fn txt_rdata(value: &str) -> Vec<u8> {
    let mut rdata = Vec::with_capacity(value.len() + 1);
    for chunk in value.as_bytes().chunks(255) {
        rdata.push(chunk.len() as u8);
        rdata.extend(chunk);
    }
    if value.is_empty() {
        rdata.push(0);
    }
    rdata
}

/// A parsed message: what the client reads from answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub id: u16,
    pub flags: u16,
    /// Name, type, class.
    pub questions: Vec<(String, u16, u16)>,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
    pub additional: Vec<Record>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub name: String,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub data: Rdata,
    /// Where the record starts in the message (TSIG verification strips
    /// it from there).
    pub offset: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rdata {
    /// CNAME and NS: the target name.
    Name(String),
    /// TXT: the character strings, joined.
    Txt(String),
    Tsig(tsig::TsigRecord),
    Other(Vec<u8>),
}

impl Message {
    pub fn rcode(&self) -> u16 {
        self.flags & 0x000f
    }

    pub fn opcode(&self) -> u16 {
        (self.flags >> 11) & 0x0f
    }

    pub fn truncated(&self) -> bool {
        self.flags & FLAG_TC != 0
    }

    /// The TSIG record, if the message ends with one.
    pub fn tsig(&self) -> Option<(&Record, &tsig::TsigRecord)> {
        let record = self.additional.last()?;
        match &record.data {
            Rdata::Tsig(tsig) => Some((record, tsig)),
            _ => None,
        }
    }

    pub fn parse(msg: &[u8]) -> Result<Self, String> {
        let mut r = Reader { msg, pos: 0 };
        let id = r.u16()?;
        let flags = r.u16()?;
        let counts = [r.u16()?, r.u16()?, r.u16()?, r.u16()?];
        let mut questions = Vec::new();
        for _ in 0..counts[0] {
            questions.push((r.name()?, r.u16()?, r.u16()?));
        }
        let mut sections = [Vec::new(), Vec::new(), Vec::new()];
        for (section, &count) in sections.iter_mut().zip(&counts[1..]) {
            for _ in 0..count {
                section.push(r.record()?);
            }
        }
        let [answers, authority, additional] = sections;
        Ok(Self {
            id,
            flags,
            questions,
            answers,
            authority,
            additional,
        })
    }
}

struct Reader<'a> {
    msg: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|end| *end <= self.msg.len())
            .ok_or("DNS message cut short")?;
        let bytes = &self.msg[self.pos..end];
        self.pos = end;
        Ok(bytes)
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, String> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, String> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u48(&mut self) -> Result<u64, String> {
        let b = self.take(6)?;
        Ok(b.iter().fold(0, |n, &b| n << 8 | u64::from(b)))
    }

    /// A possibly compressed name, lowercase without trailing dot.
    fn name(&mut self) -> Result<String, String> {
        let mut labels: Vec<String> = Vec::new();
        let mut pos = self.pos;
        let mut jumped = false;
        let mut jumps = 0;
        loop {
            let len = *self.msg.get(pos).ok_or("DNS name cut short")? as usize;
            match len {
                0 => {
                    pos += 1;
                    break;
                }
                l if l & 0xc0 == 0xc0 => {
                    let low = *self.msg.get(pos + 1).ok_or("DNS name cut short")? as usize;
                    if !jumped {
                        self.pos = pos + 2;
                    }
                    jumped = true;
                    jumps += 1;
                    if jumps > 64 {
                        return Err("DNS name with a compression loop".into());
                    }
                    pos = (l & 0x3f) << 8 | low;
                }
                l if l <= 63 => {
                    let label = self
                        .msg
                        .get(pos + 1..pos + 1 + l)
                        .ok_or("DNS name cut short")?;
                    labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
                    pos += 1 + l;
                }
                _ => return Err("bad DNS label".into()),
            }
        }
        if !jumped {
            self.pos = pos;
        }
        Ok(labels.join("."))
    }

    fn record(&mut self) -> Result<Record, String> {
        let offset = self.pos;
        let name = self.name()?;
        let rtype = self.u16()?;
        let class = self.u16()?;
        let ttl = self.u32()?;
        let len = self.u16()? as usize;
        let start = self.pos;
        let end = start + len;
        if end > self.msg.len() {
            return Err("DNS record cut short".into());
        }
        let data = match rtype {
            TYPE_CNAME | TYPE_NS => Rdata::Name(self.name()?),
            TYPE_TXT => {
                let mut text = Vec::new();
                while self.pos < end {
                    let n = self.u8()? as usize;
                    text.extend_from_slice(self.take(n)?);
                }
                Rdata::Txt(String::from_utf8_lossy(&text).into_owned())
            }
            TYPE_TSIG => Rdata::Tsig(tsig::TsigRecord {
                algorithm: self.name()?,
                time_signed: self.u48()?,
                fudge: self.u16()?,
                mac: {
                    let n = self.u16()? as usize;
                    self.take(n)?.to_vec()
                },
                original_id: self.u16()?,
                error: self.u16()?,
                other: {
                    let n = self.u16()? as usize;
                    self.take(n)?.to_vec()
                },
            }),
            _ => Rdata::Other(self.take(len)?.to_vec()),
        };
        if self.pos != end {
            return Err(format!("bad RDATA length in a type {rtype} record"));
        }
        Ok(Record {
            name,
            rtype,
            class,
            ttl,
            data,
            offset,
        })
    }
}

/// Response codes (with the TSIG ones) by name, for messages.
pub fn rcode_name(rcode: u16) -> &'static str {
    match rcode {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        16 => "BADSIG",
        17 => "BADKEY",
        18 => "BADTIME",
        22 => "BADTRUNC",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_txt() {
        let mut buf = Vec::new();
        put_name(&mut buf, "Acme.Example.NET.");
        assert_eq!(buf, b"\x04acme\x07example\x03net\x00");
        assert_eq!(
            normalize("_ACME-Challenge.Example.com."),
            "_acme-challenge.example.com"
        );
        assert!(check_name("_acme-challenge.example.com").is_ok());
        assert!(check_name("mycel-acme").is_ok());
        for bad in ["", "a..b", "a b.example", &"a".repeat(64)] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
        assert_eq!(txt_rdata("abc"), b"\x03abc");
        let long = "x".repeat(300);
        let rdata = txt_rdata(&long);
        assert_eq!((rdata[0], rdata[256]), (255, 45));
    }

    #[test]
    fn parses_compressed_answers() {
        // A CNAME answer with compression, then a TXT at the target.
        let mut msg = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0];
        put_name(&mut msg, "_acme-challenge.example.com");
        msg.extend([0, 5, 0, 1]);
        msg.extend([0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60]);
        let mut target = Vec::new();
        target.extend(b"\x05label\x04acme\x07example\x03net\x00");
        msg.extend((target.len() as u16).to_be_bytes());
        let target_at = msg.len();
        msg.extend(&target);
        msg.extend([0xc0, target_at as u8, 0, 16, 0, 1, 0, 0, 0, 60, 0, 4, 3]);
        msg.extend(b"v-1");
        let parsed = Message::parse(&msg).unwrap();
        assert_eq!(parsed.id, 0x1234);
        assert_eq!(parsed.rcode(), 0);
        assert_eq!(
            parsed.answers[0].data,
            Rdata::Name("label.acme.example.net".into())
        );
        assert_eq!(parsed.answers[0].name, "_acme-challenge.example.com");
        assert_eq!(parsed.answers[1].name, "label.acme.example.net");
        assert_eq!(parsed.answers[1].data, Rdata::Txt("v-1".into()));

        // Loops and short messages fail cleanly.
        let mut looped = vec![0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        looped.extend([0xc0, 12]);
        assert!(Message::parse(&looped).is_err());
        assert!(Message::parse(&msg[..msg.len() - 2]).is_err());
    }
}
