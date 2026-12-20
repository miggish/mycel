//! TSIG (RFC 8945): HMAC signatures over DNS messages with a shared
//! secret. HMAC-SHA256, -SHA384 and -SHA512; full-length MACs only.

use std::{fmt, path::Path};

use base64::{Engine, engine::general_purpose::STANDARD};
use ring::hmac;

use super::{CLASS_ANY, TYPE_TSIG, put_name};

/// Seconds a signature's time may differ from the verifier's clock.
pub const FUDGE: u16 = 300;

/// TSIG error codes.
pub const BADSIG: u16 = 16;
pub const BADKEY: u16 = 17;
pub const BADTIME: u16 = 18;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    HmacSha256,
    HmacSha384,
    HmacSha512,
}

impl Algorithm {
    pub const ALL: [Self; 3] = [Self::HmacSha256, Self::HmacSha384, Self::HmacSha512];

    /// The algorithm's name, as in the TSIG record and BIND's key files.
    pub fn name(self) -> &'static str {
        match self {
            Self::HmacSha256 => "hmac-sha256",
            Self::HmacSha384 => "hmac-sha384",
            Self::HmacSha512 => "hmac-sha512",
        }
    }

    fn hmac(self) -> hmac::Algorithm {
        match self {
            Self::HmacSha256 => hmac::HMAC_SHA256,
            Self::HmacSha384 => hmac::HMAC_SHA384,
            Self::HmacSha512 => hmac::HMAC_SHA512,
        }
    }
}

impl std::str::FromStr for Algorithm {
    type Err = String;

    fn from_str(name: &str) -> Result<Self, String> {
        let name = super::normalize(name);
        Self::ALL
            .into_iter()
            .find(|a| a.name() == name)
            .ok_or_else(|| {
                format!("TSIG algorithm {name:?}: use hmac-sha256, hmac-sha384 or hmac-sha512")
            })
    }
}

/// A TSIG key: its name, algorithm and secret. `Debug` leaves the secret
/// out.
#[derive(Clone)]
pub struct Key {
    name: String,
    algorithm: Algorithm,
    key: hmac::Key,
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key")
            .field("name", &self.name)
            .field("algorithm", &self.algorithm.name())
            .finish_non_exhaustive()
    }
}

impl Key {
    pub fn new(name: &str, algorithm: Algorithm, secret: &[u8]) -> Self {
        Self {
            name: super::normalize(name),
            algorithm,
            key: hmac::Key::new(algorithm.hmac(), secret),
        }
    }

    /// Reads the base64 secret from `path` (as `tsig-keygen` or
    /// `dnssec-keygen` print it). The file must not be readable by group or
    /// others.
    pub fn from_file(name: &str, algorithm: Algorithm, path: &Path) -> Result<Self, String> {
        let shown = path.display();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path)
                .map_err(|err| format!("TSIG secret {shown}: {err}"))?
                .permissions()
                .mode();
            if mode & 0o077 != 0 {
                return Err(format!(
                    "TSIG secret {shown} is open to group or others (mode {:o}): chmod 600 it",
                    mode & 0o777
                ));
            }
        }
        let text =
            std::fs::read_to_string(path).map_err(|err| format!("TSIG secret {shown}: {err}"))?;
        let secret = STANDARD
            .decode(text.trim())
            .map_err(|_| format!("TSIG secret {shown}: not base64"))?;
        if secret.is_empty() {
            return Err(format!("TSIG secret {shown} is empty"));
        }
        Ok(Self::new(name, algorithm, &secret))
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The MAC over `data` (request MAC, message, variables).
    fn mac(&self, data: &[u8]) -> Vec<u8> {
        hmac::sign(&self.key, data).as_ref().to_vec()
    }
}

/// A TSIG record's RDATA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TsigRecord {
    pub algorithm: String,
    pub time_signed: u64,
    pub fudge: u16,
    pub mac: Vec<u8>,
    pub original_id: u16,
    pub error: u16,
    pub other: Vec<u8>,
}

impl TsigRecord {
    /// The server's clock in a BADTIME answer (Unix seconds).
    pub fn server_time(&self) -> Option<u64> {
        (self.other.len() == 6).then(|| self.other.iter().fold(0, |n, &b| n << 8 | u64::from(b)))
    }
}

/// What the MAC covers (RFC 8945 4.3): the request's MAC (answers only),
/// the message without its TSIG record, then the TSIG variables.
fn digest_input(
    key: &Key,
    prior_mac: Option<&[u8]>,
    msg: &[u8],
    time_signed: u64,
    fudge: u16,
    error: u16,
    other: &[u8],
) -> Vec<u8> {
    let mut data = Vec::with_capacity(msg.len() + 128);
    if let Some(mac) = prior_mac {
        data.extend((mac.len() as u16).to_be_bytes());
        data.extend(mac);
    }
    data.extend(msg);
    put_name(&mut data, &key.name);
    data.extend(CLASS_ANY.to_be_bytes());
    data.extend(0u32.to_be_bytes());
    put_name(&mut data, key.algorithm.name());
    data.extend(&time_signed.to_be_bytes()[2..]);
    data.extend(fudge.to_be_bytes());
    data.extend(error.to_be_bytes());
    data.extend((other.len() as u16).to_be_bytes());
    data.extend(other);
    data
}

/// Signs `msg` (complete but for the TSIG record): returns the message
/// with the TSIG record appended, and its MAC (to verify the answer).
/// `prior_mac` is the request's MAC when signing an answer.
pub fn sign(
    msg: &[u8],
    key: &Key,
    prior_mac: Option<&[u8]>,
    time_signed: u64,
    error: u16,
    other: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let mac = key.mac(&digest_input(
        key,
        prior_mac,
        msg,
        time_signed,
        FUDGE,
        error,
        other,
    ));
    let mut out = msg.to_vec();
    put_name(&mut out, &key.name);
    out.extend(TYPE_TSIG.to_be_bytes());
    out.extend(CLASS_ANY.to_be_bytes());
    out.extend(0u32.to_be_bytes());
    let mut rdata = Vec::with_capacity(64 + mac.len());
    put_name(&mut rdata, key.algorithm.name());
    rdata.extend(&time_signed.to_be_bytes()[2..]);
    rdata.extend(FUDGE.to_be_bytes());
    rdata.extend((mac.len() as u16).to_be_bytes());
    rdata.extend(&mac);
    rdata.extend(&msg[..2]);
    rdata.extend(error.to_be_bytes());
    rdata.extend((other.len() as u16).to_be_bytes());
    rdata.extend(other);
    out.extend((rdata.len() as u16).to_be_bytes());
    out.extend(rdata);
    let arcount = u16::from_be_bytes([out[10], out[11]]) + 1;
    out[10..12].copy_from_slice(&arcount.to_be_bytes());
    (out, mac)
}

/// Why a signature does not verify, as the TSIG error code says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalid {
    /// Another key or algorithm.
    BadKey,
    /// The MAC does not match (wrong secret, or the message changed).
    BadSig,
    /// Signed too long ago or ahead: the clocks differ.
    BadTime,
}

impl Invalid {
    pub fn code(self) -> u16 {
        match self {
            Self::BadKey => BADKEY,
            Self::BadSig => BADSIG,
            Self::BadTime => BADTIME,
        }
    }
}

/// Verifies the TSIG record of `msg` (its last record, at `offset`) with
/// `key`, at `now` (Unix seconds). `prior_mac` is the request's MAC when
/// verifying an answer.
pub fn verify(
    msg: &[u8],
    offset: usize,
    tsig: &TsigRecord,
    tsig_name: &str,
    key: &Key,
    prior_mac: Option<&[u8]>,
    now: u64,
) -> Result<(), Invalid> {
    if super::normalize(tsig_name) != key.name
        || super::normalize(&tsig.algorithm) != key.algorithm.name()
    {
        return Err(Invalid::BadKey);
    }
    if msg.len() < 12 || offset > msg.len() {
        return Err(Invalid::BadSig);
    }
    let mut stripped = msg[..offset].to_vec();
    stripped[..2].copy_from_slice(&tsig.original_id.to_be_bytes());
    let arcount = u16::from_be_bytes([stripped[10], stripped[11]]).saturating_sub(1);
    stripped[10..12].copy_from_slice(&arcount.to_be_bytes());
    let data = digest_input(
        key,
        prior_mac,
        &stripped,
        tsig.time_signed,
        tsig.fudge,
        tsig.error,
        &tsig.other,
    );
    hmac::verify(&key.key, &data, &tsig.mac).map_err(|_| Invalid::BadSig)?;
    if now.abs_diff(tsig.time_signed) > u64::from(tsig.fudge) {
        return Err(Invalid::BadTime);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{Builder, CLASS_IN, Message, OPCODE_UPDATE, TYPE_SOA, TYPE_TXT, txt_rdata};

    /// The secret of the captured vectors below:
    /// base64("secret-for-tsig-test-vectors-001").
    const SECRET: &str = "c2VjcmV0LWZvci10c2lnLXRlc3QtdmVjdG9ycy0wMDE=";

    fn secret() -> Vec<u8> {
        STANDARD.decode(SECRET).unwrap()
    }

    fn hex(text: &str) -> Vec<u8> {
        let text: String = text.split_whitespace().collect();
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Verifies a captured exchange: the request from BIND's nsupdate, the
    /// answer from BIND's named (9.20), both signed by BIND.
    /// `value` is the TXT value nsupdate added at
    /// 0123456789abcdef0123456789abcdef.acme.example.net (TTL 60).
    fn check_exchange(key: &Key, request: &[u8], answer: &[u8], value: &str) {
        let parsed = Message::parse(request).unwrap();
        let (record, tsig) = parsed.tsig().unwrap();
        let now = tsig.time_signed + 10;
        verify(request, record.offset, tsig, &record.name, key, None, now).unwrap();
        // Any changed byte breaks it.
        let mut changed = request.to_vec();
        changed[0x50] ^= 1;
        assert_eq!(
            verify(&changed, record.offset, tsig, &record.name, key, None, now),
            Err(Invalid::BadSig)
        );
        // So does a wrong secret, or the wrong clock.
        let other = Key::new(key.name(), key.algorithm(), b"another secret");
        assert_eq!(
            verify(
                request,
                record.offset,
                tsig,
                &record.name,
                &other,
                None,
                now
            ),
            Err(Invalid::BadSig)
        );
        assert_eq!(
            verify(
                request,
                record.offset,
                tsig,
                &record.name,
                key,
                None,
                now + 400
            ),
            Err(Invalid::BadTime)
        );

        // The answer covers the request's MAC.
        let reply = Message::parse(answer).unwrap();
        let (reply_record, reply_tsig) = reply.tsig().unwrap();
        assert_eq!(reply.rcode(), 0);
        verify(
            answer,
            reply_record.offset,
            reply_tsig,
            &reply_record.name,
            key,
            Some(&tsig.mac),
            now,
        )
        .unwrap();
        assert_eq!(
            verify(
                answer,
                reply_record.offset,
                reply_tsig,
                &reply_record.name,
                key,
                None,
                now
            ),
            Err(Invalid::BadSig)
        );

        // Signing nsupdate's unsigned message at the same time gives
        // nsupdate's packet, byte for byte (TSIG record and ARCOUNT).
        let unsigned: Vec<u8> = request[..record.offset]
            .iter()
            .enumerate()
            .map(|(i, b)| if i == 11 { b - 1 } else { *b })
            .collect();
        let (signed, mac) = sign(&unsigned, key, None, tsig.time_signed, 0, &[]);
        assert_eq!(mac, tsig.mac);
        assert_eq!(signed, request);

        // The UPDATE as built here is nsupdate's, but for its one
        // compression pointer (the owner name's zone part, `c0 0c`).
        let after_zone = 12 + 18 + 4;
        let pointer = after_zone
            + unsigned[after_zone..]
                .windows(2)
                .position(|w| w == [0xc0, 0x0c])
                .unwrap();
        let mut expanded = unsigned[..pointer].to_vec();
        put_name(&mut expanded, "acme.example.net");
        expanded.extend(&unsigned[pointer + 2..]);
        let built = Builder::new(parsed.id, OPCODE_UPDATE)
            .question("acme.example.net", TYPE_SOA, CLASS_IN)
            .update(
                "0123456789abcdef0123456789abcdef.acme.example.net",
                TYPE_TXT,
                CLASS_IN,
                60,
                &txt_rdata(value),
            )
            .finish();
        assert_eq!(built, expanded);
    }

    #[test]
    fn bind_hmac_sha256() {
        // nsupdate -y hmac-sha256:mycel-test:<SECRET>: update add
        // 0123456789abcdef0123456789abcdef.acme.example.net 60 TXT "value-256"
        let request = hex("
            460a 2800 0001 0000 0001 0001 0461 636d 6507 6578 616d 706c 6503 6e65 7400 0006
            0001 2030 3132 3334 3536 3738 3961 6263 6465 6630 3132 3334 3536 3738 3961 6263
            6465 66c0 0c00 1000 0100 0000 3c00 0a09 7661 6c75 652d 3235 360a 6d79 6365 6c2d
            7465 7374 0000 fa00 ff00 0000 0000 3d0b 686d 6163 2d73 6861 3235 3600 0000 6afc
            65c3 012c 0020 561b 4f6b 9281 ed3c 3223 a340 625e a993 9123 9ed2 3c30 245a 4582
            520c adc1 a2b1 460a 0000 0000");
        let answer = hex("
            460a a800 0001 0000 0000 0001 0461 636d 6507 6578 616d 706c 6503 6e65 7400 0006
            0001 0a6d 7963 656c 2d74 6573 7400 00fa 00ff 0000 0000 003d 0b68 6d61 632d 7368
            6132 3536 0000 006a fc65 c301 2c00 206d 3173 d4d1 6a8b b5ee b8e6 3c5c 30b9 770d
            0be7 8140 74ba 60cc 9754 6577 6cf5 d246 0a00 0000 00");
        let key = Key::new("mycel-test", Algorithm::HmacSha256, &secret());
        check_exchange(&key, &request, &answer, "value-256");
    }

    #[test]
    fn bind_hmac_sha512() {
        let request = hex(VECTOR_512_REQUEST);
        let answer = hex(VECTOR_512_ANSWER);
        let key = Key::new("mycel-test-512", Algorithm::HmacSha512, &secret());
        check_exchange(&key, &request, &answer, "value-512");
    }

    // nsupdate -y hmac-sha512:mycel-test-512:<SECRET>, TXT "value-512".
    const VECTOR_512_REQUEST: &str = "
    cd11 2800 0001 0000 0001 0001 0461 636d 6507 6578 616d 706c 6503 6e65 7400 0006
    0001 2030 3132 3334 3536 3738 3961 6263 6465 6630 3132 3334 3536 3738 3961 6263
    6465 66c0 0c00 1000 0100 0000 3c00 0a09 7661 6c75 652d 3531 320e 6d79 6365 6c2d
    7465 7374 2d35 3132 0000 fa00 ff00 0000 0000 5d0b 686d 6163 2d73 6861 3531 3200
    0000 6afc 65c4 012c 0040 141f d9c9 3671 ccda f1dc 8df4 3176 44a6 b88a e59e 5f0d
    7d0d 8a91 0640 f67e ecc2 c3c4 ea62 5a68 137f 1618 e720 a5c2 eebe 534f b726 9da0
    98d9 3f1f 198e 00d0 5150 cd11 0000 0000";
    const VECTOR_512_ANSWER: &str = "
    cd11 a800 0001 0000 0000 0001 0461 636d 6507 6578 616d 706c 6503 6e65 7400 0006
    0001 0e6d 7963 656c 2d74 6573 742d 3531 3200 00fa 00ff 0000 0000 005d 0b68 6d61
    632d 7368 6135 3132 0000 006a fc65 c401 2c00 407b 8fef f2d8 ae15 d501 98f0 20d5
    c593 b78d d7c6 2f05 7e51 15ad 1e04 8897 9565 bb0f abf8 d744 b6c5 ed6b 9699 4ec5
    a1ec 83a4 49b3 ec46 bfdd 3ec1 cf2a d162 8511 5fcd 1100 0000 00";

    #[test]
    fn signs_and_verifies_own_messages() {
        for algorithm in Algorithm::ALL {
            let key = Key::new("Key.Example.", algorithm, b"0123456789abcdef");
            assert_eq!(key.name(), "key.example");
            let msg = Builder::new(7, OPCODE_UPDATE)
                .question("acme.example.net", TYPE_SOA, CLASS_IN)
                .update(
                    "x.acme.example.net",
                    TYPE_TXT,
                    CLASS_IN,
                    60,
                    &txt_rdata("v"),
                )
                .finish();
            let (signed, mac) = sign(&msg, &key, None, 1_800_000_000, 0, &[]);
            let parsed = Message::parse(&signed).unwrap();
            let (record, tsig) = parsed.tsig().unwrap();
            assert_eq!(tsig.mac, mac);
            assert_eq!((record.class, record.ttl), (CLASS_ANY, 0));
            assert_eq!(tsig.algorithm, algorithm.name());
            verify(
                &signed,
                record.offset,
                tsig,
                &record.name,
                &key,
                None,
                1_800_000_100,
            )
            .unwrap();
            let other = Key::new("other", algorithm, b"0123456789abcdef");
            assert_eq!(
                verify(
                    &signed,
                    record.offset,
                    tsig,
                    &record.name,
                    &other,
                    None,
                    1_800_000_000
                ),
                Err(Invalid::BadKey)
            );
        }
        assert_eq!("HMAC-SHA384.".parse(), Ok(Algorithm::HmacSha384));
        assert!("hmac-md5".parse::<Algorithm>().is_err());
        let key = Key::new("k", Algorithm::HmacSha256, b"very secret");
        assert!(!format!("{key:?}").contains("secret\""));
    }

    #[test]
    fn secret_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("mycel-tsig-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("key");
        std::fs::write(&path, format!("{SECRET}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = Key::from_file("k", Algorithm::HmacSha256, &path).unwrap_err();
        assert!(err.contains("chmod 600"), "{err}");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        Key::from_file("k", Algorithm::HmacSha256, &path).unwrap();
        std::fs::write(&path, "not base64!").unwrap();
        let err = Key::from_file("k", Algorithm::HmacSha256, &path).unwrap_err();
        assert!(
            err.contains("not base64") && !err.contains("not base64!"),
            "{err}"
        );
        assert!(Key::from_file("k", Algorithm::HmacSha256, &dir.join("missing")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
