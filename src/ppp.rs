#[allow(dead_code)] // Pre-Stage 3 protocol codec; exercised by unit tests.
pub mod hdlc {
    const INIT: u16 = 0xffff;
    const GOOD: u16 = 0xf0b8;
    const MAX_RAW_FRAME: usize = 65535;

    fn fcs(mut f: u16, bytes: &[u8]) -> u16 {
        for &b in bytes {
            f ^= b as u16;
            for _ in 0..8 {
                f = if f & 1 != 0 { (f >> 1) ^ 0x8408 } else { f >> 1 };
            }
        }
        f
    }

    fn escape(b: u8) -> bool {
        b < 0x20 || (b & 0x7f) == 0x7d || (b & 0x7f) == 0x7e
    }

    pub fn encode(packet: &[u8]) -> Vec<u8> {
        let mut raw = vec![0xff, 0x03];
        raw.extend_from_slice(packet);
        let sum = !fcs(INIT, &raw);
        raw.extend_from_slice(&sum.to_le_bytes());
        let mut out = vec![0x7e];
        for b in raw {
            if escape(b) {
                out.extend_from_slice(&[0x7d, b ^ 0x20]);
            } else {
                out.push(b);
            }
        }
        out.push(0x7e);
        out
    }

    pub fn decode(frame: &[u8]) -> Result<Vec<u8>, &'static str> {
        let mut raw = Vec::new();
        let mut escaped = false;
        for &b in frame.iter().filter(|&&b| b != 0x7e) {
            if escaped {
                raw.push(b ^ 0x20);
                escaped = false;
            } else if b == 0x7d {
                escaped = true;
            } else if b >= 0x20 {
                raw.push(b);
            }
            if raw.len() > MAX_RAW_FRAME {
                return Err("HDLC frame exceeds maximum size");
            }
        }
        if escaped || raw.len() < 4 {
            return Err("truncated HDLC frame");
        }
        if fcs(INIT, &raw) != GOOD {
            return Err("invalid HDLC FCS");
        }
        if raw[0..2] != [0xff, 0x03] {
            return Err("invalid PPP address/control fields");
        }
        raw.truncate(raw.len() - 2);
        Ok(raw[2..].to_vec())
    }

    #[derive(Default)]
    pub struct Decoder {
        cur: Vec<u8>,
        escaped: bool,
    }

    impl Decoder {
        pub fn feed(&mut self, input: &[u8]) -> Result<Vec<Vec<u8>>, &'static str> {
            let mut out = Vec::new();
            for &b in input {
                if b == 0x7e {
                    if self.escaped {
                        self.cur.clear();
                        self.escaped = false;
                        return Err("truncated escape before HDLC flag");
                    }
                    if !self.cur.is_empty() {
                        let raw = std::mem::take(&mut self.cur);
                        if raw.len() < 4 {
                            return Err("truncated HDLC frame");
                        }
                        if fcs(INIT, &raw) != GOOD {
                            return Err("invalid HDLC FCS");
                        }
                        if raw[0..2] != [0xff, 0x03] {
                            return Err("invalid PPP address/control fields");
                        }
                        out.push(raw[2..raw.len() - 2].to_vec());
                    }
                } else if self.escaped {
                    self.cur.push(b ^ 0x20);
                    self.escaped = false;
                } else if b == 0x7d {
                    self.escaped = true;
                } else if b >= 0x20 {
                    self.cur.push(b);
                }
                if self.cur.len() > MAX_RAW_FRAME {
                    self.cur.clear();
                    return Err("HDLC frame exceeds maximum size");
                }
            }
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::hdlc;

    #[test]
    fn round_trips_with_escaped_bytes() {
        let pkt = vec![0x00, 0x1f, 0x20, 0x7d, 0x7e, 0xfd, 0xfe, 0xff];
        let enc = hdlc::encode(&pkt);
        assert_eq!(hdlc::decode(&enc).unwrap(), pkt);
    }

    #[test]
    fn rejects_bad_fcs_and_truncated_frame() {
        let mut enc = hdlc::encode(b"\xc0\x21\x01\x02");
        let last_payload = enc.len() - 2;
        enc[last_payload] ^= 0xff;
        assert_eq!(hdlc::decode(&enc), Err("invalid HDLC FCS"));
        assert_eq!(hdlc::decode(&[0x7e, 0x7d, 0x7e]), Err("truncated HDLC frame"));
    }

    #[test]
    fn streaming_decoder_handles_split_and_concatenated_frames() {
        let f1 = hdlc::encode(b"\xc0\x21\x01");
        let f2 = hdlc::encode(b"\x80\x21\x02\x7e\x7d");
        let mut stream = Vec::new();
        stream.extend_from_slice(&f1);
        // Shared flag byte between frames is valid RFC 1662 framing.
        stream.extend_from_slice(&f2[1..]);

        let mut dec = hdlc::Decoder::default();
        assert!(dec.feed(&stream[..3]).unwrap().is_empty());
        let packets = dec.feed(&stream[3..]).unwrap();
        assert_eq!(packets, vec![b"\xc0\x21\x01".to_vec(), b"\x80\x21\x02\x7e\x7d".to_vec()]);
    }
}
