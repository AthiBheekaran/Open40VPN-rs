pub mod hdlc {
    const INIT:u16=0xffff; const GOOD:u16=0xf0b8;
    fn fcs(mut f:u16, bytes:&[u8])->u16 { for &b in bytes { f^=b as u16; for _ in 0..8 { f=if f&1!=0 {(f>>1)^0x8408} else {f>>1}; } } f }
    fn escape(b:u8)->bool { b<0x20 || (b&0x7f)==0x7d || (b&0x7f)==0x7e }
    pub fn encode(packet:&[u8])->Vec<u8> {
        let mut raw=vec![0xff,0x03]; raw.extend_from_slice(packet); let sum=!fcs(INIT,&raw); raw.extend_from_slice(&sum.to_le_bytes());
        let mut out=vec![0x7e]; for b in raw { if escape(b) {out.extend_from_slice(&[0x7d,b^0x20]);} else {out.push(b);} } out.push(0x7e); out
    }
    pub fn decode(frame:&[u8])->Result<Vec<u8>,&'static str> {
        let mut raw=Vec::new(); let mut escaped=false;
        for &b in frame.iter().filter(|&&b|b!=0x7e) { if escaped {raw.push(b^0x20);escaped=false;} else if b==0x7d {escaped=true;} else if b>=0x20 {raw.push(b);} }
        if escaped || raw.len()<4 {return Err("truncated HDLC frame");}
        if fcs(INIT,&raw)!=GOOD {return Err("invalid HDLC FCS");}
        if raw[0..2]!=[0xff,0x03] {return Err("invalid PPP address/control fields");}
        raw.truncate(raw.len()-2); Ok(raw[2..].to_vec())
    }
}
