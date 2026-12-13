//! Byte-level Reader/Writer shared by the binary pipelines (PZ1/WZ1 containers,
//! PE layout parsing, marshal streams). Little-endian, panics on overrun in
//! `Reader::get*` (callers pre-validate or use `try_*`), so codec code reads
//! as a straight transcription of the container format.

/// Cursor-style reader over a byte slice.
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    pub fn pos(&self) -> usize {
        self.pos
    }

    pub fn seek(&mut self, pos: usize) {
        self.pos = pos;
    }

    pub fn skip(&mut self, n: usize) {
        self.pos += n;
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    pub fn is_done(&self) -> bool {
        self.remaining() == 0
    }

    pub fn peek_u8(&self) -> u8 {
        self.buf[self.pos]
    }

    pub fn get_u8(&mut self) -> u8 {
        let v = self.buf[self.pos];
        self.pos += 1;
        v
    }

    pub fn get_u16le(&mut self) -> u16 {
        let v = u16::from_le_bytes(self.buf[self.pos..self.pos + 2].try_into().unwrap());
        self.pos += 2;
        v
    }

    pub fn get_u32le(&mut self) -> u32 {
        let v = u32::from_le_bytes(self.buf[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        v
    }

    pub fn get_u64le(&mut self) -> u64 {
        let v = u64::from_le_bytes(self.buf[self.pos..self.pos + 8].try_into().unwrap());
        self.pos += 8;
        v
    }

    /// Borrow the next `n` bytes and advance.
    pub fn take(&mut self, n: usize) -> &'a [u8] {
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        s
    }

    /// ULEB128 (unsigned LEB128) varint.
    pub fn get_uleb(&mut self) -> u64 {
        let mut res = 0u64;
        let mut shift = 0u32;
        loop {
            let x = self.get_u8();
            res |= ((x & 0x7f) as u64) << shift;
            if x & 0x80 == 0 {
                return res;
            }
            shift += 7;
        }
    }
}

/// Growable little-endian byte writer.
#[derive(Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Writer { buf: Vec::new() }
    }

    pub fn with_capacity(cap: usize) -> Self {
        Writer { buf: Vec::with_capacity(cap) }
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn put_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn put_u16le(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn put_u32le(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn put_u64le(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn put_bytes(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    /// ULEB128 (unsigned LEB128) varint.
    pub fn put_uleb(&mut self, mut v: u64) {
        loop {
            let mut x = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                x |= 0x80;
            }
            self.buf.push(x);
            if v == 0 {
                return;
            }
        }
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_le() {
        let mut w = Writer::new();
        w.put_u8(0xAB);
        w.put_u16le(0x1234);
        w.put_u32le(0xDEADBEEF);
        w.put_u64le(0x0102030405060708);
        w.put_uleb(0);
        w.put_uleb(127);
        w.put_uleb(128);
        w.put_uleb(624485);
        let b = w.into_vec();
        let mut r = Reader::new(&b);
        assert_eq!(r.get_u8(), 0xAB);
        assert_eq!(r.get_u16le(), 0x1234);
        assert_eq!(r.get_u32le(), 0xDEADBEEF);
        assert_eq!(r.get_u64le(), 0x0102030405060708);
        assert_eq!(r.get_uleb(), 0);
        assert_eq!(r.get_uleb(), 127);
        assert_eq!(r.get_uleb(), 128);
        assert_eq!(r.get_uleb(), 624485);
        assert!(r.is_done());
    }

    #[test]
    fn take_and_remaining() {
        let b = [1u8, 2, 3, 4, 5];
        let mut r = Reader::new(&b);
        assert_eq!(r.take(2), &[1, 2]);
        assert_eq!(r.remaining(), 3);
        r.skip(1);
        assert_eq!(r.take(2), &[4, 5]);
        assert!(r.is_done());
    }

    #[test]
    fn seek_peek() {
        let b = [9u8, 8, 7];
        let mut r = Reader::new(&b);
        r.seek(2);
        assert_eq!(r.peek_u8(), 7);
        assert_eq!(r.pos(), 2);
    }
}
