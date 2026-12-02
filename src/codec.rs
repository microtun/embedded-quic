//! Byte cursors and QUIC variable-length integers (RFC 9000 §16).

/// Input ended before a complete value could be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Truncated;

/// Output buffer is too small.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BufferFull;

/// Two of the 64 bits encode the integer length (RFC 9000 §16).
pub const VARINT_MAX: u64 = (1 << 62) - 1;

/// Largest encoding length in bytes (RFC 9000 §16).
pub(crate) const MAX_VARINT_LEN: usize = 8;
/// Two-byte varint prefix: the high two bits are `01` (RFC 9000 §16).
pub(crate) const VARINT_2_PREFIX: u16 = 0x4000;

// The high two bits encode log2(length); the other six carry value bits.
const VARINT_LEN_SHIFT: u8 = 6;
const VARINT_FIRST_BYTE_MASK: u8 = 0x3f;

#[inline]
pub const fn varint_len(v: u64) -> usize {
    // The four encodings have 6, 14, 30 and 62 value bits, respectively.
    if v < 1 << 6 {
        1
    } else if v < 1 << 14 {
        2
    } else if v < 1 << 30 {
        4
    } else {
        8
    }
}

#[derive(Clone)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    #[inline]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    #[inline]
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }
    #[inline]
    pub fn position(&self) -> usize {
        self.pos
    }
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], Truncated> {
        if self.remaining() < n {
            return Err(Truncated);
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    pub fn rest(&mut self) -> &'a [u8] {
        let s = &self.buf[self.pos..];
        self.pos = self.buf.len();
        s
    }
    pub fn peek_u8(&self) -> Result<u8, Truncated> {
        self.buf.get(self.pos).copied().ok_or(Truncated)
    }
    pub fn u8(&mut self) -> Result<u8, Truncated> {
        Ok(self.bytes(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16, Truncated> {
        let b = self.bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    pub fn u24(&mut self) -> Result<u32, Truncated> {
        let b = self.bytes(3)?;
        Ok(u32::from_be_bytes([0, b[0], b[1], b[2]]))
    }
    pub fn u32(&mut self) -> Result<u32, Truncated> {
        let b = self.bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    pub fn varint(&mut self) -> Result<u64, Truncated> {
        let first = self.u8()?;
        let len = 1usize << (first >> VARINT_LEN_SHIFT);
        let mut v = (first & VARINT_FIRST_BYTE_MASK) as u64;
        for _ in 1..len {
            v = (v << 8) | self.u8()? as u64;
        }
        Ok(v)
    }
    /// Decode a length without truncating on 32-bit targets.
    pub fn varint_usize(&mut self) -> Result<usize, Truncated> {
        usize::try_from(self.varint()?).map_err(|_| Truncated)
    }
    /// `u8`-length-prefixed vector.
    pub fn vec8(&mut self) -> Result<&'a [u8], Truncated> {
        let n = self.u8()? as usize;
        self.bytes(n)
    }
    /// `u16`-length-prefixed vector.
    pub fn vec16(&mut self) -> Result<&'a [u8], Truncated> {
        let n = self.u16()? as usize;
        self.bytes(n)
    }
    /// `u24`-length-prefixed vector.
    pub fn vec24(&mut self) -> Result<&'a [u8], Truncated> {
        let n = self.u24()? as usize;
        self.bytes(n)
    }
}

pub struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> Writer<'a> {
    #[inline]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    #[inline]
    pub fn len(&self) -> usize {
        self.pos
    }
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.pos == 0
    }
    #[inline]
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
    pub fn written(&self) -> &[u8] {
        &self.buf[..self.pos]
    }
    pub fn buf_mut(&mut self) -> &mut [u8] {
        self.buf
    }
    pub fn bytes(&mut self, b: &[u8]) -> Result<(), BufferFull> {
        if self.remaining() < b.len() {
            return Err(BufferFull);
        }
        self.buf[self.pos..self.pos + b.len()].copy_from_slice(b);
        self.pos += b.len();
        Ok(())
    }
    /// Reserve `n` zeroed bytes and return their starting offset.
    pub fn skip(&mut self, n: usize) -> Result<usize, BufferFull> {
        if self.remaining() < n {
            return Err(BufferFull);
        }
        let at = self.pos;
        self.buf[at..at + n].fill(0);
        self.pos += n;
        Ok(at)
    }
    pub fn u8(&mut self, v: u8) -> Result<(), BufferFull> {
        self.bytes(&[v])
    }
    pub fn u16(&mut self, v: u16) -> Result<(), BufferFull> {
        self.bytes(&v.to_be_bytes())
    }
    pub fn u24(&mut self, v: u32) -> Result<(), BufferFull> {
        self.bytes(&v.to_be_bytes()[1..])
    }
    pub fn u32(&mut self, v: u32) -> Result<(), BufferFull> {
        self.bytes(&v.to_be_bytes())
    }
    pub fn varint(&mut self, v: u64) -> Result<(), BufferFull> {
        debug_assert!(v <= VARINT_MAX);
        match varint_len(v) {
            1 => self.u8(v as u8),
            2 => self.u16(v as u16 | VARINT_2_PREFIX),
            // Four-byte (`10`) and eight-byte (`11`) length prefixes.
            4 => self.u32(v as u32 | 0x8000_0000),
            _ => self.bytes(&(v | 0xc000_0000_0000_0000).to_be_bytes()),
        }
    }
    /// Write a varint using exactly `len` bytes (1, 2, 4 or 8).
    pub fn varint_fixed(&mut self, v: u64, len: usize) -> Result<(), BufferFull> {
        match len {
            1 => self.u8(v as u8),
            2 => self.u16(v as u16 | VARINT_2_PREFIX),
            // Four-byte (`10`) and eight-byte (`11`) length prefixes.
            4 => self.u32(v as u32 | 0x8000_0000),
            _ => self.bytes(&(v | 0xc000_0000_0000_0000).to_be_bytes()),
        }
    }
    /// Overwrite a 2-byte big-endian length at `at`.
    pub fn patch_u16(&mut self, at: usize, v: u16) {
        self.buf[at..at + 2].copy_from_slice(&v.to_be_bytes());
    }
    pub fn patch_u24(&mut self, at: usize, v: u32) {
        self.buf[at..at + 3].copy_from_slice(&v.to_be_bytes()[1..]);
    }
    /// Write a u16-length-prefixed block produced by `f`.
    pub fn vec16<F>(&mut self, f: F) -> Result<(), BufferFull>
    where
        F: FnOnce(&mut Self) -> Result<(), BufferFull>,
    {
        let at = self.skip(2)?;
        f(self)?;
        let n = self.pos - at - 2;
        self.patch_u16(at, n as u16);
        Ok(())
    }
    pub fn vec8<F>(&mut self, f: F) -> Result<(), BufferFull>
    where
        F: FnOnce(&mut Self) -> Result<(), BufferFull>,
    {
        let at = self.skip(1)?;
        f(self)?;
        let n = self.pos - at - 1;
        self.buf[at] = n as u8;
        Ok(())
    }
    pub fn vec24<F>(&mut self, f: F) -> Result<(), BufferFull>
    where
        F: FnOnce(&mut Self) -> Result<(), BufferFull>,
    {
        let at = self.skip(3)?;
        f(self)?;
        let n = self.pos - at - 3;
        self.patch_u24(at, n as u32);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_rfc_examples() {
        // RFC 9000 Appendix A.1
        let cases: &[(&[u8], u64)] = &[
            (
                &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
                151_288_809_941_952_652,
            ),
            (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
            (&[0x7b, 0xbd], 15_293),
            (&[0x25], 37),
            (&[0x40, 0x25], 37),
        ];
        for (bytes, v) in cases {
            assert_eq!(Reader::new(bytes).varint().unwrap(), *v);
        }
        let mut b = [0u8; 8];
        let mut w = Writer::new(&mut b);
        w.varint(151_288_809_941_952_652).unwrap();
        assert_eq!(w.written(), cases[0].0);
    }
}

#[cfg(test)]
mod checked_length_tests {
    use super::*;
    #[test]
    fn checked_varint_length_does_not_truncate() {
        let mut b = [0; 8];
        let mut w = Writer::new(&mut b);
        let n = (1u64 << 32) + 1;
        w.varint(n).unwrap();
        let result = Reader::new(w.written()).varint_usize();
        assert_eq!(result, usize::try_from(n).map_err(|_| Truncated));
        if usize::BITS == 32 {
            assert!(result.is_err());
        }
    }
}
