//! Byte cursors and QUIC variable-length integers (RFC 9000 §16).

/// Input ended before a complete value could be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Truncated;

/// Output buffer is too small or the value cannot be represented by the encoding.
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
    #[cfg(test)]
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
    pub fn u32(&mut self, v: u32) -> Result<(), BufferFull> {
        self.bytes(&v.to_be_bytes())
    }
    pub fn varint(&mut self, v: u64) -> Result<(), BufferFull> {
        self.varint_fixed(v, varint_len(v))
    }
    /// Write a varint using exactly `len` bytes (1, 2, 4 or 8).
    pub fn varint_fixed(&mut self, v: u64, len: usize) -> Result<(), BufferFull> {
        if v > VARINT_MAX || !matches!(len, 1 | 2 | 4 | 8) || varint_len(v) > len {
            return Err(BufferFull);
        }
        match len {
            1 => self.u8(v as u8),
            2 => self.u16(v as u16 | VARINT_2_PREFIX),
            4 => self.u32(v as u32 | 0x8000_0000),
            8 => self.bytes(&(v | 0xc000_0000_0000_0000).to_be_bytes()),
            _ => Err(BufferFull),
        }
    }
    /// Overwrite a 2-byte big-endian length in the written prefix.
    pub fn patch_u16(&mut self, at: usize, v: u16) -> Result<(), BufferFull> {
        self.patch(at, &v.to_be_bytes())
    }
    /// Overwrite a 3-byte big-endian length in the written prefix.
    pub fn patch_u24(&mut self, at: usize, v: u32) -> Result<(), BufferFull> {
        if v > 0x00ff_ffff {
            return Err(BufferFull);
        }
        self.patch(at, &v.to_be_bytes()[1..])
    }
    fn patch(&mut self, at: usize, value: &[u8]) -> Result<(), BufferFull> {
        let end = at.checked_add(value.len()).ok_or(BufferFull)?;
        self.buf[..self.pos]
            .get_mut(at..end)
            .ok_or(BufferFull)?
            .copy_from_slice(value);
        Ok(())
    }
    /// Write a u16-length-prefixed block produced by `f`.
    pub fn vec16<F>(&mut self, f: F) -> Result<(), BufferFull>
    where
        F: FnOnce(&mut Self) -> Result<(), BufferFull>,
    {
        let at = self.skip(2)?;
        let result = (|| {
            f(self)?;
            let n = self.pos - at - 2;
            self.patch_u16(at, u16::try_from(n).map_err(|_| BufferFull)?)
        })();
        if result.is_err() {
            self.pos = at;
        }
        result
    }
    pub fn vec8<F>(&mut self, f: F) -> Result<(), BufferFull>
    where
        F: FnOnce(&mut Self) -> Result<(), BufferFull>,
    {
        let at = self.skip(1)?;
        let result = (|| {
            f(self)?;
            let n = self.pos - at - 1;
            self.patch(at, &[u8::try_from(n).map_err(|_| BufferFull)?])
        })();
        if result.is_err() {
            self.pos = at;
        }
        result
    }
    pub fn vec24<F>(&mut self, f: F) -> Result<(), BufferFull>
    where
        F: FnOnce(&mut Self) -> Result<(), BufferFull>,
    {
        let at = self.skip(3)?;
        let result = (|| {
            f(self)?;
            let n = self.pos - at - 3;
            self.patch_u24(at, u32::try_from(n).map_err(|_| BufferFull)?)
        })();
        if result.is_err() {
            self.pos = at;
        }
        result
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
        for n in [u32::MAX as u64, 1u64 << 32, (1u64 << 32) + 1, VARINT_MAX] {
            let mut w = Writer::new(&mut b);
            w.varint(n).unwrap();
            let result = Reader::new(w.written()).varint_usize();
            assert_eq!(result, usize::try_from(n).map_err(|_| Truncated));
            #[cfg(target_pointer_width = "32")]
            if n > u32::MAX as u64 {
                assert_eq!(result, Err(Truncated));
            }
        }
    }
}

#[cfg(test)]
mod writer_boundary_tests {
    use super::*;

    #[test]
    fn rejects_invalid_varints_without_advancing() {
        let mut buf = [0; 8];
        let mut w = Writer::new(&mut buf);
        for (value, len) in [
            (64, 1),
            (16384, 2),
            (1 << 30, 4),
            (1 << 62, 8),
            (0, 0),
            (0, 3),
        ] {
            assert_eq!(w.varint_fixed(value, len), Err(BufferFull));
            assert!(w.is_empty());
        }
        assert_eq!(w.varint(VARINT_MAX + 1), Err(BufferFull));
        assert!(w.is_empty());
        w.varint_fixed(37, 8).unwrap();
        assert_eq!(Reader::new(w.written()).varint(), Ok(37));
    }

    #[test]
    fn vector_failure_restores_written_prefix() {
        let mut buf = [0; 260];
        let mut w = Writer::new(&mut buf);
        w.u8(42).unwrap();
        assert_eq!(w.vec8(|w| w.skip(256).map(|_| ())), Err(BufferFull));
        assert_eq!(w.written(), &[42]);
        assert_eq!(w.vec16(|w| w.skip(300).map(|_| ())), Err(BufferFull));
        assert_eq!(w.written(), &[42]);
        w.vec8(|w| w.bytes(b"ok")).unwrap();
        assert_eq!(w.written(), &[42, 2, b'o', b'k']);
    }

    #[test]
    fn patches_are_checked_against_written_prefix() {
        let mut buf = [0; 8];
        let mut w = Writer::new(&mut buf);
        w.skip(3).unwrap();
        assert_eq!(w.patch_u16(usize::MAX, 1), Err(BufferFull));
        assert_eq!(w.patch_u16(2, 1), Err(BufferFull));
        assert_eq!(w.patch_u24(0, 1 << 24), Err(BufferFull));
        w.patch_u24(0, 0xabcdef).unwrap();
        assert_eq!(w.written(), &[0xab, 0xcd, 0xef]);
    }

    #[test]
    fn varint_roundtrips_across_all_width_boundaries() {
        for v in [
            0,
            1,
            63,
            64,
            16383,
            16384,
            (1 << 30) - 1,
            1 << 30,
            VARINT_MAX,
        ] {
            for width in [1, 2, 4, 8] {
                let mut buf = [0; 8];
                let mut w = Writer::new(&mut buf);
                if width >= varint_len(v) {
                    w.varint_fixed(v, width).unwrap();
                    let mut r = Reader::new(w.written());
                    assert_eq!(r.varint(), Ok(v));
                    assert!(r.is_empty());
                } else {
                    assert_eq!(w.varint_fixed(v, width), Err(BufferFull));
                }
            }
        }
    }
}
