use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SymbolId(pub u32);

/// Contiguous arena string interner with an open-addressed FxHash lookup table.
///
/// Stores all interned strings in a single `String` buffer with an offset array instead of
/// double-allocating `String`s in a `HashMap`, eliminating per-symbol heap allocations and
/// teardown `free()` overhead.
#[derive(Debug, Clone)]
pub struct StringInterner {
    buf: String,
    offsets: Vec<usize>,
    /// Open-addressed hash table storing `SymbolId.0 + 1` (`0` = empty slot).
    table: Vec<u32>,
}

impl Default for StringInterner {
    fn default() -> Self {
        Self {
            buf: String::new(),
            offsets: vec![0],
            table: Vec::new(),
        }
    }
}

#[inline]
fn fx_hash_bytes(bytes: &[u8]) -> u64 {
    const K: u64 = 0x517c_c1b7_2722_0a95;
    let mut hash: u64 = 0;
    let (chunks, rem) = bytes.as_chunks::<8>();
    for chunk in chunks {
        let word = u64::from_ne_bytes(*chunk);
        hash = (hash.rotate_left(5) ^ word).wrapping_mul(K);
    }
    for &b in rem {
        hash = (hash.rotate_left(5) ^ u64::from(b)).wrapping_mul(K);
    }
    hash
}

impl StringInterner {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    fn str_at(&self, id: u32) -> &str {
        let idx = id as usize;
        &self.buf[self.offsets[idx]..self.offsets[idx + 1]]
    }

    fn grow_table(&mut self) {
        let new_cap = if self.table.is_empty() {
            64
        } else {
            self.table.len() * 2
        };
        let mask = new_cap - 1;
        let mut new_table = vec![0u32; new_cap];
        let count = self.len() as u32;
        for id in 0..count {
            let s = self.str_at(id);
            let mut slot = (fx_hash_bytes(s.as_bytes()) as usize) & mask;
            while new_table[slot] != 0 {
                slot = (slot + 1) & mask;
            }
            new_table[slot] = id + 1;
        }
        self.table = new_table;
    }

    pub fn intern(&mut self, value: &str) -> SymbolId {
        let count = self.len();
        // Keep load factor <= 70% so linear probe chains stay ~1-2 steps.
        if self.table.is_empty() || (count + 1) * 10 > self.table.len() * 7 {
            self.grow_table();
        }
        let mask = self.table.len() - 1;
        let mut slot = (fx_hash_bytes(value.as_bytes()) as usize) & mask;
        loop {
            let entry = self.table[slot];
            if entry == 0 {
                let id = count as u32;
                self.buf.push_str(value);
                self.offsets.push(self.buf.len());
                self.table[slot] = id + 1;
                return SymbolId(id);
            }
            let existing_id = entry - 1;
            if self.str_at(existing_id) == value {
                return SymbolId(existing_id);
            }
            slot = (slot + 1) & mask;
        }
    }

    pub fn get(&self, value: &str) -> Option<SymbolId> {
        if self.table.is_empty() {
            return None;
        }
        let mask = self.table.len() - 1;
        let mut slot = (fx_hash_bytes(value.as_bytes()) as usize) & mask;
        loop {
            let entry = self.table[slot];
            if entry == 0 {
                return None;
            }
            let existing_id = entry - 1;
            if self.str_at(existing_id) == value {
                return Some(SymbolId(existing_id));
            }
            slot = (slot + 1) & mask;
        }
    }

    #[inline]
    pub fn resolve(&self, id: SymbolId) -> &str {
        self.str_at(id.0)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.offsets.len() - 1
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the exact encoded byte length produced by `encode_binary`.
    #[inline]
    pub fn encoded_binary_len(&self) -> usize {
        let buf_len = self.buf.len();
        let offset_width = if buf_len <= u32::MAX as usize { 4 } else { 8 };
        8 + buf_len + 1 + 8 + self.offsets.len() * offset_width + 8 + self.table.len() * 4
    }

    /// Writes the compact binary representation into `dst`, which must be exactly
    /// `self.encoded_binary_len()` bytes long.
    pub fn encode_binary_into(&self, dst: &mut [u8]) {
        debug_assert_eq!(dst.len(), self.encoded_binary_len());
        let buf_bytes = self.buf.as_bytes();
        let use_u32_offsets = buf_bytes.len() <= u32::MAX as usize;
        let offset_width = if use_u32_offsets { 4 } else { 8 };
        let mut pos = 0usize;

        dst[pos..pos + 8].copy_from_slice(&(buf_bytes.len() as u64).to_le_bytes());
        pos += 8;
        dst[pos..pos + buf_bytes.len()].copy_from_slice(buf_bytes);
        pos += buf_bytes.len();

        dst[pos] = u8::from(!use_u32_offsets);
        pos += 1;
        dst[pos..pos + 8].copy_from_slice(&(self.offsets.len() as u64).to_le_bytes());
        pos += 8;
        let offsets_bytes = self.offsets.len() * offset_width;
        if use_u32_offsets {
            for (slot, &off) in dst[pos..pos + offsets_bytes]
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .zip(&self.offsets)
            {
                *slot = (off as u32).to_le_bytes();
            }
        } else {
            for (slot, &off) in dst[pos..pos + offsets_bytes]
                .as_chunks_mut::<8>()
                .0
                .iter_mut()
                .zip(&self.offsets)
            {
                *slot = (off as u64).to_le_bytes();
            }
        }
        pos += offsets_bytes;

        dst[pos..pos + 8].copy_from_slice(&(self.table.len() as u64).to_le_bytes());
        pos += 8;
        let table_bytes = self.table.len() * 4;
        for (slot, &entry) in dst[pos..pos + table_bytes]
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(&self.table)
        {
            *slot = entry.to_le_bytes();
        }
    }

    /// Appends a compact binary representation of the arena and open-addressed hash table.
    pub fn encode_binary(&self, out: &mut Vec<u8>) {
        let total = self.encoded_binary_len();
        let start = out.len();
        out.resize(start + total, 0);
        self.encode_binary_into(&mut out[start..]);
    }

    /// Decodes a `StringInterner` written by `encode_binary`, validating all arena and hash-table
    /// invariants so corrupted bytes safely return `None`.
    pub fn decode_binary(data: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let buf_len = usize::try_from(read_u64_le(data, &mut pos)?).ok()?;
        let buf_slice = read_slice(data, &mut pos, buf_len)?;
        let buf = String::from_utf8(buf_slice.to_vec()).ok()?;

        let wide_offsets = *read_slice(data, &mut pos, 1)?.first()?;
        if wide_offsets > 1 {
            return None;
        }
        let offsets_len = usize::try_from(read_u64_le(data, &mut pos)?).ok()?;
        if offsets_len == 0 {
            return None;
        }
        let mut offsets = Vec::with_capacity(offsets_len);
        let buf_bytes = buf.as_bytes();
        let mut prev = 0usize;
        if wide_offsets == 0 {
            let raw = read_slice(data, &mut pos, offsets_len.checked_mul(4)?)?;
            let chunks = raw.as_chunks::<4>().0;
            let first = u32::from_le_bytes(chunks[0]) as usize;
            if first != 0 {
                return None;
            }
            offsets.push(0);
            for chunk in &chunks[1..] {
                let off = u32::from_le_bytes(*chunk) as usize;
                if off < prev
                    || off > buf_len
                    || (off < buf_len && (buf_bytes[off] & 0xC0) == 0x80)
                {
                    return None;
                }
                prev = off;
                offsets.push(off);
            }
        } else {
            let raw = read_slice(data, &mut pos, offsets_len.checked_mul(8)?)?;
            let chunks = raw.as_chunks::<8>().0;
            let first = usize::try_from(u64::from_le_bytes(chunks[0])).ok()?;
            if first != 0 {
                return None;
            }
            offsets.push(0);
            for chunk in &chunks[1..] {
                let off = usize::try_from(u64::from_le_bytes(*chunk)).ok()?;
                if off < prev
                    || off > buf_len
                    || (off < buf_len && (buf_bytes[off] & 0xC0) == 0x80)
                {
                    return None;
                }
                prev = off;
                offsets.push(off);
            }
        }
        if prev != buf_len {
            return None;
        }

        let num_strings = offsets_len - 1;
        let table_len = usize::try_from(read_u64_le(data, &mut pos)?).ok()?;
        if table_len == 0 {
            if num_strings != 0 {
                return None;
            }
        } else if !table_len.is_power_of_two() {
            return None;
        }
        let raw_table = read_slice(data, &mut pos, table_len.checked_mul(4)?)?;
        let table: Vec<u32> = raw_table
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_le_bytes(*c))
            .collect();
        let max_valid_slot = num_strings as u32;
        if table.iter().any(|&slot| slot > max_valid_slot) {
            return None;
        }
        if pos != data.len() {
            return None;
        }

        Some(Self {
            buf,
            offsets,
            table,
        })
    }
}

#[inline]
fn read_slice<'a>(data: &'a [u8], pos: &mut usize, len: usize) -> Option<&'a [u8]> {
    let end = pos.checked_add(len)?;
    let slice = data.get(*pos..end)?;
    *pos = end;
    Some(slice)
}

#[inline]
fn read_u64_le(data: &[u8], pos: &mut usize) -> Option<u64> {
    let bytes: [u8; 8] = read_slice(data, pos, 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intern_returns_stable_ids() {
        let mut interner = StringInterner::new();
        let a1 = interner.intern("alpha");
        let b = interner.intern("beta");
        let a2 = interner.intern("alpha");
        assert_eq!(a1, a2);
        assert_ne!(a1, b);
        assert_eq!(interner.resolve(a1), "alpha");
        assert_eq!(interner.resolve(b), "beta");
        assert_eq!(interner.len(), 2);
    }
}
