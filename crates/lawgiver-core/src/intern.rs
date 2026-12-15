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
