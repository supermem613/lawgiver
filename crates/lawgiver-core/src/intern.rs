use std::collections::HashMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SymbolId(pub u32);

#[derive(Debug, Default, Clone)]
pub struct StringInterner {
    to_id: HashMap<String, SymbolId>,
    to_str: Vec<String>,
}

impl StringInterner {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn intern(&mut self, value: &str) -> SymbolId {
        if let Some(&id) = self.to_id.get(value) {
            return id;
        }
        let id = SymbolId(self.to_str.len() as u32);
        let owned = value.to_owned();
        self.to_str.push(owned.clone());
        self.to_id.insert(owned, id);
        id
    }

    pub fn get(&self, value: &str) -> Option<SymbolId> {
        self.to_id.get(value).copied()
    }

    pub fn resolve(&self, id: SymbolId) -> &str {
        &self.to_str[id.0 as usize]
    }

    pub fn len(&self) -> usize {
        self.to_str.len()
    }

    pub fn is_empty(&self) -> bool {
        self.to_str.is_empty()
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
