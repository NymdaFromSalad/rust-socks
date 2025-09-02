use std::collections::HashMap;

// UDP fragmentation buffer manager
pub struct FragBuffer {
    fragments: HashMap<u8, Vec<u8>>, // frag index -> payload
    total_fragments: Option<u8>,
    received: u8,
}

impl FragBuffer {
    pub fn new() -> Self {
        Self {
            fragments: HashMap::new(),
            total_fragments: None,
            received: 0,
        }
    }

    pub fn insert_fragment(&mut self, frag: u8, payload: &[u8]) {
        if !self.fragments.contains_key(&frag) {
            self.fragments.insert(frag, payload.to_vec());
            self.received += 1;
            if frag == 0 {
                // frag==0 means last fragment
                self.total_fragments = Some(self.received);
            }
        }
    }

    pub fn is_complete(&self) -> bool {
        match self.total_fragments {
            Some(total) => self.received >= total,
            None => false,
        }
    }

    pub fn assemble(&self) -> Option<Vec<u8>> {
        if !self.is_complete() {
            return None;
        }
        let mut out = Vec::new();
        // Fragments go from high frag number to 0 (per RFC 1928 fragment ordering)
        // We reverse order because frag==0 is last fragment
        let mut frags: Vec<_> = self.fragments.keys().cloned().collect();
        frags.sort_by(|a,b| b.cmp(a)); // descending
        for f in frags {
            if let Some(payload) = self.fragments.get(&f) {
                out.extend(payload);
            } else {
                return None;
            }
        }
        Some(out)
    }
}