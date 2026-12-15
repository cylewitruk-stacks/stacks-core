// Copyright (C) 2013-2020 Blockstack PBC, a public benefit corporation
// Copyright (C) 2020-2026 Stacks Open Internet Foundation
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

use std::collections::hash_map::Entry;
use std::collections::HashMap;

use crate::MarfTrieId;

/// A block hash can be cached before its hash-to-ID mapping is needed.
struct CachedBlockHash<T> {
    /// Hash for this database's local block ID.
    hash: T,
    /// Whether the hash-to-ID map already contains this entry.
    reverse_cached: bool,
}

/// Cache MARF block hash/block ID lookups.
pub struct BlockHashCache<T: MarfTrieId> {
    /// Map each local trie ID (SQLite rowid) to its block hash.
    ///
    /// Entries are never evicted.
    block_hash_cache: HashMap<u32, CachedBlockHash<T>>,

    /// Map block hashes back to local IDs as needed.
    block_id_cache: HashMap<T, u32>,
}

impl<T: MarfTrieId> BlockHashCache<T> {
    pub fn new() -> BlockHashCache<T> {
        BlockHashCache {
            block_hash_cache: HashMap::new(),
            block_id_cache: HashMap::new(),
        }
    }

    /// Resolve a hash and populate both lookup directions after success.
    pub fn get_block_hash_caching<E, F: FnOnce(u32) -> Result<T, E>>(
        &mut self,
        id: u32,
        lookup: F,
    ) -> Result<&T, E> {
        self.get_block_hash_caching_impl::<E, F, true>(id, lookup)
    }

    /// Resolve a hash without requiring or populating its reverse lookup.
    pub fn get_block_hash_forward_only<E, F: FnOnce(u32) -> Result<T, E>>(
        &mut self,
        id: u32,
        lookup: F,
    ) -> Result<&T, E> {
        self.get_block_hash_caching_impl::<E, F, false>(id, lookup)
    }

    /// Share lookup/error handling while keeping reverse work off forward-only hits.
    fn get_block_hash_caching_impl<E, F, const CACHE_REVERSE: bool>(
        &mut self,
        id: u32,
        lookup: F,
    ) -> Result<&T, E>
    where
        F: FnOnce(u32) -> Result<T, E>,
    {
        match self.block_hash_cache.entry(id) {
            Entry::Occupied(occupied_entry) => {
                let entry = occupied_entry.into_mut();

                // Sealing may already have cached the hash without its reverse mapping.
                if CACHE_REVERSE && !entry.reverse_cached {
                    self.block_id_cache.entry(entry.hash.clone()).or_insert(id);
                    entry.reverse_cached = true;
                }

                Ok(&entry.hash)
            }

            Entry::Vacant(vacant_entry) => {
                let hash = lookup(id)?;

                if CACHE_REVERSE {
                    self.block_id_cache.insert(hash.clone(), id);
                }

                Ok(&vacant_entry
                    .insert(CachedBlockHash {
                        hash,
                        reverse_cached: CACHE_REVERSE,
                    })
                    .hash)
            }
        }
    }

    /// Record both lookup directions, reusing a matching ID-to-hash entry.
    /// Return false without changing either map if the ID has a different hash.
    pub fn publish_block_hash(&mut self, block_id: u32, block_hash: T) -> bool {
        match self.block_hash_cache.entry(block_id) {
            Entry::Occupied(mut entry) => {
                if entry.get().hash != block_hash {
                    return false;
                }

                entry.get_mut().reverse_cached = true;
            }
            Entry::Vacant(entry) => {
                entry.insert(CachedBlockHash {
                    hash: block_hash.clone(),
                    reverse_cached: true,
                });
            }
        }

        self.block_id_cache.insert(block_hash, block_id);
        true
    }

    /// Cache a new block ID and hash, rejecting a duplicate ID.
    pub fn store_block_hash(&mut self, block_id: u32, block_hash: T) {
        assert!(!self.block_hash_cache.contains_key(&block_id));
        assert!(self.publish_block_hash(block_id, block_hash));
    }

    /// Get an immutable reference to a block hash, given the ID
    pub fn ref_block_hash(&self, block_id: u32) -> Option<&T> {
        self.block_hash_cache
            .get(&block_id)
            .map(|entry| &entry.hash)
    }

    /// Return the cached ID for a block hash, if present.
    pub fn load_block_id(&self, block_hash: &T) -> Option<u32> {
        self.block_id_cache.get(block_hash).copied()
    }
}
