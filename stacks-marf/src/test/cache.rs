// Copyright (C) 2026 Stacks Open Internet Foundation
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <http://www.gnu.org/licenses/>.

use stacks_common::types::chainstate::BlockHeaderHash;

use crate::cache::BlockHashCache;

/// Successful lookups populate both directions and hits never call storage again.
#[test]
fn block_hash_hits_and_reverse_lookup() {
    let mut cache = BlockHashCache::new();
    for (i, id) in [0, 1, 256, 65536, u32::MAX].into_iter().enumerate() {
        let expected = BlockHeaderHash([i as u8; 32]);
        let found = cache
            .get_block_hash_caching(id, |requested| {
                assert_eq!(requested, id);
                Ok::<_, ()>(expected.clone())
            })
            .unwrap();
        assert_eq!(found, &expected);
        assert_eq!(cache.ref_block_hash(id), Some(&expected));
        assert_eq!(cache.load_block_id(&expected), Some(id));
        assert_eq!(
            cache.get_block_hash_caching(id, |_| Err(())).unwrap(),
            &expected
        );
    }
}

/// Storage errors remain retryable and cannot publish a cache entry.
#[test]
fn failed_block_hash_lookup_is_not_cached() {
    let mut cache = BlockHashCache::new();
    let expected = BlockHeaderHash([7; 32]);
    assert_eq!(
        cache.get_block_hash_caching(7, |_| Err("missing")),
        Err("missing")
    );
    assert_eq!(cache.ref_block_hash(7), None);
    assert_eq!(cache.load_block_id(&expected), None);
    assert_eq!(
        cache
            .get_block_hash_caching(7, |_| Ok::<_, &str>(expected.clone()))
            .unwrap(),
        &expected
    );
    assert_eq!(cache.load_block_id(&expected), Some(7));
}
