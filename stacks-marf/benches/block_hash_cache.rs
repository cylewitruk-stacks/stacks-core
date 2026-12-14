// Copyright (C) 2026 Stacks Open Internet Foundation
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

//! Warm forward lookups by local MARF block ID. Construction and misses are untimed.

use std::hint::black_box;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use stacks_common::types::chainstate::StacksBlockId;
use stacks_marf::cache::BlockHashCache;

/// Visit every key once per sweep. An odd stride permutes each power-of-two working set.
fn bench_block_hash_cache(c: &mut Criterion) {
    let mut group = c.benchmark_group("block_hash_cache");
    for entries in [1_u32, 4_096, 65_536] {
        let mut cache = BlockHashCache::new();
        for id in 0..entries {
            let mut bytes = [0; 32];
            bytes[..4].copy_from_slice(&id.to_le_bytes());
            cache.store_block_hash(id, StacksBlockId(bytes));
        }

        // Keep the number of lookups constant as the working set grows.
        let ids: Vec<_> = (0..65_536).map(|i| (i * 4051) % entries).collect();
        group.throughput(Throughput::Elements(ids.len() as u64));
        group.bench_with_input(BenchmarkId::new("hits", entries), &ids, |b, ids| {
            b.iter(|| {
                for &id in black_box(ids.as_slice()) {
                    let hash = cache
                        .get_block_hash_caching(id, |_| Err(()))
                        .expect("all block IDs were preloaded");
                    black_box(hash);
                }
            });
        });
    }
}

criterion_group!(benches, bench_block_hash_cache);
criterion_main!(benches);
