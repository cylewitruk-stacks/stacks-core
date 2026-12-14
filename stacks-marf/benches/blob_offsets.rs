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

//! Warm blob-offset lookups at different levels of locality. No blob I/O is timed.

use std::hint::black_box;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use rusqlite::Connection;
use stacks_common::types::chainstate::StacksBlockId;
use stacks_marf::file::TrieFile;
use stacks_marf::trie_sql;

/// Vary consecutive reads per block, including a control that switches on every lookup.
fn bench_blob_offsets(c: &mut Criterion) {
    let mut db = Connection::open_in_memory().unwrap();
    trie_sql::create_tables_if_needed(&mut db).unwrap();
    trie_sql::migrate_tables_if_needed::<StacksBlockId>(&mut db).unwrap();
    let mut blobs = TrieFile::from_db_path(":memory:", false).unwrap();
    let mut blocks = Vec::new();
    for i in 0_u64..1024 {
        let mut bytes = [0; 32];
        bytes[..8].copy_from_slice(&i.to_le_bytes());
        let offset = i * 4096;
        let id =
            trie_sql::write_external_trie_blob(&db, &StacksBlockId(bytes), offset, 4096).unwrap();
        assert_eq!(blobs.get_trie_offset(&db, id).unwrap(), offset);
        blocks.push(id);
    }

    let mut group = c.benchmark_group("blob_offsets");
    for run in [1, 4, 16] {
        let ids: Vec<_> = blocks
            .iter()
            .flat_map(|&id| std::iter::repeat_n(id, run))
            .collect();
        group.throughput(Throughput::Elements(ids.len() as u64));
        group.bench_with_input(BenchmarkId::new("reads_per_block", run), &ids, |b, ids| {
            b.iter(|| {
                for &id in black_box(ids.as_slice()) {
                    black_box(blobs.get_trie_offset(&db, id).unwrap());
                }
            });
        });
    }
}

criterion_group!(benches, bench_blob_offsets);
criterion_main!(benches);
