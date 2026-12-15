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

use std::{assert_matches, fs};

use rusqlite::{params, Connection, OpenFlags};
use stacks_common::util::db::{self, sqlite_open};

use super::*;
use crate::file::*;
use crate::*;

fn db_path(test_name: &str) -> String {
    let path = format!("/tmp/{}.sqlite", test_name);
    path
}

fn setup_db(test_name: &str) -> Connection {
    let path = db_path(test_name);
    if fs::metadata(&path).is_ok() {
        fs::remove_file(&path).unwrap();
    }

    let mut db = sqlite_open(
        &path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        true,
    )
    .unwrap();
    trie_sql::create_tables_if_needed(&mut db).unwrap();
    db
}

#[test]
fn test_load_store_trie_blob() {
    let mut db = setup_db("test_load_store_trie_blob");
    let mut blobs = TrieFile::from_db_path(&db_path("test_load_store_trie_blob"), false).unwrap();
    trie_sql::migrate_tables_if_needed::<BlockHeaderHash>(&mut db).unwrap();

    blobs
        .store_trie_blob::<BlockHeaderHash>(&db, &BlockHeaderHash([0x01; 32]), &[1, 2, 3, 4, 5])
        .unwrap();
    blobs
        .store_trie_blob::<BlockHeaderHash>(
            &db,
            &BlockHeaderHash([0x02; 32]),
            &[10, 20, 30, 40, 50],
        )
        .unwrap();

    let block_id = trie_sql::get_block_identifier(&db, &BlockHeaderHash([0x01; 32])).unwrap();
    assert_eq!(blobs.get_trie_offset(&db, block_id).unwrap(), 0);

    let buf = blobs.read_trie_blob(&db, block_id).unwrap();
    assert_eq!(buf, vec![1, 2, 3, 4, 5]);

    let block_id = trie_sql::get_block_identifier(&db, &BlockHeaderHash([0x02; 32])).unwrap();
    assert_eq!(blobs.get_trie_offset(&db, block_id).unwrap(), 5);

    let buf = blobs.read_trie_blob(&db, block_id).unwrap();
    assert_eq!(buf, vec![10, 20, 30, 40, 50]);
}

#[test]
fn test_migrate_tables_readonly_succeeds_when_current() {
    let mut db = setup_db(function_name!());
    assert!(db::table_exists(&db, "mined_blocks").unwrap());
    // First migrate in writable mode to bring schema to current version
    let previous_version = trie_sql::migrate_tables_if_needed::<BlockHeaderHash>(&mut db).unwrap();
    assert_eq!(previous_version, 1);
    assert!(!db::table_exists(&db, "mined_blocks").unwrap());
    // Now a read-only migration check should succeed
    trie_sql::ensure_no_migration_necessary::<BlockHeaderHash>(&mut db).unwrap();
}

#[test]
fn test_migrate_tables_readonly_fails_when_outdated() {
    let path = db_path("test_migrate_tables_readonly_fail");
    if fs::metadata(&path).is_ok() {
        fs::remove_file(&path).unwrap();
    }
    let mut db = sqlite_open(
        &path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        true,
    )
    .unwrap();
    trie_sql::create_tables_if_needed(&mut db).unwrap();
    // Don't migrate - schema is at version 1.
    // A read-only open should fail because the schema is outdated.
    let err = trie_sql::ensure_no_migration_necessary::<BlockHeaderHash>(&mut db).unwrap_err();
    assert_matches!(&err, crate::Error::CorruptionError(msg) if msg.contains("not compatible with read-only"));
}

#[test]
fn test_migrate_existing_trie_blobs() {
    let test_file = "/tmp/test_migrate_existing_trie_blobs.sqlite";
    let test_blobs_file = "/tmp/test_migrate_existing_trie_blobs.sqlite.blobs";
    if fs::metadata(test_file).is_ok() {
        fs::remove_file(test_file).unwrap();
    }
    if fs::metadata(test_blobs_file).is_ok() {
        fs::remove_file(test_blobs_file).unwrap();
    }

    let (data, last_block_header, root_header_map) = {
        let marf_opts = MARFOpenOpts::new(TrieHashCalculationMode::Deferred, false);

        let f = TrieFileStorage::open(test_file, marf_opts).unwrap();
        let mut marf = MARF::from_storage(f);

        // make data to insert
        let data = make_test_insert_data(128, 128);
        let mut last_block_header = BlockHeaderHash::sentinel();
        for (i, block_data) in data.iter().enumerate() {
            let mut block_hash_bytes = [0u8; 32];
            block_hash_bytes[0..8].copy_from_slice(&(i as u64).to_be_bytes());

            let block_header = BlockHeaderHash(block_hash_bytes);
            marf.begin(&last_block_header, &block_header).unwrap();

            for (key, value) in block_data.iter() {
                let path = TrieHash::from_key(key);
                let leaf = TrieLeaf::from_value(&[], value.clone());
                marf.insert_raw(path, leaf).unwrap();
            }
            marf.commit().unwrap();
            last_block_header = block_header;
        }

        let root_header_map =
            trie_sql::read_all_block_hashes_and_roots::<BlockHeaderHash>(marf.sqlite_conn())
                .unwrap();
        (data, last_block_header, root_header_map)
    };

    // migrate
    let mut marf_opts = MARFOpenOpts::new(TrieHashCalculationMode::Deferred, true);
    marf_opts.force_db_migrate = true;

    let f = TrieFileStorage::open(test_file, marf_opts).unwrap();
    let mut marf = MARF::from_storage(f);

    // blobs file exists
    assert!(fs::metadata(test_blobs_file).is_ok());

    // verify that the new blob structure is well-formed
    let blob_root_header_map = {
        let mut blobs = TrieFile::from_db_path(test_file, false).unwrap();
        let blob_root_header_map = blobs
            .read_all_block_hashes_and_roots::<BlockHeaderHash>(marf.sqlite_conn())
            .unwrap();
        blob_root_header_map
    };

    assert_eq!(blob_root_header_map.len(), root_header_map.len());
    for (e1, e2) in blob_root_header_map.iter().zip(root_header_map.iter()) {
        assert_eq!(e1, e2);
    }

    // verify that we can read everything from the blobs
    for (i, block_data) in data.iter().enumerate() {
        for (key, value) in block_data.iter() {
            let path = TrieHash::from_key(key);
            let marf_leaf = TrieLeaf::from_value(&[], value.clone());

            let leaf = MARF::get_path(
                &mut marf.borrow_storage_backend(),
                &last_block_header,
                &path,
            )
            .unwrap()
            .unwrap();

            assert_eq!(leaf.data.to_vec(), marf_leaf.data.to_vec());
        }
    }
}

#[test]
fn test_bulk_read_block_entries_rejects_negative_external_offset() {
    let mut db = setup_db("test_bulk_read_block_entries_rejects_negative_external_offset");
    trie_sql::migrate_tables_if_needed::<BlockHeaderHash>(&mut db).unwrap();

    let block_hash = BlockHeaderHash([0x11; 32]);
    db.execute(
        "INSERT INTO marf_data (block_hash, data, unconfirmed, external_offset, external_length) \
         VALUES (?1, ?2, 0, ?3, ?4)",
        rusqlite::params![block_hash.to_string(), Vec::<u8>::new(), -1i64, 0i64],
    )
    .unwrap();

    let err = trie_sql::bulk_read_block_entries::<BlockHeaderHash>(&db).unwrap_err();
    assert_matches!(err, crate::Error::OverflowError);
}

#[test]
fn test_update_squash_root_node_hash_requires_existing_row() {
    let mut db = setup_db("test_update_squash_root_node_hash_requires_existing_row");
    trie_sql::migrate_tables_if_needed::<BlockHeaderHash>(&mut db).unwrap();
    let hash = TrieHash::from_data(b"squash-root");

    let err = trie_sql::update_squash_root_node_hash(&db, &hash).unwrap_err();
    assert_matches!(err,
            crate::Error::CorruptionError(ref msg)
                if msg.contains("no marf_squash_info row exists"));
}

#[test]
fn test_migrate_schema_3_creates_squash_tables_on_v2_db() {
    let mut db = setup_db(function_name!());

    // Bring schema to current first, then rewrite the version and drop the
    // schema-3 tables to simulate a pre-squash schema-v2 DB.
    trie_sql::migrate_tables_if_needed::<BlockHeaderHash>(&mut db).unwrap();
    db.execute_batch(
        "DROP TABLE IF EXISTS marf_squash_info; \
         DROP TABLE IF EXISTS marf_squashed_blocks; \
         UPDATE schema_version SET version = 2; \
         UPDATE migrated_version SET version = 2;",
    )
    .unwrap();

    let count_squash_tables = |db: &rusqlite::Connection| -> i64 {
        db.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' \
             AND name IN ('marf_squash_info', 'marf_squashed_blocks')",
            [],
            |row| row.get(0),
        )
        .unwrap()
    };
    assert_eq!(
        count_squash_tables(&db),
        0,
        "squash tables should be absent on simulated legacy v2 DB"
    );

    // Migrating from schema 2 to 3 must create the squash tables.
    let previous_version = trie_sql::migrate_tables_if_needed::<BlockHeaderHash>(&mut db).unwrap();
    assert_eq!(previous_version, 2);
    assert_eq!(
        count_squash_tables(&db),
        2,
        "migrate_tables_if_needed must add both squash tables to a v2 DB"
    );
    trie_sql::ensure_no_migration_necessary::<BlockHeaderHash>(&mut db).unwrap();

    // re-running again is a no-op.
    trie_sql::migrate_tables_if_needed::<BlockHeaderHash>(&mut db).unwrap();
    assert_eq!(count_squash_tables(&db), 2);
}

/// The parallel chunked reader must return exactly what per-block
/// `read_blob_header` reads, regardless of how the entries split
/// across worker threads.
#[test]
fn test_bulk_read_blob_headers_sorted_matches_sequential() {
    let dir = tempfile::tempdir().unwrap();
    let marf_path = dir.path().join("bulk_headers.sqlite");
    // 67 blocks: not a multiple of any plausible worker count, so the last
    // chunk is ragged.
    let (mut marf, _, _) = super::marf::setup_marf(marf_path.to_str().unwrap(), 67, 4);

    marf.with_conn(|conn| {
        let mut entries =
            trie_sql::bulk_read_block_entries::<StacksBlockId>(conn.sqlite_conn()).unwrap();
        conn.warm_trie_offsets_from_entries(&entries);
        entries.sort_unstable_by_key(|e| (e.external_offset, e.block_id));
        assert!(entries.len() >= 67);

        let bulk = conn.bulk_read_blob_headers_sorted(&entries).unwrap();
        assert_eq!(bulk.len(), entries.len());
        for entry in &entries {
            let expected = conn.read_blob_header(entry.block_id).unwrap();
            assert_eq!(
                bulk.get(&entry.block_hash),
                Some(&expected),
                "bulk header mismatch for block {}",
                entry.block_hash
            );
        }
    });
}

/// An empty entry list is a valid request: zero entries yield an
/// empty map.
#[test]
fn test_bulk_read_blob_headers_sorted_empty_returns_empty() {
    let dir = tempfile::tempdir().unwrap();
    let marf_path = dir.path().join("bulk_headers_empty.sqlite");
    let (mut marf, _, _) = super::marf::setup_marf(marf_path.to_str().unwrap(), 1, 4);

    marf.with_conn(|conn| {
        let entries =
            trie_sql::bulk_read_block_entries::<StacksBlockId>(conn.sqlite_conn()).unwrap();
        // Empty slice of the right element type, without naming the private entry struct.
        let empty = entries.get(..0).unwrap();
        let headers = conn.bulk_read_blob_headers_sorted(empty).unwrap();
        assert!(headers.is_empty());
    });
}

/// Leave gaps between IDs to catch lookups that return a neighboring row.
fn block_hash_lookup_fixture() -> Connection {
    let mut db = Connection::open_in_memory().unwrap();
    trie_sql::create_tables_if_needed(&mut db).unwrap();

    for id in [1u32, 7, 1000] {
        let hash = StacksBlockId([id as u8; 32]);
        db.execute(
            "INSERT INTO marf_data VALUES (?1, ?2, zeroblob(0), 0)",
            params![id, hash],
        )
        .unwrap();
    }

    db
}

/// The indexed and legacy paths agree on sparse identifiers and missing rows.
#[test]
fn block_hash_lookup_legacy_and_covering_index() {
    let db = block_hash_lookup_fixture();

    for indexed in [false, true] {
        if indexed {
            trie_sql::ensure_block_hash_lookup_index(&db).unwrap();
        }

        for id in [1u32, 7, 1000] {
            assert_eq!(
                trie_sql::get_block_hash::<StacksBlockId>(&db, id).unwrap(),
                StacksBlockId([id as u8; 32])
            );
        }

        for id in [0u32, 2, 8, 999, 1001, u32::MAX] {
            assert_matches!(
                trie_sql::get_block_hash::<StacksBlockId>(&db, id),
                Err(Error::NotFoundError)
            );
        }
    }

    let plan = trie_sql::block_hash_lookup_plan(&db, 7).unwrap();
    assert!(
        plan.contains("COVERING INDEX block_id_hash_marf_data"),
        "{plan}"
    );

    // Installing the same index a second time must be harmless.
    trie_sql::ensure_block_hash_lookup_index(&db).unwrap();
}

/// Check the index independently of the query planner's choice.
fn has_lookup_index(db: &Connection) -> bool {
    let sql = "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='block_id_hash_marf_data')";
    db.query_row(sql, [], |row| row.get(0)).unwrap()
}

/// Cap the database at its current size so the index cannot allocate a page.
fn limit_to_current_pages(db: &Connection) -> i64 {
    let pages: i64 = db
        .pragma_query_value(None, "page_count", |row| row.get(0))
        .unwrap();
    db.pragma_update(None, "max_page_count", pages).unwrap();
    pages
}

/// An in-memory database can retry as soon as the page limit increases.
#[test]
fn block_hash_lookup_disk_full_falls_back() {
    let db = block_hash_lookup_fixture();
    let pages = limit_to_current_pages(&db);

    trie_sql::ensure_block_hash_lookup_index(&db).unwrap();
    assert!(!has_lookup_index(&db));
    assert_eq!(
        trie_sql::get_block_hash::<StacksBlockId>(&db, 7).unwrap(),
        StacksBlockId([7; 32])
    );

    db.pragma_update(None, "max_page_count", pages + 16)
        .unwrap();
    trie_sql::ensure_block_hash_lookup_index(&db).unwrap();
    assert!(has_lookup_index(&db));
}

/// Surface disk-full errors that can roll back the caller's transaction.
#[test]
fn block_hash_lookup_does_not_hide_transaction_failure() {
    let mut db = block_hash_lookup_fixture();
    limit_to_current_pages(&db);

    let tx = db.transaction().unwrap();
    assert_matches!(
        trie_sql::ensure_block_hash_lookup_index(&tx),
        Err(Error::SQLError(e)) if db::is_disk_full(&e)
    );
}

/// After a disk-full error, defer retries only for the affected database file.
#[test]
fn block_hash_lookup_skips_rebuild_after_disk_full() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("headers.sqlite");
    let mut db = Connection::open(&path).unwrap();
    trie_sql::create_tables_if_needed(&mut db).unwrap();

    let pages = limit_to_current_pages(&db);
    trie_sql::ensure_block_hash_lookup_index(&db).unwrap();
    drop(db);

    // Allow the index to fit so a mistaken retry would be visible.
    let db = Connection::open(&path).unwrap();
    db.pragma_update(None, "max_page_count", pages + 16)
        .unwrap();
    trie_sql::ensure_block_hash_lookup_index(&db).unwrap();
    assert!(!has_lookup_index(&db));

    let mut other = Connection::open(dir.path().join("other.sqlite")).unwrap();
    trie_sql::create_tables_if_needed(&mut other).unwrap();
    trie_sql::ensure_block_hash_lookup_index(&other).unwrap();
    assert!(has_lookup_index(&other));
}

/// Missing tables are database errors even when the index itself is optional.
#[test]
fn block_hash_lookup_propagates_schema_errors() {
    let db = Connection::open_in_memory().unwrap();

    assert_matches!(
        trie_sql::ensure_block_hash_lookup_index(&db),
        Err(Error::SQLError(_))
    );
}

/// Updates, deletes, insertions and rollback have identical index visibility.
#[test]
fn block_hash_lookup_transaction_visibility() {
    let mut db = block_hash_lookup_fixture();
    trie_sql::ensure_block_hash_lookup_index(&db).unwrap();

    {
        let tx = db.transaction().unwrap();
        tx.execute(
            "UPDATE marf_data SET block_hash=?1 WHERE block_id=7",
            [StacksBlockId([9; 32])],
        )
        .unwrap();
        tx.execute("DELETE FROM marf_data WHERE block_id=1", [])
            .unwrap();
        tx.execute(
            "INSERT INTO marf_data VALUES (8, ?1, zeroblob(0), 1)",
            [StacksBlockId([8; 32])],
        )
        .unwrap();

        assert_eq!(
            trie_sql::get_block_hash::<StacksBlockId>(&tx, 7).unwrap(),
            StacksBlockId([9; 32])
        );
        assert_matches!(
            trie_sql::get_block_hash::<StacksBlockId>(&tx, 1),
            Err(Error::NotFoundError)
        );
        assert_eq!(
            trie_sql::get_block_hash::<StacksBlockId>(&tx, 8).unwrap(),
            StacksBlockId([8; 32])
        );

        tx.rollback().unwrap();
    }

    // After rollback, the index must reflect all three original lookup results.
    assert_eq!(
        trie_sql::get_block_hash::<StacksBlockId>(&db, 7).unwrap(),
        StacksBlockId([7; 32])
    );
    assert_eq!(
        trie_sql::get_block_hash::<StacksBlockId>(&db, 1).unwrap(),
        StacksBlockId([1; 32])
    );
    assert_matches!(
        trie_sql::get_block_hash::<StacksBlockId>(&db, 8),
        Err(Error::NotFoundError)
    );
}

/// Installing the index leaves the schema version and read-only access intact.
#[test]
fn block_hash_lookup_migration_and_readonly() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("index.sqlite");
    let mut db = Connection::open(&path).unwrap();
    trie_sql::create_tables_if_needed(&mut db).unwrap();

    assert_eq!(
        trie_sql::migrate_tables_if_needed::<StacksBlockId>(&mut db).unwrap(),
        1
    );

    trie_sql::ensure_block_hash_lookup_index(&db).unwrap();
    assert_eq!(
        trie_sql::migrate_tables_if_needed::<StacksBlockId>(&mut db).unwrap(),
        trie_sql::SQL_MARF_SCHEMA_VERSION
    );

    db.execute(
        "INSERT INTO marf_data (block_id,block_hash,data,unconfirmed) VALUES (7,?1,zeroblob(0),0)",
        [StacksBlockId([7; 32])],
    )
    .unwrap();
    drop(db);

    let mut ro = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    trie_sql::ensure_no_migration_necessary::<StacksBlockId>(&mut ro).unwrap();
    assert_eq!(
        trie_sql::get_block_hash::<StacksBlockId>(&ro, 7).unwrap(),
        StacksBlockId([7; 32])
    );
}
