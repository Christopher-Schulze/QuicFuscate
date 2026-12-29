//! One packet pool serves every connection of a process.

use super::*;

/// Checks out `count` blocks and requires each of them to be erased.
fn erased_blocks(pool: &Arc<MemoryPool>, count: usize) -> Vec<PooledBlock> {
    (0..count)
        .map(|index| {
            let block = PooledBlock::new(Arc::clone(pool));
            assert!(block.iter().all(|byte| *byte == 0), "block {index} still holds data");
            block
        })
        .collect()
}

#[test]
fn closing_a_connection_returns_every_block_to_the_shared_pool() {
    let optimization_manager = test_packet_pool();
    let pool = optimization_manager.memory_pool();
    let unused = pool.accounting_snapshot();
    let mut pairs = [(); 3].map(|()| {
        let mut pair =
            FecPair::new_in_pool(StealthConfig::performance(), Arc::clone(&optimization_manager));
        pair.client.fec_peer = FecPeerSupport::Ready;
        pair
    });
    for endpoint in pairs.iter().flat_map(|pair| [&pair.client, &pair.server]) {
        assert!(Arc::ptr_eq(&endpoint.recv_memory_pool(), &pool));
    }
    assert_eq!(pool.accounting_snapshot(), unused, "an idle connection holds no block");

    // An open FEC window keeps received sources until it closes.
    for pair in &mut pairs {
        pair.protect(16);
        for payload in fec_payloads(4, 900) {
            let packets = pair.send(&payload);
            pair.deliver(&packets);
        }
    }
    let (_, busy, _) = pool.accounting_snapshot();
    assert!(busy >= pairs.len(), "every connection must hold blocks, got {busy}");

    let [closed, open @ ..] = pairs;
    drop(closed);
    let (_, remaining, _) = pool.accounting_snapshot();
    assert!(remaining > 0 && remaining < busy, "only the closed connection returns its blocks");
    drop(open);
    assert_eq!(pool.accounting_snapshot(), unused);
}

#[test]
fn an_exhausted_pool_neither_stops_nor_exposes_other_connections() {
    let optimization_manager = Arc::new(OptimizationManager::new_with_config(1024, 65_536));
    let pool = optimization_manager.memory_pool();
    let unused = pool.accounting_snapshot();
    let mut pair =
        FecPair::new_in_pool(StealthConfig::performance(), Arc::clone(&optimization_manager));

    // A busy neighbour takes the whole pool and fills it with its own data.
    let mut neighbour = erased_blocks(&pool, unused.0);
    neighbour.iter_mut().for_each(|block| block.fill(0xA5));
    assert_eq!(pool.accounting_snapshot(), (unused.0, unused.0, 0));

    let payloads = fec_payloads(64, 900);
    for payload in &payloads {
        let packets = pair.send(payload);
        assert!(!packets.is_empty(), "an empty pool must not stop another connection");
        pair.deliver(&packets);
        pair.acknowledge();
    }
    assert_same_payloads(pair.received(), &payloads);

    // Temporary blocks replace the missing ones. They are clean and never join the pool.
    let mut temporary = erased_blocks(&pool, 8);
    temporary.iter_mut().for_each(|block| block.fill(0x5A));
    drop(temporary);
    drop(erased_blocks(&pool, 8));
    assert_eq!(pool.accounting_snapshot(), (unused.0, unused.0, 0));

    drop(neighbour);
    drop(pair);
    assert_eq!(pool.accounting_snapshot(), unused);
    drop(erased_blocks(&pool, unused.0));
}
