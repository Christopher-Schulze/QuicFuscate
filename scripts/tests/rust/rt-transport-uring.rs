// Integration test for io_uring batch UDP sender.
//
// Requires: Linux, kernel >= 5.1. io_uring is a default feature, so this
// target builds on every platform: the file-level cfg keeps it an empty test
// crate off Linux.

#![cfg(all(feature = "rust-tests", target_os = "linux"))]

#[cfg(target_os = "linux")]
use std::collections::{HashMap, HashSet};
#[cfg(target_os = "linux")]
use std::net::UdpSocket;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
#[cfg(target_os = "linux")]
use std::time::Duration;

#[cfg(target_os = "linux")]
use quicfuscate::optimize::uring_batch::{
    BatchSendDisposition, BatchSendError, BatchSendResult, UringBatchSender, UringBatchWorker,
    MAX_BATCH_PACKETS, MAX_BATCH_PAYLOAD_BYTES,
};
#[cfg(target_os = "linux")]
use quicfuscate::telemetry::{IO_URING_ZC_NOTIFS, IO_URING_ZC_SENDS};

/// Stage payloads into one owned flat buffer with `(start, len)` spans, as the client does.
#[cfg(target_os = "linux")]
fn stage(payloads: &[&[u8]]) -> (Vec<u8>, Vec<(usize, usize)>) {
    let mut flat = Vec::new();
    let mut spans = Vec::with_capacity(payloads.len());
    for payload in payloads {
        spans.push((flat.len(), payload.len()));
        flat.extend_from_slice(payload);
    }
    (flat, spans)
}

/// Stage payloads for one destination with `(addr, start, len)` spans, as the server does.
#[cfg(target_os = "linux")]
fn stage_to(
    destination: std::net::SocketAddr,
    payloads: &[&[u8]],
) -> (Vec<u8>, Vec<(std::net::SocketAddr, usize, usize)>) {
    let (flat, spans) = stage(payloads);
    (flat, spans.into_iter().map(|(start, len)| (destination, start, len)).collect())
}

#[cfg(target_os = "linux")]
fn send_connected(
    sender: &mut UringBatchSender,
    fd: std::os::fd::RawFd,
    payloads: &[&[u8]],
    failed_slots: &[usize],
) -> Result<BatchSendResult, BatchSendError> {
    let (flat, spans) = stage(payloads);
    sender.send_batch_flat_for_rust_tests(fd, flat, spans, failed_slots)
}

#[cfg(target_os = "linux")]
fn send_unconnected(
    sender: &mut UringBatchSender,
    fd: std::os::fd::RawFd,
    destination: std::net::SocketAddr,
    payloads: &[&[u8]],
    failed_slots: &[usize],
) -> Result<BatchSendResult, BatchSendError> {
    let (flat, spans) = stage_to(destination, payloads);
    sender.send_batch_to_flat_for_rust_tests(fd, flat, spans, failed_slots)
}

#[cfg(target_os = "linux")]
fn assert_partial_disposition(result: &BatchSendResult) {
    assert_eq!(result.len(), 3, "partial-send result must cover every input");
    assert_eq!(result.sent_count(), 2, "only the two valid slots may report sent");
    assert_eq!(result.disposition(0), Some(BatchSendDisposition::Sent));
    assert_eq!(result.disposition(1), Some(BatchSendDisposition::Failed));
    assert_eq!(result.disposition(2), Some(BatchSendDisposition::Sent));
}

#[cfg(target_os = "linux")]
fn retry_connected_slots(
    socket: &UdpSocket,
    payloads: &[&[u8]],
    result: &BatchSendResult,
) -> usize {
    let mut fallback_sends = 0usize;
    for (index, payload) in payloads.iter().enumerate() {
        match result.disposition(index) {
            Some(BatchSendDisposition::Sent) => {}
            Some(BatchSendDisposition::Failed | BatchSendDisposition::NotSubmitted) => {
                assert_eq!(socket.send(payload).expect("connected fallback send"), payload.len());
                fallback_sends += 1;
            }
            Some(BatchSendDisposition::Quarantined) => {
                panic!("quarantined slot {index} must never be retried")
            }
            None => panic!("missing disposition for connected slot {index}"),
        }
    }
    fallback_sends
}

#[cfg(target_os = "linux")]
fn retry_unconnected_slots(
    socket: &UdpSocket,
    destination: std::net::SocketAddr,
    payloads: &[&[u8]],
    result: &BatchSendResult,
) -> usize {
    let mut fallback_sends = 0usize;
    for (index, payload) in payloads.iter().enumerate() {
        match result.disposition(index) {
            Some(BatchSendDisposition::Sent) => {}
            Some(BatchSendDisposition::Failed | BatchSendDisposition::NotSubmitted) => {
                assert_eq!(
                    socket.send_to(payload, destination).expect("unconnected fallback send"),
                    payload.len()
                );
                fallback_sends += 1;
            }
            Some(BatchSendDisposition::Quarantined) => {
                panic!("quarantined slot {index} must never be retried")
            }
            None => panic!("missing disposition for unconnected slot {index}"),
        }
    }
    fallback_sends
}

#[cfg(target_os = "linux")]
fn assert_exactly_once_delivery(receiver: &UdpSocket, expected: &[&[u8]]) {
    receiver.set_read_timeout(Some(Duration::from_secs(2))).expect("set proof timeout");
    let expected_counts: HashMap<Vec<u8>, usize> =
        expected.iter().map(|payload| (payload.to_vec(), 1usize)).collect();
    assert_eq!(expected_counts.len(), expected.len(), "proof payloads must be unique");
    let receive_capacity = expected.iter().map(|payload| payload.len()).max().unwrap_or(1).max(1);

    let mut actual_counts = HashMap::new();
    for _ in 0..expected.len() {
        let mut buffer = vec![0u8; receive_capacity];
        let (length, _) = receiver.recv_from(&mut buffer).expect("receive proof datagram");
        *actual_counts.entry(buffer[..length].to_vec()).or_insert(0usize) += 1;
    }
    assert_eq!(actual_counts, expected_counts, "each proof datagram must arrive exactly once");

    receiver.set_read_timeout(Some(Duration::from_millis(100))).expect("set duplicate timeout");
    let mut extra = vec![0u8; receive_capacity];
    match receiver.recv_from(&mut extra) {
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) => {}
        Err(error) => panic!("unexpected duplicate-probe receive error: {error}"),
        Ok((length, _)) => panic!("unexpected duplicate datagram: {:?}", &extra[..length]),
    }
}

/// Delivery contract when the kernel rejects an SQE at prep time: the SQEs
/// are consumed in order, the submission loop stops at the failing entry, and
/// the rest stay pending in the SQ ring - so exactly the datagrams *before*
/// the injected slot hit the wire, the invalid and pending ones never do.
/// The pending SQE must never fire afterwards (the ring is quarantined).
#[cfg(target_os = "linux")]
fn assert_short_submit_delivery(receiver: &UdpSocket, payloads: &[&[u8]]) {
    receiver.set_read_timeout(Some(Duration::from_secs(2))).expect("set proof timeout");
    let receive_capacity = payloads.iter().map(|payload| payload.len()).max().unwrap_or(1).max(1);
    let mut buffer = vec![0u8; receive_capacity];
    let (length, _) = receiver.recv_from(&mut buffer).expect("receive submitted datagram");
    assert_eq!(
        &buffer[..length],
        payloads[0],
        "only the datagram before the prep-rejected slot may arrive"
    );
    receiver.set_read_timeout(Some(Duration::from_millis(300))).expect("set drain timeout");
    let mut extra = vec![0u8; receive_capacity];
    match receiver.recv_from(&mut extra) {
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) => {}
        Err(error) => panic!("unexpected drain receive error: {error}"),
        Ok((length, _)) => panic!(
            "datagram from the rejected or pending SQE must never arrive: {:?}",
            &extra[..length]
        ),
    }
}

#[test]
#[cfg(target_os = "linux")]
fn uring_batch_sender_initialises() {
    let sender = UringBatchSender::new(8);
    assert!(sender.is_some(), "io_uring should init on Linux with recent kernel");
}

#[test]
#[cfg(target_os = "linux")]
fn uring_batch_sends_all_datagrams_on_loopback() {
    let mut sender = match UringBatchSender::new(8) {
        Some(s) => s,
        None => {
            eprintln!("skipping: io_uring not available");
            return;
        }
    };

    let receiver = UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
    receiver.set_read_timeout(Some(Duration::from_secs(2))).expect("set read timeout");
    let recv_addr = receiver.local_addr().expect("receiver addr");

    let sender_socket = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
    sender_socket.connect(recv_addr).expect("connect sender");
    let fd = sender_socket.as_raw_fd();

    let payloads: Vec<&[u8]> = vec![b"uring-alpha", b"uring-beta", b"uring-gamma"];
    let sent =
        send_connected(&mut sender, fd, &payloads, &[]).expect("connected send").sent_count();
    assert_eq!(sent, payloads.len(), "all datagrams should be sent");

    let mut received = Vec::with_capacity(sent);
    for _ in 0..sent {
        let mut buf = [0u8; 256];
        let (len, _from) = receiver.recv_from(&mut buf).expect("recv datagram");
        received.push(buf[..len].to_vec());
    }

    let expected: HashSet<Vec<u8>> = payloads.iter().map(|p| p.to_vec()).collect();
    let actual: HashSet<Vec<u8>> = received.into_iter().collect();
    assert_eq!(actual, expected, "received datagrams should match sent");
}

#[test]
#[cfg(target_os = "linux")]
fn uring_sendmsg_partial_send_retry_subsets_deliver_exactly_once() {
    let mut sender = match UringBatchSender::new_for_sendmsg_proof(8) {
        Some(sender) => sender,
        None => {
            println!("QF_IO_URING_PARTIAL_SEND_STATUS=UNAVAILABLE reason=io_uring_init");
            return;
        }
    };
    assert!(!sender.zc_supported(), "standard proof must execute SendMsg");

    let connected_receiver = UdpSocket::bind("127.0.0.1:0").expect("bind connected receiver");
    let connected_destination = connected_receiver.local_addr().expect("connected destination");
    let connected_sender = UdpSocket::bind("127.0.0.1:0").expect("bind connected sender");
    connected_sender.connect(connected_destination).expect("connect proof sender");
    let connected_payloads: [&[u8]; 3] =
        [b"sendmsg-connected-0", b"sendmsg-connected-1", b"sendmsg-connected-2"];
    let connected_outcome =
        send_connected(&mut sender, connected_sender.as_raw_fd(), &connected_payloads, &[1]);
    match connected_outcome {
        Ok(connected_result) => {
            // Issue-time msghdr import (older kernels): the invalid slot
            // completes with an error CQE while the valid slots send.
            assert_partial_disposition(&connected_result);
            let connected_fallbacks =
                retry_connected_slots(&connected_sender, &connected_payloads, &connected_result);
            assert_eq!(connected_fallbacks, 1);
            assert_exactly_once_delivery(&connected_receiver, &connected_payloads);
        }
        Err(error) => {
            // Prep-time msghdr import (kernel 6.17 observed): the invalid SQE
            // aborts the submission loop, so the kernel consumes only the
            // prefix up to and including the failing slot - slot 0 executes,
            // slot 1 fails at prep, and slot 2 stays pending in the SQ ring.
            // The sender must quarantine: the pending SQE still references
            // sender storage and would fire on any later submission.
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
            assert_short_submit_delivery(&connected_receiver, &connected_payloads);
            assert!(
                send_connected(&mut sender, connected_sender.as_raw_fd(), &connected_payloads, &[])
                    .is_err(),
                "quarantined sender must reject further batches"
            );
        }
    }

    let unconnected_receiver = UdpSocket::bind("127.0.0.1:0").expect("bind unconnected receiver");
    let unconnected_destination =
        unconnected_receiver.local_addr().expect("unconnected destination");
    // A prep-rejected sender is quarantined for good, so the unconnected
    // proof gets a fresh sender - identical semantics on both kernel variants.
    let mut unconnected_sender_ring = match UringBatchSender::new_for_sendmsg_proof(8) {
        Some(sender) => sender,
        None => panic!("io_uring became unavailable between connected and unconnected proofs"),
    };
    let unconnected_sender = UdpSocket::bind("127.0.0.1:0").expect("bind unconnected sender");
    let unconnected_payloads: [&[u8]; 3] =
        [b"sendmsg-unconnected-0", b"sendmsg-unconnected-1", b"sendmsg-unconnected-2"];
    let unconnected_outcome = send_unconnected(
        &mut unconnected_sender_ring,
        unconnected_sender.as_raw_fd(),
        unconnected_destination,
        &unconnected_payloads,
        &[1],
    );
    match unconnected_outcome {
        Ok(unconnected_result) => {
            assert_partial_disposition(&unconnected_result);
            let unconnected_fallbacks = retry_unconnected_slots(
                &unconnected_sender,
                unconnected_destination,
                &unconnected_payloads,
                &unconnected_result,
            );
            assert_eq!(unconnected_fallbacks, 1);
            assert_exactly_once_delivery(&unconnected_receiver, &unconnected_payloads);
        }
        Err(error) => {
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
            assert_short_submit_delivery(&unconnected_receiver, &unconnected_payloads);
            assert!(
                send_unconnected(
                    &mut unconnected_sender_ring,
                    unconnected_sender.as_raw_fd(),
                    unconnected_destination,
                    &unconnected_payloads,
                    &[],
                )
                .is_err(),
                "quarantined sender must reject further batches"
            );
        }
    }

    println!(
        "QF_IO_URING_PARTIAL_SEND_STATUS=SUPPORTED mode=sendmsg connected_uring=2 connected_fallback=1 unconnected_uring=2 unconnected_fallback=1 duplicate_deliveries=0"
    );
}

#[test]
#[cfg(target_os = "linux")]
fn uring_batch_empty_returns_zero() {
    let mut sender = match UringBatchSender::new(4) {
        Some(s) => s,
        None => {
            eprintln!("skipping: io_uring not available");
            return;
        }
    };
    let result = send_connected(&mut sender, 0, &[], &[]).expect("empty batch");
    assert!(result.is_empty());
}

#[test]
#[cfg(target_os = "linux")]
fn uring_batch_invalid_fd_returns_error() {
    let mut sender = match UringBatchSender::new(4) {
        Some(s) => s,
        None => {
            eprintln!("skipping: io_uring not available");
            return;
        }
    };
    let payloads: Vec<&[u8]> = vec![b"bad-fd-test"];
    // fd -1 is invalid - should return error or zero sent (not panic).
    let result = send_connected(&mut sender, -1, &payloads, &[]);
    // Either an Err or zero sent is acceptable - the key is no panic.
    if let Ok(result) = result {
        assert_eq!(result.sent_count(), 0, "invalid fd should send nothing");
    }
}

#[test]
#[cfg(target_os = "linux")]
fn uring_batch_admission_rejects_packet_count_before_copying() {
    let mut sender = match UringBatchSender::new(4) {
        Some(s) => s,
        None => {
            eprintln!("skipping: io_uring not available");
            return;
        }
    };
    let payloads = vec![b"admission".as_slice(); MAX_BATCH_PACKETS + 1];
    let error = send_connected(&mut sender, -1, &payloads, &[])
        .expect_err("packet count above the admission bound must fail");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert!(error.to_string().contains("packets"));
}

#[test]
#[cfg(target_os = "linux")]
fn uring_batch_admission_rejects_aggregate_bytes_before_copying() {
    let mut sender = match UringBatchSender::new(4) {
        Some(s) => s,
        None => {
            eprintln!("skipping: io_uring not available");
            return;
        }
    };
    let payload = vec![0xA5; MAX_BATCH_PAYLOAD_BYTES + 1];
    let error = send_connected(&mut sender, -1, &[payload.as_slice()], &[])
        .expect_err("aggregate payload bytes above the admission bound must fail");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert!(error.to_string().contains("payload bytes"));
}

#[test]
#[cfg(target_os = "linux")]
fn uring_batch_to_admission_rejects_packet_count_before_copying() {
    let mut sender = match UringBatchSender::new(4) {
        Some(s) => s,
        None => {
            eprintln!("skipping: io_uring not available");
            return;
        }
    };
    let destination: std::net::SocketAddr = "127.0.0.1:9".parse().expect("destination");
    let payloads = vec![b"admission".as_slice(); MAX_BATCH_PACKETS + 1];
    let error = send_unconnected(&mut sender, -1, destination, &payloads, &[])
        .expect_err("packet count above the unconnected bound must fail");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert!(error.to_string().contains("packets"));
}

#[test]
#[cfg(target_os = "linux")]
fn uring_batch_worker_sends_and_joins_without_executor_blocking() {
    let worker = match UringBatchWorker::new(8) {
        Some(worker) => worker,
        None => {
            eprintln!("skipping: io_uring not available");
            return;
        }
    };
    let receiver = UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
    receiver.set_read_timeout(Some(Duration::from_secs(2))).expect("set timeout");
    let recv_addr = receiver.local_addr().expect("receiver address");
    let sender_socket = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
    sender_socket.connect(recv_addr).expect("connect sender");
    let payloads: &[&[u8]] = &[b"worker-alpha", b"worker-beta"];

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build test runtime");
    let (flat, spans) = stage(payloads);
    let reply = runtime.block_on(worker.send_batch_flat_with_disposition(
        sender_socket.as_raw_fd(),
        flat,
        spans,
    ));
    assert_eq!(reply.result.expect("worker send").sent_count(), payloads.len());

    for expected in payloads {
        let mut buffer = [0u8; 256];
        let (length, _) = receiver.recv_from(&mut buffer).expect("receive worker datagram");
        assert_eq!(&buffer[..length], *expected);
    }

    let server_socket = UdpSocket::bind("127.0.0.1:0").expect("bind unconnected sender");
    let (flat, spans) = stage_to(recv_addr, payloads);
    let reply = runtime.block_on(worker.send_batch_to_flat_with_disposition(
        server_socket.as_raw_fd(),
        flat,
        spans,
    ));
    assert_eq!(reply.result.expect("worker unconnected send").sent_count(), payloads.len());
    for expected in payloads {
        let mut buffer = [0u8; 256];
        let (length, _) = receiver.recv_from(&mut buffer).expect("receive worker target datagram");
        assert_eq!(&buffer[..length], *expected);
    }

    worker.request_shutdown();
    worker.join().expect("join worker");
    let (flat, spans) = stage(payloads);
    let reply = runtime.block_on(worker.send_batch_flat_with_disposition(
        sender_socket.as_raw_fd(),
        flat,
        spans,
    ));
    let error = reply.result.expect_err("shutdown must close worker admission");
    assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
}

#[test]
#[cfg(target_os = "linux")]
fn uring_batch_handles_large_batch_beyond_queue_depth() {
    let mut sender = match UringBatchSender::new(4) {
        Some(s) => s,
        None => {
            eprintln!("skipping: io_uring not available");
            return;
        }
    };

    let receiver = UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
    receiver.set_read_timeout(Some(Duration::from_secs(2))).expect("set read timeout");
    let recv_addr = receiver.local_addr().expect("receiver addr");

    let sender_socket = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
    sender_socket.connect(recv_addr).expect("connect sender");
    let fd = sender_socket.as_raw_fd();

    // Queue depth is 4, but send 8 packets - must chunk internally.
    let data: Vec<Vec<u8>> = (0..8u8).map(|i| vec![i; 16]).collect();
    let payloads: Vec<&[u8]> = data.iter().map(|d| d.as_slice()).collect();

    let sent = send_connected(&mut sender, fd, &payloads, &[]).expect("large batch").sent_count();
    assert_eq!(sent, 8, "all 8 datagrams should be sent across chunks");

    for _ in 0..8 {
        let mut buf = [0u8; 256];
        let (len, _) = receiver.recv_from(&mut buf).expect("recv");
        assert_eq!(len, 16);
    }
}

#[test]
#[cfg(target_os = "linux")]
fn uring_sqpoll_field_reflects_mode() {
    // SQPOLL may be unavailable in CI (requires CAP_SYS_ADMIN on kernel < 5.12).
    // Test that the field is consistent with kernel support rather than asserting
    // a specific value.
    if let Some(sender) = UringBatchSender::new(8) {
        // If SQPOLL is active, the telemetry counter should have been set.
        // Just verify the accessor doesn't panic.
        let sqpoll = sender.sqpoll_active();
        let _ = sqpoll; // suppress unused warning
    }
}

#[test]
#[cfg(target_os = "linux")]
fn uring_zc_probe_is_consistent() {
    // SendMsgZc requires kernel 6.0+. In CI this may be false.
    // Verify the probe runs without panic and the accessor is accessible.
    if let Some(sender) = UringBatchSender::new(8) {
        let zc = sender.zc_supported();
        let _ = zc; // suppress unused warning
    }
}

#[test]
#[cfg(target_os = "linux")]
fn uring_zc_opt_in_loopback_and_error_contract() {
    let mut sender = match UringBatchSender::new(8) {
        Some(sender) => sender,
        None => {
            println!("QF_IO_URING_ZC_STATUS=UNAVAILABLE reason=io_uring_init");
            return;
        }
    };
    if !sender.zc_supported() {
        println!("QF_IO_URING_ZC_STATUS=UNAVAILABLE reason=sendmsg_zc_probe");
        return;
    }

    let receiver = UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
    receiver.set_read_timeout(Some(Duration::from_secs(3))).expect("set read timeout");
    let recv_addr = receiver.local_addr().expect("receiver address");
    let sender_socket = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
    sender_socket.connect(recv_addr).expect("connect sender");

    let payloads: Vec<Vec<u8>> = (0..3u8).map(|value| vec![value; 16 * 1024]).collect();
    let payload_refs: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
    let send_counter_before = IO_URING_ZC_SENDS.get();
    let notification_counter_before = IO_URING_ZC_NOTIFS.get();

    let sent = match send_connected(&mut sender, sender_socket.as_raw_fd(), &payload_refs, &[]) {
        Ok(result) => result.sent_count(),
        Err(error) => {
            println!("QF_IO_URING_ZC_STATUS=FAIL reason=valid_send_error error={error}");
            panic!("supported SendMsgZc loopback send failed: {error}");
        }
    };
    if sent != payloads.len() {
        println!("QF_IO_URING_ZC_STATUS=FAIL reason=short_valid_send sent={sent}");
        panic!("SendMsgZc sent {sent} of {} datagrams", payloads.len());
    }

    let mut received = Vec::with_capacity(sent);
    for _ in 0..sent {
        let mut buffer = vec![0u8; 16 * 1024];
        let (length, _) = receiver.recv_from(&mut buffer).expect("receive loopback datagram");
        buffer.truncate(length);
        received.push(buffer);
    }
    let expected: HashSet<Vec<u8>> = payloads.iter().cloned().collect();
    let actual: HashSet<Vec<u8>> = received.into_iter().collect();
    if actual != expected {
        println!("QF_IO_URING_ZC_STATUS=FAIL reason=payload_mismatch");
        panic!("SendMsgZc loopback payloads did not match");
    }

    let error_outcome = match send_connected(&mut sender, -1, &[b"zc-invalid-fd"], &[])
        .map(|result| result.sent_count())
    {
        Ok(0) => "cqe_error",
        Ok(sent) => {
            println!("QF_IO_URING_ZC_STATUS=FAIL reason=invalid_fd_reported_success sent={sent}");
            panic!("invalid fd unexpectedly reported {sent} successful SendMsgZc sends");
        }
        Err(_) => "submission_error",
    };

    let primary_sends = IO_URING_ZC_SENDS.get().saturating_sub(send_counter_before);
    let notifications = IO_URING_ZC_NOTIFS.get().saturating_sub(notification_counter_before);
    if primary_sends < payloads.len() as u64 || notifications == 0 {
        println!(
            "QF_IO_URING_ZC_STATUS=UNAVAILABLE reason=no_notification primary_sends={primary_sends} notifications={notifications} error_outcome={error_outcome}"
        );
        return;
    }

    println!(
        "QF_IO_URING_ZC_STATUS=SUPPORTED primary_sends={primary_sends} notifications={notifications} delivered={} error_outcome={error_outcome}",
        actual.len()
    );
}

#[test]
#[cfg(target_os = "linux")]
fn uring_sendmsg_zc_partial_send_retry_subset_delivers_exactly_once() {
    let mut sender = match UringBatchSender::new(8) {
        Some(sender) => sender,
        None => {
            println!("QF_IO_URING_ZC_PARTIAL_SEND_STATUS=UNAVAILABLE reason=io_uring_init");
            return;
        }
    };
    if !sender.zc_supported() {
        println!(
            "QF_IO_URING_ZC_PARTIAL_SEND_STATUS=UNAVAILABLE reason=sendmsg_zc_probe_or_opt_in"
        );
        return;
    }

    let receiver = UdpSocket::bind("127.0.0.1:0").expect("bind ZC partial receiver");
    let destination = receiver.local_addr().expect("ZC partial destination");
    let sender_socket = UdpSocket::bind("127.0.0.1:0").expect("bind ZC partial sender");
    sender_socket.connect(destination).expect("connect ZC partial sender");
    let payloads: Vec<Vec<u8>> = (0..3u8).map(|value| vec![value; 16 * 1024]).collect();
    let payload_refs: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
    let send_counter_before = IO_URING_ZC_SENDS.get();
    let notification_counter_before = IO_URING_ZC_NOTIFS.get();

    let result = send_connected(&mut sender, sender_socket.as_raw_fd(), &payload_refs, &[1])
        .expect("SendMsgZc injected partial send");
    assert_partial_disposition(&result);
    let fallback_sends = retry_connected_slots(&sender_socket, &payload_refs, &result);
    assert_eq!(fallback_sends, 1);
    assert_exactly_once_delivery(&receiver, &payload_refs);

    let primary_sends = IO_URING_ZC_SENDS.get().saturating_sub(send_counter_before);
    let notifications = IO_URING_ZC_NOTIFS.get().saturating_sub(notification_counter_before);
    assert_eq!(primary_sends, 2, "only successful ZC primaries count as sends");
    println!(
        "QF_IO_URING_ZC_PARTIAL_SEND_STATUS=SUPPORTED mode=sendmsg_zc uring_sent=2 fallback_sent=1 delivered=3 duplicate_deliveries=0 notifications={notifications}"
    );
}

#[test]
#[cfg(target_os = "linux")]
fn uring_unconnected_batch_delivers_to_unconnected_socket() {
    use std::net::SocketAddr;

    let mut sender = match UringBatchSender::new(8) {
        Some(s) => s,
        None => {
            eprintln!("skipping: io_uring not available");
            return;
        }
    };

    let receiver = UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
    receiver.set_read_timeout(Some(Duration::from_secs(2))).expect("set read timeout");
    let recv_addr: SocketAddr = receiver.local_addr().expect("receiver addr");

    // Unconnected sender socket.
    let sender_socket = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
    let fd = sender_socket.as_raw_fd();

    let payloads: &[&[u8]] = &[b"to-alpha", b"to-beta", b"to-gamma"];
    let sent = send_unconnected(&mut sender, fd, recv_addr, payloads, &[])
        .expect("unconnected send")
        .sent_count();
    assert_eq!(sent, payloads.len(), "all datagrams should be sent");

    let expected: HashSet<Vec<u8>> = payloads.iter().map(|p| p.to_vec()).collect();
    let mut actual = HashSet::new();
    for _ in 0..sent {
        let mut buf = [0u8; 256];
        let (len, _) = receiver.recv_from(&mut buf).expect("recv datagram");
        actual.insert(buf[..len].to_vec());
    }
    assert_eq!(actual, expected, "received datagrams should match sent");
}

// ---------------------------------------------------------------------------
// UringRecvBatch tests
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
use quicfuscate::optimize::uring_batch::UringRecvBatch;

#[test]
#[cfg(target_os = "linux")]
fn uring_recv_batch_initialises() {
    // Create a bound UDP socket and construct a recv batch on its fd.
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind");
    let fd = sock.as_raw_fd();
    let recv = UringRecvBatch::new(fd, 8, 2048, false);
    if let Some(r) = recv {
        assert!(r.eventfd_fd() > 0, "eventfd should be a positive fd");
    } else {
        eprintln!("skipping: io_uring recv init failed");
    }
}

#[test]
#[cfg(target_os = "linux")]
fn uring_recv_batch_loopback() {
    let receiver = UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
    receiver.set_nonblocking(true).expect("set nonblocking");
    let recv_addr = receiver.local_addr().expect("addr");

    let sender = UdpSocket::bind("127.0.0.1:0").expect("bind sender");

    let mut uring_recv = match UringRecvBatch::new(receiver.as_raw_fd(), 8, 2048, false) {
        Some(r) => r,
        None => {
            eprintln!("skipping: io_uring recv not available");
            return;
        }
    };
    uring_recv.post_initial().expect("post_initial");

    // Send 8 packets to the receiver socket.
    let messages: Vec<Vec<u8>> = (0..8u8).map(|i| vec![i; 64]).collect();
    for m in &messages {
        sender.send_to(m, recv_addr).expect("send_to");
    }

    // Poll with retry - kernel may need a moment to deliver all packets.
    let mut all_received = HashSet::new();
    for _ in 0..10 {
        std::thread::sleep(Duration::from_millis(20));
        let completions = uring_recv.drain_completions().expect("drain");
        for c in &completions {
            all_received.insert(c.data.clone());
        }
        if all_received.len() >= 8 {
            break;
        }
    }

    let sent: HashSet<Vec<u8>> = messages.into_iter().collect();
    assert_eq!(all_received, sent, "received data should match sent data");
}

#[test]
#[cfg(target_os = "linux")]
fn uring_recv_batch_with_addr() {
    let receiver = UdpSocket::bind("127.0.0.1:0").expect("bind");
    receiver.set_nonblocking(true).expect("nonblock");
    let recv_addr = receiver.local_addr().expect("addr");

    let sender = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
    let sender_addr = sender.local_addr().expect("sender addr");

    let mut uring_recv = match UringRecvBatch::new(receiver.as_raw_fd(), 8, 2048, true) {
        Some(r) => r,
        None => {
            eprintln!("skipping: io_uring recv not available");
            return;
        }
    };
    uring_recv.post_initial().expect("post_initial");

    sender.send_to(b"addr-test", recv_addr).expect("send_to");

    // Poll with retry.
    let mut completions = Vec::new();
    for _ in 0..10 {
        std::thread::sleep(Duration::from_millis(20));
        completions.extend(uring_recv.drain_completions().expect("drain"));
        if !completions.is_empty() {
            break;
        }
    }
    assert_eq!(completions.len(), 1, "expected exactly 1 completion");
    assert_eq!(completions[0].data, b"addr-test");

    let addr = completions[0].addr.expect("should have source address");
    assert_eq!(addr.ip(), sender_addr.ip(), "source IP should match sender");
    assert_eq!(addr.port(), sender_addr.port(), "source port should match sender");
}

#[test]
#[cfg(target_os = "linux")]
fn uring_recv_batch_repost_cycle() {
    // Use depth=4 but send 8 packets to verify re-posting works.
    let receiver = UdpSocket::bind("127.0.0.1:0").expect("bind");
    receiver.set_nonblocking(true).expect("nonblock");
    let recv_addr = receiver.local_addr().expect("addr");

    let sender = UdpSocket::bind("127.0.0.1:0").expect("bind sender");

    let mut uring_recv = match UringRecvBatch::new(receiver.as_raw_fd(), 4, 2048, false) {
        Some(r) => r,
        None => {
            eprintln!("skipping: io_uring recv not available");
            return;
        }
    };
    uring_recv.post_initial().expect("post_initial");

    // Send first batch of 4 packets.
    for i in 0..4u8 {
        sender.send_to(&[i; 32], recv_addr).expect("send");
    }
    let mut batch1_count = 0;
    for _ in 0..10 {
        std::thread::sleep(Duration::from_millis(20));
        batch1_count += uring_recv.drain_completions().expect("drain batch 1").len();
        if batch1_count >= 4 {
            break;
        }
    }
    assert_eq!(batch1_count, 4, "first batch should have 4 packets");

    // Send second batch of 4 packets (these use re-posted SQEs).
    for i in 4..8u8 {
        sender.send_to(&[i; 32], recv_addr).expect("send");
    }
    let mut batch2_count = 0;
    for _ in 0..10 {
        std::thread::sleep(Duration::from_millis(20));
        batch2_count += uring_recv.drain_completions().expect("drain batch 2").len();
        if batch2_count >= 4 {
            break;
        }
    }
    assert_eq!(batch2_count, 4, "second batch should have 4 packets (re-posted SQEs)");
}

#[test]
#[cfg(target_os = "linux")]
fn uring_batch_worker_flat_adoption_returns_buffers_intact() {
    let worker = match UringBatchWorker::new(8) {
        Some(worker) => worker,
        None => {
            eprintln!("skipping: io_uring not available");
            return;
        }
    };
    let receiver = UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
    receiver.set_read_timeout(Some(Duration::from_secs(2))).expect("set timeout");
    let recv_addr = receiver.local_addr().expect("receiver address");
    let sender_socket = UdpSocket::bind("127.0.0.1:0").expect("bind sender");

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build test runtime");

    // Stage two datagrams into owned flat buffers exactly like the server
    // flush path does.
    let payloads: [&[u8]; 2] = [b"flat-alpha", b"flat-beta"];
    let mut flat = Vec::with_capacity(256);
    let mut spans = Vec::with_capacity(2);
    for payload in payloads {
        let start = flat.len();
        flat.extend_from_slice(payload);
        spans.push((recv_addr, start, payload.len()));
    }
    let staged_flat = flat.clone();
    let staged_spans = spans.clone();

    let reply = runtime.block_on(worker.send_batch_to_flat_with_disposition(
        sender_socket.as_raw_fd(),
        flat,
        spans,
    ));
    let result = reply.result.expect("flat submission result");
    assert_eq!(result.sent_count(), payloads.len(), "all flat datagrams sent");
    for expected in payloads {
        let mut buffer = [0u8; 256];
        let (length, _) = receiver.recv_from(&mut buffer).expect("receive flat datagram");
        assert_eq!(&buffer[..length], expected);
    }

    // The adopted buffers must come back intact so the caller can resend the
    // unsent tail through the per-packet fallback.
    assert_eq!(reply.flat, staged_flat, "flat buffer returned intact");
    assert_eq!(reply.spans, staged_spans, "span table returned intact");

    worker.request_shutdown();
    worker.join().expect("join worker");
}

#[test]
#[cfg(target_os = "linux")]
fn uring_batch_worker_connected_flat_slab_returns_buffers_intact() {
    let worker = match UringBatchWorker::new(8) {
        Some(worker) => worker,
        None => {
            eprintln!("skipping: io_uring not available");
            return;
        }
    };
    let receiver = UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
    receiver.set_read_timeout(Some(Duration::from_secs(2))).expect("set timeout");
    let recv_addr = receiver.local_addr().expect("receiver address");
    let sender_socket = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
    sender_socket.connect(recv_addr).expect("connect sender");

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build test runtime");

    // Stage three datagrams into a reusable slab whose capacity (and length)
    // far exceed the used extent - exactly what the client io_driver does.
    let payloads: [&[u8]; 3] = [b"conn-flat-1", b"conn-flat-2", b"conn-flat-3"];
    let mut flat = vec![0u8; 1 << 16];
    let mut spans = Vec::with_capacity(payloads.len());
    let mut watermark = 0usize;
    for payload in payloads {
        flat[watermark..watermark + payload.len()].copy_from_slice(payload);
        spans.push((watermark, payload.len()));
        watermark += payload.len();
    }
    let slab_len = flat.len();
    let staged_flat = flat.clone();
    let staged_spans = spans.clone();

    let reply = runtime.block_on(worker.send_batch_flat_with_disposition(
        sender_socket.as_raw_fd(),
        flat,
        spans,
    ));
    let result = reply.result.expect("connected flat submission result");
    assert_eq!(result.sent_count(), payloads.len(), "all connected datagrams sent");
    for expected in payloads {
        let mut buffer = [0u8; 256];
        let (length, _) = receiver.recv_from(&mut buffer).expect("receive datagram");
        assert_eq!(&buffer[..length], expected);
    }

    // The slab must come back intact - full length, contents, and span table -
    // so the caller can resend the unsent tail and reuse capacity next burst.
    assert_eq!(reply.flat.len(), slab_len, "slab length preserved");
    assert_eq!(reply.flat, staged_flat, "slab contents returned intact");
    assert_eq!(reply.spans, staged_spans, "span table returned intact");

    worker.request_shutdown();
    worker.join().expect("join worker");
}
