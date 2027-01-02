use super::*;
use crate::https_record::{read_https_answer, HttpsAnswer, MalformedResponse};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn make_dns_query_packet(domain: &str, qtype: u16) -> Vec<u8> {
    make_dns_query_packet_with_flags(domain, qtype, 0x0100)
}

fn make_dns_query_packet_with_flags(domain: &str, qtype: u16, flags: u16) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&12345u16.to_be_bytes()); // ID
    pkt.extend_from_slice(&flags.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
                                                // Question: encode domain name.
    for label in domain.split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // Root terminator.
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    pkt
}

fn response_from_question_packet(question: &[u8], flags: u16) -> Vec<u8> {
    let mut response = question[..DNS_HEADER_SIZE].to_vec();
    response[2..4].copy_from_slice(&flags.to_be_bytes());
    response[4..6].copy_from_slice(&1u16.to_be_bytes());
    response[6..12].fill(0);
    response.extend_from_slice(&question[DNS_HEADER_SIZE..]);
    response
}

fn valid_doh_response(query: &[u8]) -> Vec<u8> {
    let mut response = response_from_question_packet(query, DNS_FLAG_QR | DNS_FLAG_RD | 0x0080);
    response[6..8].copy_from_slice(&1u16.to_be_bytes());
    response[10..12].copy_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&[0xc0, 0x0c]);
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&30u32.to_be_bytes());
    response.extend_from_slice(&4u16.to_be_bytes());
    response.extend_from_slice(&[192, 0, 2, 1]);
    response.extend_from_slice(&[0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
    response
}

fn malformed_doh_response(query: &[u8]) -> Vec<u8> {
    let mut response = query[..DNS_HEADER_SIZE].to_vec();
    response[2..4].copy_from_slice(&(DNS_FLAG_QR | DNS_FLAG_RD).to_be_bytes());
    response[4..6].copy_from_slice(&1u16.to_be_bytes());
    response[6..12].fill(0);
    response.extend_from_slice(&[3, b'e']);
    response
}

async fn resolve_against_local_response(
    query: &[u8],
    body: Vec<u8>,
    status: &str,
    content_type: &str,
) -> Result<Vec<u8>, DnsProxyError> {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind DoH test listener");
    let address = listener.local_addr().expect("DoH test listener address");
    let status = status.to_owned();
    let content_type = content_type.to_owned();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept DoH test request");
        let mut request = [0u8; 8192];
        let _ = stream.read(&mut request).await.expect("read DoH test request");
        let headers = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(headers.as_bytes()).await.expect("write DoH test headers");
        stream.write_all(&body).await.expect("write DoH test body");
    });
    let client = reqwest::Client::builder()
        .http1_only()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("build local DoH test client");
    let endpoint = format!("http://{address}/dns-query");
    let result = resolve_via_doh_with_client(query, &endpoint, &client).await;
    server.await.expect("DoH test server task");
    result
}

#[test]
fn test_parse_dns_query() {
    let pkt = make_dns_query_packet("example.com", 1);
    let query = parse_dns_query(&pkt).unwrap();
    assert_eq!(query.id, 12345);
    assert_eq!(query.qname, "example.com");
    assert_eq!(query.qtype, DnsQType::A);
    assert_eq!(query.qclass, 1);
}

#[test]
fn test_parse_dns_query_aaaa() {
    let pkt = make_dns_query_packet("example.com", 28);
    let query = parse_dns_query(&pkt).unwrap();
    assert_eq!(query.qtype, DnsQType::AAAA);
}

#[test]
fn test_parse_dns_query_too_short() {
    assert!(parse_dns_query(&[0, 1, 2]).is_none());
}

#[test]
fn dns_query_size_validation_is_typed_and_bounded() {
    assert_eq!(
        validate_dns_query_size(&[0u8; DNS_HEADER_SIZE - 1]),
        Err(DnsQuerySizeError::TooShort { actual: DNS_HEADER_SIZE - 1, minimum: DNS_HEADER_SIZE })
    );
    let oversized = vec![0u8; DNS_MESSAGE_MAX_SIZE + 1];
    assert_eq!(
        validate_dns_query_size(&oversized),
        Err(DnsQuerySizeError::TooLarge {
            actual: DNS_MESSAGE_MAX_SIZE + 1,
            maximum: DNS_MESSAGE_MAX_SIZE,
        })
    );
    assert!(validate_dns_query_size(&[0u8; DNS_HEADER_SIZE]).is_ok());
}

#[test]
fn test_parse_dns_query_rejects_response_packets() {
    let mut pkt = make_dns_query_packet("example.com", 1);
    pkt[2] |= 0x80;
    assert!(parse_dns_query(&pkt).is_none());
}

#[test]
fn doh_name_matching_accepts_case_insensitive_bounded_compression() {
    let mut packet = vec![0u8; DNS_HEADER_SIZE];
    packet.extend_from_slice(&[3, b'w', b'w', b'w', 0]);
    let compressed_start = packet.len();
    packet.extend_from_slice(&[3, b'W', b'W', b'W', 0xc0, 0x0c]);

    let (name, end) = parse_canonical_dns_name(&packet, compressed_start).expect("compressed name");
    assert_eq!(name, vec![3, b'w', b'w', b'w', 3, b'w', b'w', b'w', 0]);
    assert_eq!(end, packet.len());
}

#[test]
fn test_unknown_qtype_is_preserved_in_servfail_question() {
    let raw_qtype = 65280;
    let pkt = make_dns_query_packet("example.com", raw_qtype);
    let query = parse_dns_query(&pkt).expect("query should parse");
    assert_eq!(query.qtype, DnsQType::Unknown);
    assert_eq!(query.raw_qtype, raw_qtype);

    let response = build_dns_servfail(&query);
    let mut pos = 12;
    parse_name(&response, &mut pos).expect("response question name");
    assert_eq!(u16::from_be_bytes([response[pos], response[pos + 1]]), raw_qtype);
}

#[test]
fn test_synthesized_response_preserves_rd_and_cd() {
    let pkt = make_dns_query_packet_with_flags("example.com", 1, 0x0110);
    let query = parse_dns_query(&pkt).expect("query should parse");
    let response = build_dns_servfail(&query);
    assert_eq!(
        u16::from_be_bytes([response[2], response[3]]),
        0x8112,
        "response must set QR, preserve RD/CD, and set SERVFAIL"
    );
}

#[test]
fn test_parse_dns_query_rejects_unsupported_header_semantics() {
    for flags in [0x0800, 0x0400, 0x0200, 0x0080, 0x0040, 0x0001] {
        let packet = make_dns_query_packet_with_flags("example.com", 1, flags);
        assert!(parse_dns_query(&packet).is_none(), "flags {flags:#06x} must be rejected");
    }

    let mut multiple = make_dns_query_packet("example.com", 1);
    multiple[4..6].copy_from_slice(&2u16.to_be_bytes());
    assert!(parse_dns_query(&multiple).is_none());
}

#[test]
fn test_parse_dns_query_rejects_reserved_name_prefixes_and_bad_pointers() {
    let mut reserved = make_dns_query_packet("example.com", 1);
    reserved[12] = 0x40;
    assert!(parse_dns_query(&reserved).is_none());

    let mut forward_pointer = make_dns_query_packet("example.com", 1);
    forward_pointer[12..14].copy_from_slice(&[0xc0, 0x20]);
    assert!(parse_dns_query(&forward_pointer).is_none());

    let mut header_pointer = make_dns_query_packet("example.com", 1);
    header_pointer[12..14].copy_from_slice(&[0xc0, 0x00]);
    assert!(parse_dns_query(&header_pointer).is_none());
}

#[test]
fn test_parse_dns_query_preserves_question_wire_and_non_utf8_bytes() {
    let mut packet = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    packet.extend_from_slice(&[
        3, b'W', b'W', b'W', 7, b'E', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0xff, 0x01, 0, 1,
    ]);

    let query = parse_dns_query(&packet).expect("question must parse");
    assert_eq!(query.qname, "WWW.Example");
    assert_eq!(query.raw_qtype, 0xff01);
    assert_eq!(query.question_wire, packet[DNS_HEADER_SIZE..]);

    let response = build_dns_servfail(&query);
    assert_eq!(&response[DNS_HEADER_SIZE..], &packet[DNS_HEADER_SIZE..]);

    let mut non_utf8 = vec![0x56, 0x78, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    non_utf8.extend_from_slice(&[1, 0xff, 0, 0, 1, 0, 1]);
    let query = parse_dns_query(&non_utf8).expect("non-UTF-8 label must remain parseable");
    assert_eq!(&query.question_wire, &non_utf8[DNS_HEADER_SIZE..]);
    assert_eq!(&build_dns_servfail(&query)[DNS_HEADER_SIZE..], &non_utf8[DNS_HEADER_SIZE..]);
}

#[tokio::test]
async fn test_malformed_query_with_transaction_id_returns_servfail() {
    let pkt = [0x12, 0x34, 0x29, 0x10, 0, 0, 0, 0, 0, 0, 0, 0];
    let result = process_dns_query(&pkt, &DnsProxyConfig::default()).await.unwrap();
    assert_eq!(u16::from_be_bytes([result[0], result[1]]), 0x1234);
    assert_eq!(result[3] & 0x0f, DNS_RCODE_SERVFAIL);
    assert_eq!(u16::from_be_bytes([result[4], result[5]]), 0);
}

#[test]
fn test_build_dns_response_a() {
    let query = DnsQuery {
        id: 42,
        flags: 0x0100,
        qname: "test.com".into(),
        qname_wire: Vec::new(),
        qtype: DnsQType::A,
        raw_qtype: 1,
        qclass: 1,
        question_wire: Vec::new(),
    };
    let ips = vec![Ipv4Addr::new(1, 2, 3, 4), Ipv4Addr::new(5, 6, 7, 8)];
    let response = build_dns_response_a(&query, &ips);
    // Verify ID.
    assert_eq!(u16::from_be_bytes([response[0], response[1]]), 42);
    // Verify ANCOUNT = 2.
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 2);
}

#[test]
fn test_build_dns_nxdomain() {
    let query = DnsQuery {
        id: 99,
        flags: 0x0100,
        qname: "nonexistent.invalid".into(),
        qname_wire: Vec::new(),
        qtype: DnsQType::A,
        raw_qtype: 1,
        qclass: 1,
        question_wire: Vec::new(),
    };
    let response = build_dns_nxdomain(&query);
    assert_eq!(u16::from_be_bytes([response[0], response[1]]), 99);
    // RCODE = 3 (NXDOMAIN) in flags.
    assert_eq!(response[3] & 0x0F, 3);
}

#[test]
fn test_is_dns_query() {
    let pkt = make_dns_query_packet("example.com", 1);
    assert!(is_dns_query(&pkt));
    assert!(!is_dns_query(&[0, 1, 2]));
}

#[test]
fn test_dns_qtype_from_u16() {
    assert_eq!(DnsQType::from_u16(1), DnsQType::A);
    assert_eq!(DnsQType::from_u16(28), DnsQType::AAAA);
    assert_eq!(DnsQType::from_u16(999), DnsQType::Unknown);
}

#[test]
fn test_dns_proxy_config_default() {
    let config = DnsProxyConfig::default();
    assert!(!config.doh_endpoints.is_empty());
    assert!(!config.upstream_resolvers.is_empty());
    assert!(config.use_doh);
    assert_eq!(config.listen_port, 53);
}

#[test]
fn test_client_dns_proxy_config_prepares_ip_endpoint() {
    let config =
        DnsProxyConfig::for_client_endpoints(vec!["https://127.0.0.1/dns-query".to_string()])
            .expect("IP-based DoH endpoint should be valid");

    assert!(config.use_doh);
    assert!(config.upstream_resolvers.is_empty());
    assert!(config.doh_client.lock().is_some());
}

#[test]
fn test_client_dns_proxy_config_rejects_non_https_endpoint() {
    let result =
        DnsProxyConfig::for_client_endpoints(vec!["http://127.0.0.1/dns-query".to_string()]);

    assert!(matches!(result, Err(DnsProxyError::ConfigError(_))));
}

#[test]
fn test_client_dns_proxy_config_rejects_endpoint_credentials() {
    let result = DnsProxyConfig::for_client_endpoints(vec![
        "https://user:password@127.0.0.1/dns-query".to_string(),
    ]);

    assert!(matches!(result, Err(DnsProxyError::ConfigError(_))));
}

#[tokio::test]
async fn test_resolve_via_doh_rejects_invalid_endpoint() {
    // An invalid endpoint should return a DohError, not panic.
    let pkt = make_dns_query_packet("example.com", 1);
    let result = resolve_via_doh(&pkt, "https://invalid.localhost.invalid/dns-query").await;
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(matches!(err, DnsProxyError::DohError(_)));
}

#[tokio::test]
async fn test_resolve_via_doh_rejects_http_endpoint() {
    // The client is configured for HTTPS only; HTTP should fail.
    let pkt = make_dns_query_packet("example.com", 1);
    let result = resolve_via_doh(&pkt, "http://127.0.0.1:1/dns-query").await;
    assert!(result.is_err());
}

#[tokio::test]
async fn test_build_doh_client_succeeds() {
    // The client builder must succeed with the canonical configuration.
    let client = build_doh_client();
    assert!(client.is_ok(), "build_doh_client should succeed");
}

#[tokio::test]
async fn test_resolve_via_doh_with_client_rejects_invalid_endpoint() {
    // Using a shared client, an invalid endpoint should still return a
    // DohError, not panic. This verifies the shared-client path.
    let pkt = make_dns_query_packet("example.com", 1);
    let client = build_doh_client().unwrap();
    let result =
        resolve_via_doh_with_client(&pkt, "https://invalid.localhost.invalid/dns-query", &client)
            .await;
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), DnsProxyError::DohError(_)));
}

#[tokio::test]
async fn test_resolve_via_doh_rejects_short_and_oversized_input_before_network() {
    let client = build_doh_client().expect("DoH client");
    let short = resolve_via_doh_with_client(
        &[0u8; DNS_HEADER_SIZE - 1],
        "https://127.0.0.1:1/dns-query",
        &client,
    )
    .await
    .expect_err("short query must be rejected before network I/O");
    assert!(matches!(short, DnsProxyError::QuerySize(DnsQuerySizeError::TooShort { .. })));

    let oversized = vec![0u8; DNS_MESSAGE_MAX_SIZE + 1];
    let large = resolve_via_doh_with_client(&oversized, "https://127.0.0.1:1/dns-query", &client)
        .await
        .expect_err("oversized query must be rejected before network I/O");
    assert!(matches!(large, DnsProxyError::QuerySize(DnsQuerySizeError::TooLarge { .. })));
}

#[tokio::test]
async fn doh_response_contract_accepts_valid_compressed_answer_and_edns() {
    let query = make_dns_query_packet("example.com", 1);
    let expected = valid_doh_response(&query);
    let actual = resolve_against_local_response(
        &query,
        expected.clone(),
        "200 OK",
        "application/dns-message; charset=binary",
    )
    .await
    .expect("valid DoH response");
    assert_eq!(actual, expected);
}

#[tokio::test]
async fn doh_response_contract_rejects_semantic_and_transport_mismatches() {
    let query = make_dns_query_packet("example.com", 1);
    let wrong_name = make_dns_query_packet("wrong.example.com", 1);
    let wrong_type = make_dns_query_packet("example.com", 28);
    let mut wrong_class = make_dns_query_packet("example.com", 1);
    let class_start = wrong_class.len() - 2;
    wrong_class[class_start..].copy_from_slice(&3u16.to_be_bytes());

    let semantic_cases = [
        ("wrong-name", response_from_question_packet(&wrong_name, DNS_FLAG_QR | DNS_FLAG_RD)),
        ("wrong-type", response_from_question_packet(&wrong_type, DNS_FLAG_QR | DNS_FLAG_RD)),
        ("wrong-class", response_from_question_packet(&wrong_class, DNS_FLAG_QR | DNS_FLAG_RD)),
        ("qr-clear", response_from_question_packet(&query, DNS_FLAG_RD)),
        (
            "unsupported-opcode",
            response_from_question_packet(&query, DNS_FLAG_QR | DNS_FLAG_RD | 0x0800),
        ),
        ("multiple-questions", {
            let mut response = response_from_question_packet(&query, DNS_FLAG_QR | DNS_FLAG_RD);
            response[4..6].copy_from_slice(&2u16.to_be_bytes());
            response
        }),
        ("malformed-question", malformed_doh_response(&query)),
        ("wrong-id", {
            let mut response = valid_doh_response(&query);
            response[0..2].copy_from_slice(&54321u16.to_be_bytes());
            response
        }),
    ];

    for (label, response) in semantic_cases {
        let result =
            resolve_against_local_response(&query, response, "200 OK", "application/dns-message")
                .await;
        assert!(matches!(result, Err(DnsProxyError::DohError(_))), "case {label}");
    }

    let status = resolve_against_local_response(
        &query,
        valid_doh_response(&query),
        "500 Internal Server Error",
        "application/dns-message",
    )
    .await;
    assert!(matches!(status, Err(DnsProxyError::DohError(_))));

    let content_type = resolve_against_local_response(
        &query,
        valid_doh_response(&query),
        "200 OK",
        "application/json",
    )
    .await;
    assert!(matches!(content_type, Err(DnsProxyError::DohError(_))));

    let oversized = resolve_against_local_response(
        &query,
        vec![0u8; DNS_MESSAGE_MAX_SIZE + 1],
        "200 OK",
        "application/dns-message",
    )
    .await;
    assert!(matches!(
        oversized,
        Err(DnsProxyError::ResponseTooLarge { actual, maximum })
            if actual == (DNS_MESSAGE_MAX_SIZE + 1) as u64
                && maximum == DNS_MESSAGE_MAX_SIZE
    ));
}

#[test]
fn doh_response_body_is_bounded_for_content_length_and_chunks() {
    assert!(validate_doh_content_length(Some(DNS_MESSAGE_MAX_SIZE as u64)).is_ok());
    assert!(matches!(
        validate_doh_content_length(Some((DNS_MESSAGE_MAX_SIZE + 1) as u64)),
        Err(DnsProxyError::ResponseTooLarge { actual, maximum })
            if actual == (DNS_MESSAGE_MAX_SIZE + 1) as u64
                && maximum == DNS_MESSAGE_MAX_SIZE
    ));

    let mut body = Vec::new();
    append_bounded_dns_response(&mut body, &[0u8; DNS_MESSAGE_MAX_SIZE])
        .expect("body at the limit must be accepted");
    let error = append_bounded_dns_response(&mut body, &[0u8])
        .expect_err("body beyond the limit must be rejected");
    assert!(matches!(
        error,
        DnsProxyError::ResponseTooLarge { actual, maximum }
            if actual == (DNS_MESSAGE_MAX_SIZE + 1) as u64
                && maximum == DNS_MESSAGE_MAX_SIZE
    ));
}

#[test]
fn udp_forwarding_rejects_oversized_datagrams_without_truncation() {
    let receiver = std::net::UdpSocket::bind("127.0.0.1:0").expect("receiver bind");
    let sender = std::net::UdpSocket::bind("127.0.0.1:0").expect("sender bind");
    let payload = vec![0u8; DNS_MESSAGE_MAX_SIZE + 1];
    sender
        .send_to(&payload, receiver.local_addr().expect("receiver address"))
        .expect("oversized datagram send");

    let error = receive_dns_response(
        &receiver,
        sender.local_addr().expect("sender address"),
        &make_dns_query_packet("example.com", 1),
        Instant::now() + Duration::from_secs(1),
    )
    .expect_err("oversized datagram must be rejected");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

/// Drive `receive_dns_response` against datagrams delivered from the address it
/// trusts, so only question binding can distinguish them.
fn receive_from_upstream(query: &[u8], datagrams: &[Vec<u8>]) -> std::io::Result<Vec<u8>> {
    let receiver = std::net::UdpSocket::bind("127.0.0.1:0").expect("receiver bind");
    let upstream = std::net::UdpSocket::bind("127.0.0.1:0").expect("upstream bind");
    let receiver_addr = receiver.local_addr().expect("receiver address");
    for datagram in datagrams {
        upstream.send_to(datagram, receiver_addr).expect("datagram send");
    }
    receive_dns_response(
        &receiver,
        upstream.local_addr().expect("upstream address"),
        query,
        Instant::now() + Duration::from_secs(1),
    )
}

#[test]
fn udp_response_matching_the_outstanding_question_is_accepted() {
    let query = make_dns_query_packet("example.com", 1);
    let response = response_from_question_packet(&query, DNS_FLAG_QR | DNS_FLAG_RD);
    let received = receive_from_upstream(&query, std::slice::from_ref(&response))
        .expect("matching response must be accepted");
    assert_eq!(received, response);
}

#[test]
fn udp_responses_that_answer_a_different_question_are_rejected() {
    let query = make_dns_query_packet("example.com", 1);

    let mut stale_id = response_from_question_packet(&query, DNS_FLAG_QR | DNS_FLAG_RD);
    stale_id[0] ^= 0xFF;

    let wrong_name = response_from_question_packet(
        &make_dns_query_packet("attacker.example", 1),
        DNS_FLAG_QR | DNS_FLAG_RD,
    );
    let wrong_type = response_from_question_packet(
        &make_dns_query_packet("example.com", 28),
        DNS_FLAG_QR | DNS_FLAG_RD,
    );

    let mut wrong_class = response_from_question_packet(&query, DNS_FLAG_QR | DNS_FLAG_RD);
    let class_offset = wrong_class.len() - 2;
    wrong_class[class_offset..].copy_from_slice(&3u16.to_be_bytes());

    // A response without QR is a query, not an answer, and must not satisfy this one.
    let missing_qr = response_from_question_packet(&query, DNS_FLAG_RD);

    for (label, datagram) in [
        ("stale transaction id", stale_id),
        ("wrong question name", wrong_name),
        ("wrong question type", wrong_type),
        ("wrong question class", wrong_class),
        ("missing response flag", missing_qr),
        ("truncated header", vec![0u8; DNS_HEADER_SIZE - 1]),
    ] {
        // Saturate the rejection budget so the bounded loop terminates instead of
        // waiting out the deadline.
        let flood = vec![datagram; DNS_MAX_SPOOFED_REJECTIONS as usize];
        match receive_from_upstream(&query, &flood) {
            Ok(accepted) => panic!("{label} was accepted: {accepted:?}"),
            Err(error) => assert_eq!(
                error.kind(),
                std::io::ErrorKind::InvalidData,
                "{label} must be rejected as unmatched"
            ),
        }
    }
}

#[test]
fn udp_forwarding_accepts_the_real_answer_after_an_unmatched_one() {
    // The mismatch path must keep waiting under the same bounded budget: the
    // legitimate answer can still be in flight behind a stale datagram.
    let query = make_dns_query_packet("example.com", 1);
    let mut stale = response_from_question_packet(&query, DNS_FLAG_QR | DNS_FLAG_RD);
    stale[1] ^= 0xFF;
    let real = response_from_question_packet(&query, DNS_FLAG_QR | DNS_FLAG_RD);

    let received = receive_from_upstream(&query, &[stale, real.clone()])
        .expect("the matching answer must still be accepted");
    assert_eq!(received, real);
}

#[test]
fn unmatched_udp_responses_stay_within_the_rejection_budget() {
    let query = make_dns_query_packet("example.com", 1);
    let mut stale = response_from_question_packet(&query, DNS_FLAG_QR | DNS_FLAG_RD);
    stale[0] ^= 0xFF;
    let flood = vec![stale; DNS_MAX_SPOOFED_REJECTIONS as usize + 4];

    let error = receive_from_upstream(&query, &flood)
        .expect_err("a flood of unmatched responses must be bounded");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

fn local_resolver() -> (std::net::UdpSocket, std::net::SocketAddr) {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("resolver bind");
    socket.set_read_timeout(Some(Duration::from_secs(5))).expect("resolver read timeout");
    let address = socket.local_addr().expect("resolver address");
    (socket, address)
}

fn received_query(resolver: &std::net::UdpSocket) -> (Vec<u8>, std::net::SocketAddr) {
    let mut buffer = [0u8; 512];
    let (len, client) = resolver.recv_from(&mut buffer).expect("resolver receives the query");
    (buffer[..len].to_vec(), client)
}

#[test]
fn a_silent_resolver_does_not_keep_the_next_one_from_answering() {
    let query = make_dns_query_packet("example.com", 1);
    let answer = response_from_question_packet(&query, DNS_FLAG_QR | DNS_FLAG_RD);
    let (silent, silent_address) = local_resolver();
    let (working, working_address) = local_resolver();
    let expected = answer.clone();
    let server = std::thread::spawn(move || {
        let (_, client) = received_query(&working);
        working.send_to(&answer, client).expect("answer");
    });

    let started = Instant::now();
    let response = forward_dns_query_staggered(
        &query,
        &[silent_address, working_address],
        started + Duration::from_secs(5),
    )
    .expect("the second resolver answers");
    server.join().expect("resolver thread");

    assert_eq!(response, expected);
    assert_eq!(received_query(&silent).0, query, "the first resolver is asked first");
    assert!(started.elapsed() >= DNS_UPSTREAM_STAGGER, "the first resolver keeps its head start");
    assert!(started.elapsed() < Duration::from_secs(3), "the deadline is not used up");
}

#[test]
fn a_slow_first_resolver_is_still_heard_after_the_next_one_was_asked() {
    let query = make_dns_query_packet("example.com", 1);
    let answer = response_from_question_packet(&query, DNS_FLAG_QR | DNS_FLAG_RD);
    let (slow, slow_address) = local_resolver();
    let (silent, silent_address) = local_resolver();
    let expected = answer.clone();
    let server = std::thread::spawn(move || {
        let (_, client) = received_query(&slow);
        received_query(&silent);
        slow.send_to(&answer, client).expect("late answer");
    });

    let response = forward_dns_query_staggered(
        &query,
        &[slow_address, silent_address],
        Instant::now() + Duration::from_secs(5),
    )
    .expect("the late answer of the first resolver counts");
    server.join().expect("resolver thread");
    assert_eq!(response, expected);
}

#[test]
fn a_flooded_port_is_replaced_before_the_next_resolver_is_asked() {
    let query = make_dns_query_packet("example.com", 1);
    let answer = response_from_question_packet(&query, DNS_FLAG_QR | DNS_FLAG_RD);
    let (flooding, flooding_address) = local_resolver();
    let (working, working_address) = local_resolver();
    let expected = answer.clone();
    let mut unmatched = answer.clone();
    unmatched[0] ^= 0xFF;
    let server = std::thread::spawn(move || {
        let (_, flooded_client) = received_query(&flooding);
        for _ in 0..DNS_MAX_SPOOFED_REJECTIONS {
            flooding.send_to(&unmatched, flooded_client).expect("unmatched answer");
        }
        let (_, client) = received_query(&working);
        working.send_to(&answer, client).expect("answer");
        (flooded_client, client)
    });

    let response = forward_dns_query_staggered(
        &query,
        &[flooding_address, working_address],
        Instant::now() + Duration::from_secs(5),
    )
    .expect("the second resolver answers");
    let (flooded_client, client) = server.join().expect("resolver thread");
    assert_eq!(response, expected);
    assert_ne!(flooded_client.port(), client.port(), "a flooded port must not be reused");
}

#[test]
fn an_answer_from_a_resolver_that_was_not_asked_is_ignored() {
    let query = make_dns_query_packet("example.com", 1);
    let answer = response_from_question_packet(&query, DNS_FLAG_QR | DNS_FLAG_RD);
    let (first, first_address) = local_resolver();
    let (second, second_address) = local_resolver();
    let (stranger, _) = local_resolver();
    let server = std::thread::spawn(move || {
        let (_, client) = received_query(&first);
        stranger.send_to(&answer, client).expect("foreign answer");
        received_query(&second);
    });

    let deadline = Instant::now() + DNS_UPSTREAM_STAGGER * 2;
    let error = forward_dns_query_staggered(&query, &[first_address, second_address], deadline)
        .expect_err("only asked resolvers may answer");
    server.join().expect("both resolvers were asked");
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    assert!(Instant::now() >= deadline, "all resolvers keep their time until the deadline");
}

#[test]
fn a_refusing_resolver_is_reported_at_once() {
    let query = make_dns_query_packet("example.com", 1);
    let (closed, closed_address) = local_resolver();
    drop(closed);
    let started = Instant::now();
    forward_dns_query_until(&query, closed_address, started + Duration::from_secs(5))
        .expect_err("nothing listens on this port");
    assert!(started.elapsed() < Duration::from_secs(2), "a refusal must not wait for the deadline");
}

#[test]
fn expired_dns_deadline_is_rejected_before_socket_wait() {
    let error =
        remaining_until(Instant::now() - Duration::from_millis(1)).expect_err("expired deadline");
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
}

#[tokio::test]
async fn fallback_deadlines_are_checked_before_each_transport() {
    let query = make_dns_query_packet("example.com", 1);
    let client = build_doh_client().expect("DoH client");
    let doh_result = resolve_via_doh_endpoints_until(
        &query,
        &["https://127.0.0.1:1/dns-query".to_string()],
        &client,
        tokio::time::Instant::now() - Duration::from_millis(1),
    )
    .await;
    assert!(matches!(doh_result, Err(DnsProxyError::DeadlineExceeded(DnsForwardingStage::Doh))));

    let udp_result = resolve_via_dns_upstreams_until(
        &query,
        &[Ipv4Addr::LOCALHOST],
        Instant::now() - Duration::from_millis(1),
    );
    assert!(matches!(udp_result, Err(DnsProxyError::DeadlineExceeded(DnsForwardingStage::Udp))));
}

#[tokio::test]
async fn plain_dns_blocking_boundary_returns_at_aggregate_deadline() {
    let started = Instant::now();
    let result = run_dns_blocking_with_deadline(Instant::now() + Duration::from_millis(40), || {
        std::thread::sleep(Duration::from_millis(200));
        Ok::<_, DnsProxyError>(())
    })
    .await;

    assert!(matches!(result, Err(DnsProxyError::DeadlineExceeded(DnsForwardingStage::Udp))));
    assert!(started.elapsed() < Duration::from_millis(180));
}

#[tokio::test]
async fn test_process_dns_query_with_no_resolvers_returns_servfail() {
    let pkt = make_dns_query_packet("example.com", 1);
    let config = DnsProxyConfig {
        doh_endpoints: vec![],
        upstream_resolvers: vec![],
        use_doh: false,
        ..Default::default()
    };
    let result = process_dns_query(&pkt, &config).await.unwrap();
    assert_eq!(result[3] & 0x0F, DNS_RCODE_SERVFAIL);
}

#[tokio::test]
async fn test_doh_client_is_cached_and_shared() {
    // The cached client must be built once and reused on subsequent
    // calls. After the first call the cache slot must be populated;
    // the second call must succeed without rebuilding.
    // Use a numeric endpoint so this cache-only test never enters the
    // host resolver. Endpoint hostname resolution remains a production
    // startup contract owned by `for_client_endpoints`.
    let config = DnsProxyConfig {
        doh_endpoints: vec!["https://127.0.0.1/dns-query".to_string()],
        upstream_resolvers: Vec::new(),
        use_doh: true,
        listen_port: 53,
        admission: DnsAdmissionConfig::client_default(),
        allow_udp_fallback: true,
        doh_persona: None,
        doh_addresses: Vec::new(),
        doh_client: Arc::new(parking_lot::Mutex::new(None)),
    };
    // Before first call: cache is empty.
    assert!(!config.doh_client_inner(), "cache must be empty initially");
    let _c1 = config.doh_client().unwrap();
    // After first call: cache is populated.
    assert!(config.doh_client_inner(), "cache must be populated after first call");
    // A cloned config must observe the same cache and reuse its client.
    let shared_config = config.clone();
    assert!(shared_config.doh_client_inner(), "cloned config must share the cache");
    let _c2 = shared_config.doh_client().unwrap();
    assert!(config.doh_client_inner(), "cache must remain populated");
}

#[tokio::test]
async fn test_process_dns_query_doh_failure_returns_servfail_not_nxdomain() {
    // When DoH is enabled but all endpoints fail, the proxy must return
    // SERVFAIL rather than fabricating a negative answer.
    let pkt = make_dns_query_packet("example.com", 1);
    let config = DnsProxyConfig {
        doh_endpoints: vec!["https://invalid.localhost.invalid/dns-query".to_string()],
        upstream_resolvers: vec![],
        use_doh: true,
        ..Default::default()
    };
    let result = process_dns_query(&pkt, &config).await;
    assert!(result.is_ok(), "DoH failure should return SERVFAIL, not error");
    let response = result.unwrap();
    assert_eq!(response[3] & 0x0F, DNS_RCODE_SERVFAIL, "response should be SERVFAIL");
}

#[test]
fn dns_admission_defaults_are_explicit_and_invalid_values_fail_closed() {
    let client = DnsAdmissionConfig::client_default();
    assert_eq!(client.max_in_flight, 2);
    assert_eq!(client.global_pps, 100);
    assert_eq!(client.max_identities, 4);
    assert!(client.validate().is_ok());

    let mut invalid = client;
    invalid.max_identities = 0;
    assert!(matches!(invalid.validate(), Err(DnsAdmissionConfigError::Zero("max_identities"))));
}

#[test]
fn dns_admission_prunes_idle_identity_with_explicit_clock() {
    let source = qf_common::time_source::test_support::ManualTimeSource::new(
        Instant::now(),
        std::time::SystemTime::UNIX_EPOCH,
    );
    let clock = ProtocolClock::from_source(source.clone());
    let mut config = DnsAdmissionConfig::client_default();
    config.idle_timeout = Duration::from_secs(2);
    let admission = DnsAdmission::try_new_with_clock(config, &clock).expect("admission config");
    let identity = DnsAdmissionIdentity::Session(7);
    let permit = admission.try_acquire(identity).expect("first DNS admission");
    drop(permit);
    assert_eq!(admission.snapshot().tracked_identities, 1);

    source.advance(Duration::from_secs(3));
    assert_eq!(admission.prune_idle(), 1);
    assert_eq!(admission.snapshot().tracked_identities, 0);
}

// TODO-1058: DoH must be the only DNS for stealth personas — a DoH failure
// surfaces as SERVFAIL, never as a silent cleartext UDP/53 query.

#[tokio::test]
async fn test_stealth_policy_sends_zero_udp_on_upstream_path() {
    // With `allow_udp_fallback = false` the proxy must never reach the
    // cleartext upstream path — even when resolvers are configured.
    let pkt = make_dns_query_packet("example.com", 1);
    let before = forwarding::UDP_FALLBACK_ATTEMPTS.load(std::sync::atomic::Ordering::Relaxed);
    let config = DnsProxyConfig {
        doh_endpoints: vec![],
        upstream_resolvers: vec![std::net::Ipv4Addr::LOCALHOST],
        use_doh: false,
        allow_udp_fallback: false,
        ..Default::default()
    };
    let result = process_dns_query(&pkt, &config).await.expect("SERVFAIL response");
    assert_eq!(result[3] & 0x0F, DNS_RCODE_SERVFAIL);
    let after = forwarding::UDP_FALLBACK_ATTEMPTS.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(after, before, "stealth policy must not attempt any UDP/53 send");
}

#[tokio::test]
async fn test_off_policy_still_attempts_udp_fallback() {
    // `off`/`performance` keep the cleartext path: the upstream send is
    // attempted against the configured resolver (localhost:53 will refuse —
    // the attempt counter is the proof the UDP path ran).
    let pkt = make_dns_query_packet("example.com", 1);
    let before = forwarding::UDP_FALLBACK_ATTEMPTS.load(std::sync::atomic::Ordering::Relaxed);
    let config = DnsProxyConfig {
        doh_endpoints: vec![],
        upstream_resolvers: vec![std::net::Ipv4Addr::LOCALHOST],
        use_doh: false,
        allow_udp_fallback: true,
        ..Default::default()
    };
    let result = process_dns_query(&pkt, &config).await.expect("SERVFAIL response");
    assert_eq!(result[3] & 0x0F, DNS_RCODE_SERVFAIL);
    let after = forwarding::UDP_FALLBACK_ATTEMPTS.load(std::sync::atomic::Ordering::Relaxed);
    assert!(after > before, "permitted fallback must attempt a real UDP send");
}

fn persona(ciphers: &[u16]) -> DohPersona {
    DohPersona { ciphers: ciphers.to_vec(), key_exchanges: Vec::new(), browser: None }
}

#[test]
fn the_key_exchanges_of_the_persona_replace_those_of_the_library() {
    use rustls::crypto::ring::kx_group::{SECP256R1, X25519};
    let names = |persona: &DohPersona| -> Vec<_> {
        let config = forwarding::persona_rustls_config(persona).expect("persona");
        config.crypto_provider().kx_groups.iter().map(|group| group.name()).collect()
    };
    let mut persona = persona(&[0x1301]);
    assert_eq!(names(&persona).len(), 3);
    persona.key_exchanges = vec![SECP256R1, X25519];
    assert_eq!(names(&persona), [rustls::NamedGroup::secp256r1, rustls::NamedGroup::X25519]);
}

#[test]
fn test_persona_cipher_list_maps_onto_rustls_provider_order() {
    // The DoH TLS config must install the persona fixture's cipher list in
    // preference order (TODO-1058 acceptance: "DoH TLS cipher list matches
    // the persona fixture"). Firefox order 0x1303-first must survive.
    let config = forwarding::persona_rustls_config(&persona(&[0x1303, 0x1301, 0x1302]))
        .expect("valid persona cipher list");
    let suites: Vec<rustls::CipherSuite> =
        config.crypto_provider().cipher_suites.iter().map(|suite| suite.suite()).collect();
    assert_eq!(
        suites,
        vec![
            rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
        ]
    );
    assert_eq!(config.alpn_protocols, vec![b"h2".to_vec()]);
}

#[test]
fn test_persona_cipher_list_rejects_unmappable_suites() {
    let result = forwarding::persona_rustls_config(&persona(&[0xFFFF, 0x0000]));
    assert!(matches!(result, Err(DnsProxyError::ConfigError(_))));
}

/// The persona lists have only TLS 1.3 suites, so a server without TLS 1.3 is refused at the first message.
#[test]
fn a_persona_connection_needs_a_server_with_tls_1_3() {
    #[derive(Debug)]
    struct NoCertificate;
    impl rustls::server::ResolvesServerCert for NoCertificate {
        fn resolve(
            &self,
            _: rustls::server::ClientHello<'_>,
        ) -> Option<std::sync::Arc<rustls::sign::CertifiedKey>> {
            None
        }
    }
    let answer_of = |version: &'static rustls::SupportedProtocolVersion| {
        let config = forwarding::persona_rustls_config(&persona(&[0x1301, 0x1302, 0x1303]))
            .expect("persona");
        let name = "dns.example".try_into().expect("name");
        let mut client = rustls::ClientConnection::new(config.into(), name).expect("client");
        let mut hello = Vec::new();
        client.write_tls(&mut hello).expect("hello");
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[version])
            .expect("version")
            .with_no_client_auth()
            .with_cert_resolver(std::sync::Arc::new(NoCertificate));
        config.alpn_protocols = vec![b"h2".to_vec()];
        let mut server = rustls::ServerConnection::new(config.into()).expect("server");
        server.read_tls(&mut hello.as_slice()).expect("read");
        server.process_new_packets().expect_err("no certificate").to_string()
    };
    let (old, new) = (answer_of(&rustls::version::TLS12), answer_of(&rustls::version::TLS13));
    assert!(old.contains("Tls12NotOffered"), "{old}");
    assert!(new.contains("certificate"), "{new}");
}

#[test]
fn test_client_policy_constructor_carries_stealth_flags() {
    let config = DnsProxyConfig::for_client_endpoints_with_policy(
        vec!["https://127.0.0.1/dns-query".to_string()],
        Vec::new(),
        false,
        Some(vec![0x1301, 0x1302, 0x1303]),
    )
    .expect("stealth client config");
    assert!(!config.allow_udp_fallback);
    assert_eq!(config.doh_persona.as_ref().expect("persona").ciphers, [0x1301, 0x1302, 0x1303]);
    assert!(config.doh_client_inner(), "persona client must build at prepare time");
}

/// A stealth client must not reveal its DoH server by an open DNS query. The names
/// below do not exist, so any lookup would fail the last case.
#[test]
fn a_stealth_client_never_looks_up_the_name_of_its_doh_server() {
    let build = |endpoint: &str, addresses: &[&str]| {
        DnsProxyConfig::for_client_endpoints_with_policy(
            vec![endpoint.to_string()],
            addresses.iter().map(|address| address.parse().unwrap()).collect(),
            false,
            None,
        )
    };
    for public in ["cloudflare-dns.com", "dns.google", "dns.quad9.net"] {
        build(&format!("https://{public}/dns-query"), &[]).expect(public);
    }
    let error = build("https://doh.invalid/dns-query", &[])
        .map(|_| ())
        .expect_err("no address")
        .to_string();
    assert!(error.contains("stealth.doh_addresses"), "{error}");
    build("https://doh.invalid/dns-query", &["192.0.2.1", "2001:db8::1"]).expect("configured");
}

// ---- TODO-1064: HTTPS-record ECH extraction ----

fn https_record_rdata(ech: Option<&[u8]>, extra_key: Option<(u16, &[u8])>) -> Vec<u8> {
    let mut rdata = Vec::new();
    rdata.extend_from_slice(&1u16.to_be_bytes()); // SvcPriority
    rdata.push(0); // TargetName = root
    if let Some((key, value)) = extra_key {
        rdata.extend_from_slice(&key.to_be_bytes());
        rdata.extend_from_slice(&(value.len() as u16).to_be_bytes());
        rdata.extend_from_slice(value);
    }
    if let Some(ech) = ech {
        rdata.extend_from_slice(&5u16.to_be_bytes()); // "ech" SvcParam
        rdata.extend_from_slice(&(ech.len() as u16).to_be_bytes());
        rdata.extend_from_slice(ech);
    }
    rdata
}

fn https_response(name: &str, rdata: Option<Vec<u8>>) -> Vec<u8> {
    let query = crate::https_record::build_https_query(name, 0x1234).expect("query");
    let mut response = query[..DNS_HEADER_SIZE].to_vec();
    response[2] = 0x81;
    response[3] = 0x80;
    response[4..6].copy_from_slice(&1u16.to_be_bytes());
    let ancount = u16::from(rdata.is_some());
    response[6..8].copy_from_slice(&ancount.to_be_bytes());
    response.extend_from_slice(&query[DNS_HEADER_SIZE..]);
    if let Some(rdata) = rdata {
        response.extend_from_slice(&[0xc0, 0x0c]); // owner = question name
        response.extend_from_slice(&65u16.to_be_bytes()); // TYPE HTTPS
        response.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        response.extend_from_slice(&300u32.to_be_bytes()); // TTL
        response.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        response.extend_from_slice(&rdata);
    }
    response
}

fn fixture_ech_config_list() -> Vec<u8> {
    let mut contents = Vec::new();
    contents.push(1u8); // key_config.config_id
    contents.extend_from_slice(&0x0020u16.to_be_bytes()); // DHKEM(X25519, HKDF-SHA256)
    contents.extend_from_slice(&32u16.to_be_bytes()); // HpkePublicKey length
    contents.extend_from_slice(&[0x42u8; 32]);
    contents.extend_from_slice(&4u16.to_be_bytes()); // cipher_suites length
    contents.extend_from_slice(&0x0001u16.to_be_bytes()); // HKDF-SHA256
    contents.extend_from_slice(&0x0001u16.to_be_bytes()); // AES-128-GCM
    contents.push(0u8); // maximum_name_length
    contents.push(11u8); // public_name: u8 length prefix
    contents.extend_from_slice(b"example.com");
    contents.extend_from_slice(&0u16.to_be_bytes()); // extensions
    let mut config = Vec::new();
    config.extend_from_slice(&0xfe0du16.to_be_bytes()); // ECHConfig version
    config.extend_from_slice(&(contents.len() as u16).to_be_bytes());
    config.extend_from_slice(&contents);
    let mut list = Vec::new();
    list.extend_from_slice(&(config.len() as u16).to_be_bytes());
    list.extend_from_slice(&config);
    list
}

#[test]
fn test_https_query_builds_type65_question() {
    let query = crate::https_record::build_https_query("relay.example.com", 0xBEEF).expect("query");
    assert_eq!(&query[..2], &0xBEEFu16.to_be_bytes());
    assert_eq!(&query[2..4], &0x0100u16.to_be_bytes()); // RD
    assert_eq!(&query[4..6], &1u16.to_be_bytes()); // QDCOUNT
    let qname_end = DNS_HEADER_SIZE + "relay".len() + "example".len() + "com".len() + 3 + 1;
    assert_eq!(&query[qname_end..qname_end + 2], &65u16.to_be_bytes()); // HTTPS
    assert_eq!(&query[qname_end + 2..qname_end + 4], &1u16.to_be_bytes()); // IN
    assert_eq!(query.len(), qname_end + 4);
}

#[test]
fn test_https_query_rejects_invalid_names() {
    assert!(crate::https_record::build_https_query("", 1).is_none());
    assert!(crate::https_record::build_https_query("bad..name", 1).is_none());
    assert!(crate::https_record::build_https_query(&"x".repeat(64), 1).is_none());
}

#[test]
fn test_ech_param_extracted_from_https_record() {
    let ech = fixture_ech_config_list();
    let response = https_response("relay.example.com", Some(https_record_rdata(Some(&ech), None)));
    assert_eq!(crate::https_record::extract_ech_config_list(&response), Some(ech));
}

#[test]
fn test_ech_param_absent_returns_none() {
    // HTTPS record exists but only carries an unrelated SvcParam (alpn).
    let rdata = https_record_rdata(None, Some((1, b"h2")));
    let response = https_response("relay.example.com", Some(rdata));
    assert_eq!(crate::https_record::extract_ech_config_list(&response), None);
}

#[test]
fn test_ech_param_empty_answer_returns_none() {
    let response = https_response("relay.example.com", None);
    assert_eq!(crate::https_record::extract_ech_config_list(&response), None);
}

#[test]
fn test_ech_param_non_https_answer_ignored() {
    let mut response = https_response("relay.example.com", None);
    response[6..8].copy_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&[0xc0, 0x0c]); // owner
    response.extend_from_slice(&1u16.to_be_bytes()); // TYPE A, not HTTPS
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&300u32.to_be_bytes());
    response.extend_from_slice(&4u16.to_be_bytes());
    response.extend_from_slice(&[192, 0, 2, 1]);
    assert_eq!(crate::https_record::extract_ech_config_list(&response), None);
}

#[test]
fn test_ech_param_malformed_rdata_returns_none() {
    // RDATA declares a longer ech value than it actually carries.
    let mut rdata = Vec::new();
    rdata.extend_from_slice(&1u16.to_be_bytes());
    rdata.push(0);
    rdata.extend_from_slice(&5u16.to_be_bytes());
    rdata.extend_from_slice(&512u16.to_be_bytes()); // bogus length
    rdata.extend_from_slice(&[0u8; 8]);
    let response = https_response("relay.example.com", Some(rdata));
    assert_eq!(crate::https_record::extract_ech_config_list(&response), None);
}

/// An uncompressed name as in an SVCB target.
fn wire_name(name: &str) -> Vec<u8> {
    let mut wire = Vec::new();
    for label in name.split('.').filter(|label| !label.is_empty()) {
        wire.push(label.len() as u8);
        wire.extend_from_slice(label.as_bytes());
    }
    wire.push(0);
    wire
}

fn service_rdata(priority: u16, target: &str, params: &[(u16, &[u8])]) -> Vec<u8> {
    let mut rdata = priority.to_be_bytes().to_vec();
    rdata.extend(wire_name(target));
    for (key, value) in params {
        rdata.extend_from_slice(&key.to_be_bytes());
        rdata.extend_from_slice(&(value.len() as u16).to_be_bytes());
        rdata.extend_from_slice(value);
    }
    rdata
}

/// A response with these records: owner, type, TTL and data.
fn answer(question: &str, records: &[(&str, u16, u32, Vec<u8>)]) -> Vec<u8> {
    let mut response = https_response(question, None);
    response[6..8].copy_from_slice(&(records.len() as u16).to_be_bytes());
    for (owner, kind, ttl, rdata) in records {
        response.extend(wire_name(owner));
        response.extend_from_slice(&kind.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&ttl.to_be_bytes());
        response.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        response.extend_from_slice(rdata);
    }
    response
}

const HOP: &str = "relay.example.com";

fn read(records: &[(&str, u16, u32, Vec<u8>)]) -> Result<HttpsAnswer, MalformedResponse> {
    read_https_answer(&answer(HOP, records), HOP)
}

fn ech_of(records: &[(&str, u16, u32, Vec<u8>)]) -> Option<Vec<u8>> {
    match read(records) {
        Ok(HttpsAnswer::Service(service)) => service.ech_config_list,
        _ => None,
    }
}

#[test]
fn only_records_of_the_name_and_its_aliases_supply_a_key() {
    let with = |priority, target: &str, ech: &[u8]| service_rdata(priority, target, &[(5, ech)]);
    // A resolver, or somebody in between, adds a record for another name.
    assert_eq!(read(&[("evil.example", 65, 60, with(1, "", b"evil"))]), Ok(HttpsAnswer::None));
    let records =
        [("evil.example", 65, 60, with(1, "", b"evil")), (HOP, 65, 60, with(9, "", b"good"))];
    assert_eq!(ech_of(&records), Some(b"good".to_vec()));
    // Names do not depend on the case.
    assert_eq!(
        ech_of(&[("Relay.EXAMPLE.com", 65, 60, with(1, "", b"good"))]),
        Some(b"good".to_vec())
    );

    // CNAME, then AliasMode, then the service. The shortest time counts.
    let chain = [
        (HOP, 5, 300, wire_name("edge.example.net")),
        ("edge.example.net", 65, 40, with(0, "pool.example.net", b"ignored")),
        ("pool.example.net", 65, 900, with(2, "", b"good")),
    ];
    let Ok(HttpsAnswer::Service(service)) = read(&chain) else { panic!("{:?}", read(&chain)) };
    assert_eq!(service.ech_config_list, Some(b"good".to_vec()));
    assert_eq!((service.ttl, service.priority), (40, 2));
    assert_eq!(service.target.as_deref(), Some("pool.example.net"));

    // The end of the chain is missing: ask there, guess nothing.
    assert_eq!(read(&chain[..2]), Ok(HttpsAnswer::Alias("pool.example.net".into())));
    assert_eq!(read(&[(HOP, 65, 60, with(0, "", b""))]), Ok(HttpsAnswer::None));
    let ring = [(HOP, 5, 60, wire_name("a.example")), ("a.example", 5, 60, wire_name(HOP))];
    assert_eq!(read(&ring), Err(MalformedResponse("alias loop")));
}

#[test]
fn the_preferred_record_that_this_client_understands_wins() {
    let record =
        |priority, params: &[(u16, &[u8])]| (HOP, 65, 60, service_rdata(priority, "", params));
    let records = [
        record(3, &[(1, b"\x02h3"), (5, b"third")]),
        record(1, &[(1, b"\x02h2"), (5, b"no http/3")]),
        // Needs a parameter from the future.
        record(1, &[(0, &[0x12, 0x34]), (5, b"unknown"), (0x1234, b"")]),
        record(2, &[(1, b"\x02h2\x02h3"), (3, &[0x11, 0x51]), (5, b"second")]),
    ];
    let Ok(HttpsAnswer::Service(service)) = read(&records) else { panic!("{:?}", read(&records)) };
    assert_eq!(service.ech_config_list, Some(b"second".to_vec()));
    assert_eq!((service.port, service.http3), (Some(4433), Some(true)));
    // Better any key than a readable server name.
    assert_eq!(ech_of(&records[1..2]), Some(b"no http/3".to_vec()));
    assert_eq!(read(&records[2..3]), Ok(HttpsAnswer::None));
}

#[test]
fn a_response_that_breaks_a_rule_supplies_nothing() {
    let good = (HOP, 65, 60, service_rdata(1, "", &[(5, b"key")]));
    assert_eq!(ech_of(std::slice::from_ref(&good)), Some(b"key".to_vec()));
    let broken: [(&str, Vec<u8>); 12] = [
        ("same parameter twice", service_rdata(1, "", &[(5, b"key"), (5, b"other")])),
        ("descending parameters", service_rdata(1, "", &[(5, b"key"), (3, &[1, 1])])),
        ("half a port", service_rdata(1, "", &[(3, &[1]), (5, b"key")])),
        ("empty key", service_rdata(1, "", &[(5, b"")])),
        ("empty protocol", service_rdata(1, "", &[(1, &[0]), (5, b"key")])),
        ("long protocol", service_rdata(1, "", &[(1, b"\x09h3"), (5, b"key")])),
        ("address of three bytes", service_rdata(1, "", &[(4, &[1, 2, 3]), (5, b"key")])),
        ("missing mandatory", service_rdata(1, "", &[(0, &[0, 3]), (5, b"key")])),
        ("mandatory names itself", service_rdata(1, "", &[(0, &[0, 0]), (5, b"key")])),
        ("value for a flag", service_rdata(1, "", &[(2, b"x"), (5, b"key")])),
        ("trailing bytes", [good.3.clone(), vec![0, 9]].concat()),
        ("compressed target", [vec![0, 1, 0xc0, 0x0c], good.3[3..].to_vec()].concat()),
    ];
    for (name, rdata) in broken {
        // A valid record in front of it does not help.
        let records = [good.clone(), (HOP, 65, 60, rdata)];
        assert_eq!(read(&records), Err(MalformedResponse("record")), "{name}");
    }

    let valid = answer(HOP, &[good]);
    let changed = |change: fn(&mut Vec<u8>)| {
        let mut response = valid.clone();
        change(&mut response);
        read_https_answer(&response, HOP)
    };
    assert_eq!(changed(|r| r[2] &= 0x7f), Err(MalformedResponse("a question, not an answer")));
    assert_eq!(changed(|r| r[2] |= 2), Err(MalformedResponse("truncated")));
    assert_eq!(changed(|r| r[3] |= 2), Err(MalformedResponse("the resolver reports an error")));
    assert_eq!(changed(|r| r[3] |= 3), Ok(HttpsAnswer::None));
    for (at, count) in [(4, 0), (4, 2), (6, 2), (6, 200)] {
        let mut response = valid.clone();
        response[at + 1] = count;
        assert!(read_https_answer(&response, HOP).is_err(), "count {count} at {at}");
    }
    assert!(read_https_answer(&valid, "other.example.com").is_err());
    for length in 0..valid.len() {
        assert!(read_https_answer(&valid[..length], HOP).is_err(), "{length} bytes");
    }
}

/// Sends one query to a plain HTTP server on this host and returns the request head.
async fn doh_request_head(browser: Option<DohBrowser>) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let endpoint = format!("http://{}/dns-query", listener.local_addr().expect("address"));
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("request");
        let mut head = Vec::new();
        while !head.windows(4).any(|end| end == b"\r\n\r\n") {
            let mut byte = [0u8; 1];
            stream.read_exact(&mut byte).await.expect("request head");
            head.push(byte[0]);
        }
        stream.write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n").await.ok();
        String::from_utf8(head).expect("text").to_ascii_lowercase()
    });
    let client = reqwest::Client::builder()
        .default_headers(forwarding::doh_headers(browser))
        .build()
        .expect("client");
    let query = [0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1];
    let _ = resolve_via_doh_with_client(&query, &endpoint, &client).await;
    server.await.expect("server")
}

#[tokio::test]
async fn a_doh_request_names_the_imitated_browser_and_never_this_product() {
    let chromium = doh_request_head(Some(DohBrowser::Chromium)).await;
    for line in
        ["user-agent: chrome\r\n", "accept-language: *\r\n", "accept-encoding: identity\r\n"]
    {
        assert!(chromium.contains(line), "{line} in {chromium}");
    }
    let firefox = doh_request_head(Some(DohBrowser::Firefox)).await;
    assert!(firefox.contains("cache-control: no-store\r\n"), "{firefox}");
    let plain = doh_request_head(None).await;
    for head in [&firefox, &plain] {
        assert!(!head.contains("user-agent"), "{head}");
        assert!(!head.contains("accept-language"), "{head}");
    }
    for head in [&chromium, &firefox, &plain] {
        assert!(!head.contains("quicfuscate"), "{head}");
        assert!(head.contains("accept: application/dns-message\r\n"), "{head}");
    }
}
