//! Compatibility projection for the transport UDP workspace leaf.
//!
//! The low-level GSO/GRO and sendmmsg implementation is owned by `qf-transport-udp`. This adapter
//! keeps the `optimize::udp` paths used by the root transport.

#[cfg(target_os = "linux")]
pub(crate) fn send_batch_connected(
    fd: std::os::fd::RawFd,
    payloads: &[&[u8]],
) -> std::io::Result<usize> {
    qf_transport_udp::send_batch_connected(fd, payloads)
}
