//! Adaptive forward error correction for QUIC packets.
//!
//! One code covers every loss rate: a sliding window over GF(2^8). A clean link
//! sends no repairs at all. While packets get lost, each repair covers the last
//! [`ADAPTIVE_WINDOW`] sources and the measured loss sets how often one is sent.
//!
//! [`AdaptiveFec`] decides and codes on the sending side, [`WireFecReceiver`]
//! recovers on the receiving side, and [`wire`] owns the format between them.

mod adaptive;
#[doc(hidden)]
pub mod cadence;
#[doc(hidden)]
pub mod codecs;
#[doc(hidden)]
pub mod config;
mod decoder;
#[cfg(test)]
mod family_tests;
#[doc(hidden)]
pub mod gf_tables;
mod kalman;
mod lazy;
#[doc(hidden)]
pub mod loss;
mod manager;
#[doc(hidden)]
pub mod policy;
#[doc(hidden)]
pub mod receiver;
#[doc(hidden)]
pub mod state;
#[doc(hidden)]
pub mod wire;

#[doc(hidden)]
pub use adaptive::{AdaptiveFec, Coded};
#[doc(hidden)]
pub use cadence::{repair_interval, ADAPTIVE_WINDOW, MAX_REPAIR_INTERVAL};
#[doc(hidden)]
pub use codecs::{Encoder, FecControlPolicy, FecMode, FecPacket, SharedFecBuffer};
#[doc(hidden)]
pub use config::{EngineFecMode, EngineFecSection, FecConfig};
#[doc(hidden)]
pub use decoder::Decoder;
#[doc(hidden)]
pub use loss::LossEstimator;
#[doc(hidden)]
pub use policy::FecRuntimePolicy;
#[doc(hidden)]
pub use receiver::WireFecReceiver;
#[doc(hidden)]
pub use state::{ActiveFecPolicyChange, FecPolicyChange, FecTelemetrySnapshot};
