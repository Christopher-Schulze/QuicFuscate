//! Forward error correction. `qf_fec` holds the implementation.

pub use qf_fec::{
    ActiveFecPolicyChange, AdaptiveFec, Decoder, Encoder, EngineFecMode, EngineFecSection,
    FecConfig, FecControlPolicy, FecMode, FecPacket, FecPolicyChange, FecTelemetrySnapshot,
};

/// Format of the coded symbols and the receiver that reads them.
pub mod wire {
    pub use qf_fec::wire::*;
    pub use qf_fec::{WireDelivery, WireFecReceiver};
}
