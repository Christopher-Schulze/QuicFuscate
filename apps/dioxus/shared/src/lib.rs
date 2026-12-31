//! Controls and content that the admin and the desktop interface have in common.
mod about;
pub mod browser;
mod button;
mod dialog;
mod fatal;
pub mod format;
mod icon;
mod select;
mod switch;
mod toast;

pub use about::AboutContent;
pub use button::{start_ripple, Button, ButtonKind, Ripple, RippleColor};
pub use dialog::{ConfirmDialog, Dialog, DialogArea, DialogTitle, ACTION_DELAY};
pub use fatal::{watch_errors, ErrorBoundary, Reporting};
pub use icon::{Icon, IconShape};
pub use select::{Select, SelectLayer};
pub use switch::Switch;
pub use toast::{notify, Toasts, Tone};
