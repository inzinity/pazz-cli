//! What pazz decides, kept apart from how it reaches stores, sandboxes and the network: names and
//! metadata, the store seam and its guard, who is calling and what each caller may do,
//! environments, what a session is served, approvals, the checks of every write, sandbox grants,
//! masking, and the broker's wire types.
//! Nothing here touches git, sockets, crypto or the CLI.
pub mod agent;
pub mod approval;
pub mod envs;
pub mod grants;
mod mask;
mod meta;
mod name;
pub mod policy;
pub mod session;
mod store;
mod wire;
pub mod write;

pub use mask::{Masker, mask_bytes, mask_needles};
pub use meta::{Meta, check_host, check_hosts, check_meta, date_string, parse_date, split_keywords, today};
pub use name::{Name, check_env, check_name, check_word, clean, dialog_text, env_name, env_of, random_value, select};
pub use policy::Caller;
pub use store::{Cache, Caps, Guarded, Store};
pub use wire::{Code, Coded, Placeholder, Req, Resp, VERSION};
