//! What pazz decides, kept apart from how it reaches stores, sandboxes and the network: names and
//! metadata, masking, and the broker's wire types. Nothing here touches git, sockets, crypto or
//! the CLI.
mod mask;
mod meta;
mod name;
mod wire;

pub use mask::{Masker, mask_bytes, mask_needles};
pub use meta::{Meta, check_host, check_hosts, date_string, parse_date, split_keywords, today};
pub use name::{Name, check_env, check_name, check_word, clean, env_of};
pub use wire::{Placeholder, Req, Resp};
