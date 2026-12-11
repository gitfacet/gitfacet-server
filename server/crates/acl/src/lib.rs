//! git-acl access rules: `.permissions` / `.org/` parsing, role resolution,
//! and compilation into a Josh filter. Pure, no I/O: the gateway supplies the files.

mod compile;
mod directory;
mod model;
mod parse;
mod periods;
pub mod push_policy;
mod resolve;

pub use compile::{check as check_filter_path, CompileError, ACL_FILTER, ALL};
pub use directory::{Claimed, DirectoryError, Person};
pub use model::{Acl, HistoryOnGrant, PermFile, PushMode, Role, Scope, UserEntry, ALL_GROUP};
pub use parse::{
    is_valid_name, parse_permissions, permissions_dir, AclErrors, USERS_PATH, USERS_VERSION,
};
pub use periods::{Move, PeriodError, RightsHistory, RightsState, View, MAX_FILTER_LEN};
pub use resolve::{base_name, parent_dir};
