//! Règles d'accès git-acl : parsing des `.permissions` / `.org/`, résolution des rôles
//! et compilation en filtre Josh. Pur, sans I/O : la passerelle fournit les fichiers.

mod compile;
mod model;
mod parse;
mod periods;
pub mod push_policy;
mod resolve;

pub use compile::{check as check_filter_path, CompileError, ACL_FILTER, ALL};
pub use model::{Acl, HistoryOnGrant, PermFile, PushMode, Role, Scope, ALL_GROUP};
pub use parse::{is_valid_name, parse_permissions, permissions_dir, AclErrors};
pub use periods::{Move, PeriodError, RightsHistory, RightsState, View, MAX_FILTER_LEN};
pub use resolve::{base_name, parent_dir};
