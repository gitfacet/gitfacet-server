//! git-acl core (`gitacl-core`): module types and interfaces, per-repository rule cache
//! ([`AclStore`]), repository path validation ([`RepoPath`]), josh pack maintenance
//! ([`maintenance::PackMaintenance`]), isolated `git` invocation ([`gitcmd`]), and secret
//! values ([`secret::Secret`]).
//!
//! Depends on no module, neither `axum` nor `jsonwebtoken` (plan §2.1).

pub mod acl_store;
pub mod fsutil;
pub mod gitcmd;
pub mod maintenance;
pub mod observe;
pub mod secret;
pub mod traits;
pub mod types;

pub use acl_store::source_error;
pub use acl_store::{
    is_commit_id, pair_renames, AclStore, Bounded, CommitRenames, Limits, RightsLogEntry,
    RulesError, ViewError,
};
pub use fsutil::{private_dir, valid_branch};
pub use maintenance::{
    Busy, ExclusiveGuard, MaintenanceConfig, OpGuard, PackMaintenance, RepackReport,
};
pub use secret::{loggable, mask_credentials, Secret};
pub use traits::{IdentityProvider, JoshRuntime, PolicyStore, TenantResolver, UpstreamBackend};
pub use types::{
    is_external_subject, is_person_id, parse_git_path, valid_tenant_id, AuthenticatedIdentity,
    JoshError, JoshLease, JoshOp, ProtectedResourceMetadata, RepoKey, RepoPath, RepoSession,
    RequestTarget, Resolution, TenantContext, TenantError, UpstreamAccess, UpstreamDenied, Verdict,
    JOSH_HARDENED, JOSH_UNKNOWN, JOSH_UNSAFE,
};
