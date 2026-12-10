//! Cœur de git-acl (`gitacl-core`) : types et interfaces des modules, mémoire des règles par
//! dépôt ([`AclStore`]), validation du chemin de dépôt ([`RepoPath`]), entretien des paquets de
//! josh ([`maintenance::PackMaintenance`]), lancement isolé de `git` ([`gitcmd`]) et valeurs
//! secrètes ([`secret::Secret`]).
//!
//! Ne dépend d'aucun module, ni d'`axum`, ni de `jsonwebtoken` (plan §2.1).

pub mod acl_store;
pub mod fsutil;
pub mod gitcmd;
pub mod maintenance;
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
