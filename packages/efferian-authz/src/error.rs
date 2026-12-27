use efferian_protocol::error_codes as code;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AuthzError {
    #[error("the caller token is invalid or inactive")]
    Unauthenticated,
    #[error("the caller is disabled")]
    PrincipalDisabled,
    #[error("the caller's owner is disabled")]
    OwnerDisabled,
    #[error("the caller's manager is disabled")]
    ManagedByDisabled,
    #[error("the authorization snapshot is incomplete or inconsistent")]
    InvalidAuthContext,
    #[error("this operation requires a human administrator")]
    AdminHumanRequired,
    #[error("this operation requires an unrestricted token")]
    UnrestrictedTokenRequired,
    #[error("the requested token exceeds its authority for {0}")]
    TokenAmplification(&'static str),
    #[error("invalid or excessive time to live")]
    InvalidTtl,
    #[error("nonempty token limits are unsupported")]
    InvalidTokenLimits,
    #[error("node tag {tag} is outside the enrollment allowlist")]
    NodeTagNotAllowed { tag: String },
    #[error("the selected target is outside the caller's scope")]
    ScopeNarrowedOut,
    #[error("the caller lacks the required capability")]
    InsufficientCapability,
    #[error("operation forbidden")]
    Forbidden,
}

impl AuthzError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Unauthenticated => code::UNAUTHENTICATED,
            Self::PrincipalDisabled => code::PRINCIPAL_DISABLED,
            Self::OwnerDisabled => code::OWNER_DISABLED,
            Self::ManagedByDisabled => code::MANAGED_BY_DISABLED,
            Self::AdminHumanRequired => code::ADMIN_HUMAN_REQUIRED,
            Self::UnrestrictedTokenRequired => code::TOKEN_NARROWED,
            Self::TokenAmplification(_) => code::TOKEN_AMPLIFICATION,
            Self::InvalidTtl | Self::InvalidTokenLimits => code::INVALID_INPUT,
            Self::NodeTagNotAllowed { .. } => code::NODE_TAG_NOT_ALLOWED,
            Self::InvalidAuthContext
            | Self::ScopeNarrowedOut
            | Self::InsufficientCapability
            | Self::Forbidden => code::FORBIDDEN,
        }
    }

    pub const fn status_code(&self) -> u16 {
        match self {
            Self::Unauthenticated => 401,
            Self::InvalidTtl | Self::InvalidTokenLimits => 400,
            _ => 403,
        }
    }
}
