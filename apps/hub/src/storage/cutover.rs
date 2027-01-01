use efferian_protocol::{
    EditionId, HistoryId, HubId, HubMode, InvokeRequest, PrincipalId, ProfileExpected, ProfileId,
    ProfilePlanRequest, Publication, RequestKey, ToolValidationError,
};
use rusqlite::{Connection, OptionalExtension};
use std::num::NonZeroU64;

use super::{WriteTx, id, opt_id};

#[derive(Debug, thiserror::Error)]
pub(crate) enum PlanValidationError {
    #[error("invalid publication plan")]
    InvalidShape(#[from] ToolValidationError),
    #[error("admission is closed")]
    AdmissionClosed,
    #[error("the plan is for another Hub")]
    HubIdentityMismatch,
    #[error("the plan is for another history")]
    HistoryChanged,
    #[error("access has changed since planning")]
    AccessRevisionConflict,
    #[error("the profile identity or base edition has changed")]
    BaseEditionConflict,
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum SubmissionValidationError {
    #[error("admission is closed")]
    AdmissionClosed,
    #[error("the submission is for another Hub")]
    HubIdentityMismatch,
    #[error("the submission is for another history")]
    HistoryChanged,
    #[error("the authenticated caller does not match the submission")]
    CallerMismatch,
}

/// Retained identity, including after the last archived body is collected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProfileHead {
    pub profile_id: ProfileId,
    pub last_edition_id: EditionId,
    pub previous_edition_id: Option<EditionId>,
    pub last_version: NonZeroU64,
    pub disabled_at_ms: Option<i64>,
    pub deleted: bool,
}

impl ProfileHead {
    pub fn read(conn: &Connection, slug: &str) -> rusqlite::Result<Option<Self>> {
        conn.prepare_cached(
            "SELECT profile_id, active_edition_id, last_edition_id, previous_edition_id,
                    last_version, disabled_at_ms, deleted_at_ms IS NOT NULL
             FROM profiles WHERE slug = ?1",
        )?
        .query_row([slug], |row| {
            let active_edition_id: Option<EditionId> = opt_id(row, 1)?;
            let last_edition_id: EditionId = id(row, 2)?;
            let previous_edition_id: Option<EditionId> = opt_id(row, 3)?;
            let last_version = NonZeroU64::new(row.get(4)?)
                .ok_or(rusqlite::Error::IntegralValueOutOfRange(4, 0))?;
            let disabled_at_ms: Option<i64> = row.get(5)?;
            let deleted: bool = row.get(6)?;
            if (deleted && disabled_at_ms.is_none())
                || active_edition_id != disabled_at_ms.is_none().then_some(last_edition_id)
            {
                return Err(rusqlite::Error::InvalidColumnType(
                    1,
                    "active_edition_id".into(),
                    rusqlite::types::Type::Text,
                ));
            }
            let previous_valid = match previous_edition_id {
                None => last_version == NonZeroU64::MIN,
                Some(prev) => last_version > NonZeroU64::MIN && prev != last_edition_id,
            };
            if !previous_valid {
                return Err(rusqlite::Error::InvalidColumnType(
                    3,
                    "previous_edition_id".into(),
                    rusqlite::types::Type::Text,
                ));
            }
            Ok(Self {
                profile_id: id(row, 0)?,
                last_edition_id,
                previous_edition_id,
                last_version,
                disabled_at_ms,
                deleted,
            })
        })
        .optional()
    }

    pub fn active(self) -> Option<EditionId> {
        self.disabled_at_ms
            .is_none()
            .then_some(self.last_edition_id)
    }
}

/// A plan can outlive its base only when it describes the active edition.
/// The caller proves equality by comparing all normalized fields on the
/// snapshot with this exact head. Edition IDs can never be reactivated.
#[derive(Clone, Copy)]
pub(crate) struct PublicationGuard {
    hub_id: HubId,
    history_id: HistoryId,
    access_revision: u64,
    expected: ProfileExpected,
}

impl PublicationGuard {
    pub const fn new(
        hub_id: HubId,
        history_id: HistoryId,
        access_revision: u64,
        expected: ProfileExpected,
    ) -> Self {
        Self {
            hub_id,
            history_id,
            access_revision,
            expected,
        }
    }

    pub fn normalize(plan: &mut Publication) -> Result<Self, PlanValidationError> {
        plan.normalize()?;
        Ok(Self::new(
            plan.hub_id,
            plan.history_id,
            plan.access_revision,
            plan.expected,
        ))
    }

    pub fn into_publication(self, slug: String, request: ProfilePlanRequest) -> Publication {
        Publication {
            hub_id: self.hub_id,
            history_id: self.history_id,
            access_revision: self.access_revision,
            slug,
            expected: self.expected,
            discovery_mode: request.discovery_mode,
            ordered_bindings: request.ordered_bindings,
            dependencies: request.dependencies,
        }
    }

    pub const fn access_revision(&self) -> u64 {
        self.access_revision
    }

    pub const fn expected(&self) -> ProfileExpected {
        self.expected
    }

    pub fn check_installation(
        &self,
        hub_id: HubId,
        history_id: HistoryId,
        mode: HubMode,
        revision: u64,
    ) -> Result<(), PlanValidationError> {
        use PlanValidationError as Error;

        if mode != HubMode::Live {
            return Err(Error::AdmissionClosed);
        }
        if self.hub_id != hub_id {
            return Err(Error::HubIdentityMismatch);
        }
        if self.history_id != history_id {
            return Err(Error::HistoryChanged);
        }
        if self.access_revision != revision {
            return Err(Error::AccessRevisionConflict);
        }
        Ok(())
    }

    pub fn check_base(
        &self,
        head: Option<ProfileHead>,
        unchanged: bool,
    ) -> Result<(), PlanValidationError> {
        let valid = match (self.expected, head) {
            (ProfileExpected::Absent, None) => !unchanged,
            (ProfileExpected::Absent, Some(row)) => {
                unchanged
                    && !row.deleted
                    && row.active().is_some()
                    && row.last_version == NonZeroU64::MIN
            }
            (
                ProfileExpected::Existing {
                    profile_id,
                    edition_id,
                },
                Some(row),
            ) => {
                !row.deleted
                    && row.profile_id == profile_id
                    && if unchanged {
                        row.active().is_some()
                            && (row.last_edition_id == edition_id
                                || row.previous_edition_id == Some(edition_id))
                    } else {
                        row.last_edition_id == edition_id
                    }
            }
            _ => false,
        };
        valid
            .then_some(())
            .ok_or(PlanValidationError::BaseEditionConflict)
    }
}

impl WriteTx<'_> {
    pub(crate) fn publication_head(
        &self,
        guard: &PublicationGuard,
        slug: &str,
    ) -> Result<Option<ProfileHead>, PlanValidationError> {
        guard.check_installation(
            self.hub_id,
            self.history_id,
            self.hub_mode,
            super::access_revision(self.conn())?,
        )?;
        Ok(ProfileHead::read(self.conn(), slug)?)
    }

    pub(crate) fn validate_submission(
        &self,
        caller: PrincipalId,
        invoke: &InvokeRequest,
    ) -> Result<RequestKey, SubmissionValidationError> {
        if self.hub_mode != HubMode::Live {
            return Err(SubmissionValidationError::AdmissionClosed);
        }
        if self.hub_id != invoke.hub_id {
            return Err(SubmissionValidationError::HubIdentityMismatch);
        }
        let key = invoke.request_key();
        self.validate_request_key(caller, key)?;
        Ok(key)
    }

    pub(super) fn validate_request_key(
        &self,
        caller: PrincipalId,
        key: RequestKey,
    ) -> Result<(), SubmissionValidationError> {
        use SubmissionValidationError as Error;

        if self.hub_mode != HubMode::Live {
            return Err(Error::AdmissionClosed);
        }
        if self.history_id != key.origin_history_id {
            return Err(Error::HistoryChanged);
        }
        if caller != key.caller_principal_id {
            return Err(Error::CallerMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
