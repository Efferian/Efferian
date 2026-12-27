use efferian_protocol::{
    EditionBase, EditionId, HubMode, InvokeRequest, PrincipalId, ProfileId, ProfileTarget,
    Publication, RequestKey,
};
use rusqlite::OptionalExtension;

use super::{WriteTx, id};

#[derive(Debug, thiserror::Error)]
pub(crate) enum PlanValidationError {
    #[error("invalid publication plan")]
    InvalidShape,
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

impl WriteTx<'_> {
    /// A disabled profile still owns its name and its last edition, even if the
    /// archived body is gone. A deleted profile cannot release its name.
    #[allow(
        dead_code,
        reason = "publication admission check before the publish route opens"
    )]
    pub(crate) fn validate_publication_plan(
        &self,
        plan: &Publication,
    ) -> Result<(), PlanValidationError> {
        use PlanValidationError as Error;

        plan.validate_shape().map_err(|_| Error::InvalidShape)?;
        if self.hub_mode != HubMode::Live {
            return Err(Error::AdmissionClosed);
        }
        if self.hub_id != plan.hub_id {
            return Err(Error::HubIdentityMismatch);
        }
        if self.history_id != plan.history_id {
            return Err(Error::HistoryChanged);
        }
        let revision: u64 = self
            .conn()
            .prepare_cached("SELECT access_revision FROM hub_meta WHERE id = 1")?
            .query_row([], |row| row.get(0))?;
        if plan.access_revision != revision {
            return Err(Error::AccessRevisionConflict);
        }
        let profile = self
            .conn()
            .prepare_cached(
                "SELECT profile_id, last_edition_id, deleted_at_ms IS NOT NULL
                 FROM profiles WHERE slug = ?1",
            )?
            .query_row([&plan.slug], |row| {
                Ok((
                    id::<ProfileId>(row, 0)?,
                    id::<EditionId>(row, 1)?,
                    row.get::<_, bool>(2)?,
                ))
            })
            .optional()?;
        match (plan.profile, plan.base, profile) {
            (ProfileTarget::CreateIfAbsent {}, EditionBase::Absent {}, None) => Ok(()),
            (
                ProfileTarget::Existing { profile_id },
                EditionBase::Edition { edition_id },
                Some((actual_profile, last_edition, false)),
            ) if profile_id == actual_profile && edition_id == last_edition => Ok(()),
            _ => Err(Error::BaseEditionConflict),
        }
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
