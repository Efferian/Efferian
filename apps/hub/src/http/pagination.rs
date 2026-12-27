use std::collections::BTreeMap;

use efferian_authz::AuthContext;
use efferian_protocol::{
    HistoryId, HubId, MAX_CURSOR_BYTES, NodeId, PageCursor, PrincipalId, TokenId,
    error_codes as code, page_scope_digest,
};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use utoipa::{
    ToSchema,
    openapi::{
        Ref, RefOr,
        schema::{ArrayBuilder, ObjectBuilder, Schema, SchemaType, Type},
    },
};

use super::{ApiError, ApiResult};
use crate::storage::StorageHandle;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PageQuery {
    pub limit: Option<u16>,
    pub cursor: Option<String>,
}

impl PageQuery {
    pub fn checked_limit(&self) -> ApiResult<usize> {
        checked_page_limit(self.limit)
    }
}

pub(crate) fn checked_page_limit(limit: Option<u16>) -> ApiResult<usize> {
    let limit = limit.unwrap_or(50);
    if !(1..=200).contains(&limit) {
        return Err(ApiError::bad_input());
    }
    Ok(usize::from(limit))
}

pub(crate) fn cursor_schema() -> ObjectBuilder {
    ObjectBuilder::new()
        .schema_type(Type::String)
        .pattern(Some("^cur2_[A-Za-z0-9_-]{1,507}$"))
        .max_length(Some(MAX_CURSOR_BYTES))
}

#[derive(Serialize)]
pub(crate) struct Page<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

impl<T: ToSchema> utoipa::__dev::ComposeSchema for Page<T> {
    fn compose(_new_generics: Vec<RefOr<Schema>>) -> RefOr<Schema> {
        ObjectBuilder::new()
            .property(
                "items",
                ArrayBuilder::new().items(Ref::from_schema_name(T::name())),
            )
            .required("items")
            .property(
                "next_cursor",
                cursor_schema().schema_type(SchemaType::from_iter([Type::String, Type::Null])),
            )
            .required("next_cursor")
            .into()
    }
}

impl<T: ToSchema> ToSchema for Page<T> {
    fn name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("Page")
    }

    fn schemas(schemas: &mut Vec<(String, RefOr<Schema>)>) {
        schemas.push((T::name().into_owned(), T::schema()));
        T::schemas(schemas);
    }
}

enum List {
    Principals,
    Tokens(Option<PrincipalId>),
    Nodes,
}

/// The route and its filters are fixed before entering the reader. The subject
/// is always taken from the refreshed caller in the actual page snapshot.
pub(crate) struct PageScope {
    hub_id: HubId,
    history_id: HistoryId,
    list: List,
}

impl PageScope {
    fn new(storage: &StorageHandle, list: List) -> Self {
        Self {
            hub_id: *storage.hub_id(),
            history_id: *storage.history_id(),
            list,
        }
    }

    pub fn principals(storage: &StorageHandle) -> Self {
        Self::new(storage, List::Principals)
    }

    pub fn tokens(storage: &StorageHandle, principal_id: Option<PrincipalId>) -> Self {
        Self::new(storage, List::Tokens(principal_id))
    }

    pub fn nodes(storage: &StorageHandle) -> Self {
        Self::new(storage, List::Nodes)
    }

    pub fn validate(self, ctx: &AuthContext, raw: Option<&str>) -> ApiResult<PagePosition> {
        let subject = ctx.caller.principal_id;
        let mut filters = BTreeMap::new();
        let principal;
        let route = match self.list {
            List::Principals => "principals",
            List::Nodes => "nodes",
            List::Tokens(filter) => {
                if let Some(id) = filter {
                    principal = id.to_string();
                    filters.insert("principal_id", principal.as_str());
                }
                "tokens"
            }
        };
        let scope_digest = page_scope_digest(route, &filters).map_err(|_| ApiError::internal())?;
        let after_id = if let Some(raw) = raw {
            let cursor = PageCursor::parse(raw).map_err(|_| ApiError::bad_input())?;
            let id = cursor
                .validate_scope(self.hub_id, self.history_id, subject, &scope_digest)
                .map_err(|_| ApiError::new(StatusCode::GONE, code::RESYNC_REQUIRED))?;
            // Check the route first so a cross-list cursor consistently requests a resync.
            match self.list {
                List::Principals => PrincipalId::parse(id).map(|_| ()),
                List::Tokens(_) => TokenId::parse(id).map(|_| ()),
                List::Nodes => NodeId::parse(id).map(|_| ()),
            }
            .map_err(|_| ApiError::bad_input())?;
            cursor.after_id
        } else {
            String::new()
        };
        Ok(PagePosition {
            hub_id: self.hub_id,
            history_id: self.history_id,
            subject,
            scope_digest,
            after_id,
        })
    }
}

pub(crate) struct PagePosition {
    hub_id: HubId,
    history_id: HistoryId,
    subject: PrincipalId,
    scope_digest: String,
    after_id: String,
}

impl PagePosition {
    pub fn after_id(&self) -> &str {
        &self.after_id
    }

    pub fn finish<T, Id: ToString>(
        self,
        mut items: Vec<T>,
        limit: usize,
        id: impl FnOnce(&T) -> Id,
    ) -> ApiResult<Page<T>> {
        let next_cursor = if items.len() > limit {
            items.truncate(limit);
            let last = items.last().ok_or_else(ApiError::internal)?;
            let cursor = PageCursor {
                hub_id: self.hub_id,
                history_id: self.history_id,
                subject: self.subject,
                scope_digest: self.scope_digest,
                after_id: id(last).to_string(),
            };
            Some(cursor.encode().map_err(|_| ApiError::internal())?)
        } else {
            None
        };
        Ok(Page { items, next_cursor })
    }
}
