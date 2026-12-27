use efferian_protocol::{ExchangeEnrollment, NodeId, PrincipalId, TokenId, validate_resource_name};
use reqwest::Method;

use super::{CREATED, NO_CONTENT, OK, UPSERT};
use crate::{
    ClientError, EnrollmentExchanged, EnrollmentIssued, EnrollmentToken, HubClient, MintEnrollment,
    MintReenrollment, MintToken, MintedToken, NodeSummary, OwnIdentity, Page, PageQuery, Principal,
    PrincipalPut, PrincipalPutResponse, SubjectPageQuery, TokenMetadata, transport::Auth,
};

impl HubClient {
    /// Get the caller's identity, token scope, and visible caller-bound upstreams.
    pub async fn me(&self) -> Result<OwnIdentity, ClientError> {
        let request = self.request(Method::GET, &["me"], Auth::Api).await?;
        self.json(request, OK).await
    }

    /// List nodes visible to the authenticated principal.
    pub async fn list_nodes(&self, query: &PageQuery) -> Result<Page<NodeSummary>, ClientError> {
        let request = self
            .request(Method::GET, &["nodes"], Auth::Api)
            .await?
            .query(query);
        self.json(request, OK).await
    }

    pub async fn get_node(&self, id: NodeId) -> Result<NodeSummary, ClientError> {
        let request = self
            .request(Method::GET, &["nodes", &id.to_string()], Auth::Api)
            .await?;
        self.json(request, OK).await
    }

    pub async fn revoke_node(&self, id: NodeId) -> Result<(), ClientError> {
        let request = self
            .request(
                Method::POST,
                &["nodes", &id.to_string(), "revoke"],
                Auth::Api,
            )
            .await?;
        self.empty(request, NO_CONTENT).await
    }

    pub async fn delete_node(&self, id: NodeId) -> Result<(), ClientError> {
        let request = self
            .request(Method::DELETE, &["nodes", &id.to_string()], Auth::Api)
            .await?;
        self.empty(request, NO_CONTENT).await
    }

    /// Issue a ticket to enroll a new node.
    pub async fn mint_enrollment(
        &self,
        body: &MintEnrollment,
    ) -> Result<EnrollmentIssued, ClientError> {
        let request = self
            .request(Method::POST, &["enrollment", "tokens"], Auth::Api)
            .await?
            .json(body);
        let enrollment: EnrollmentIssued = self.json(request, CREATED).await?;
        self.check_identity(enrollment.hub_id, enrollment.history_id)?;
        Ok(enrollment)
    }

    /// Issue a ticket to replace the credential of an existing node.
    pub async fn mint_reenrollment(
        &self,
        id: NodeId,
        body: &MintReenrollment,
    ) -> Result<EnrollmentIssued, ClientError> {
        let request = self
            .request(
                Method::POST,
                &["nodes", &id.to_string(), "reenroll-tokens"],
                Auth::Api,
            )
            .await?
            .json(body);
        let enrollment: EnrollmentIssued = self.json(request, CREATED).await?;
        self.check_identity(enrollment.hub_id, enrollment.history_id)?;
        Ok(enrollment)
    }

    /// Consume a one-time enrollment ticket and return a node credential.
    pub async fn exchange_enrollment(
        &self,
        ticket: &EnrollmentToken,
        intent: &ExchangeEnrollment,
    ) -> Result<EnrollmentExchanged, ClientError> {
        let request = self
            .request(
                Method::POST,
                &["enrollment", "exchange"],
                Auth::Enrollment(ticket),
            )
            .await?
            .json(intent);
        let exchanged: EnrollmentExchanged = self.json(request, OK).await?;
        self.check_identity(exchanged.hub_id, exchanged.history_id)?;
        if let ExchangeEnrollment::Rotate { expected_node_id } = intent
            && exchanged.node_id != *expected_node_id
        {
            return Err(ClientError::EnrollmentTargetMismatch);
        }
        Ok(exchanged)
    }

    pub async fn list_principals(&self, query: &PageQuery) -> Result<Page<Principal>, ClientError> {
        let request = self
            .request(Method::GET, &["principals"], Auth::Api)
            .await?
            .query(query);
        self.json(request, OK).await
    }

    /// Look up a principal by name.
    pub async fn get_principal(&self, name: &str) -> Result<Principal, ClientError> {
        validate_resource_name(name).map_err(|_| ClientError::InvalidPathSegment)?;
        let request = self
            .request(Method::GET, &["principals", name], Auth::Api)
            .await?;
        self.json(request, OK).await
    }

    /// Upsert a principal by name.
    pub async fn put_principal(
        &self,
        name: &str,
        body: &PrincipalPut,
    ) -> Result<PrincipalPutResponse, ClientError> {
        validate_resource_name(name).map_err(|_| ClientError::InvalidPathSegment)?;
        let request = self
            .request(Method::PUT, &["principals", name], Auth::Api)
            .await?
            .json(body);
        self.json(request, UPSERT).await
    }

    pub async fn disable_principal(&self, id: PrincipalId) -> Result<(), ClientError> {
        let request = self
            .request(
                Method::POST,
                &["principals", &id.to_string(), "disable"],
                Auth::Api,
            )
            .await?;
        self.empty(request, NO_CONTENT).await
    }

    pub async fn enable_principal(&self, id: PrincipalId) -> Result<(), ClientError> {
        let request = self
            .request(
                Method::POST,
                &["principals", &id.to_string(), "enable"],
                Auth::Api,
            )
            .await?;
        self.empty(request, NO_CONTENT).await
    }

    /// Remove a principal by ID.
    pub async fn delete_principal(&self, id: PrincipalId) -> Result<(), ClientError> {
        let request = self
            .request(Method::DELETE, &["principals", &id.to_string()], Auth::Api)
            .await?;
        self.empty(request, NO_CONTENT).await
    }

    pub async fn list_tokens(
        &self,
        query: &SubjectPageQuery,
    ) -> Result<Page<TokenMetadata>, ClientError> {
        let request = self
            .request(Method::GET, &["tokens"], Auth::Api)
            .await?
            .query(query);
        self.json(request, OK).await
    }

    pub async fn mint_token(&self, body: &MintToken) -> Result<MintedToken, ClientError> {
        let request = self
            .request(Method::POST, &["tokens"], Auth::Api)
            .await?
            .json(body);
        self.json(request, CREATED).await
    }

    pub async fn revoke_token(&self, id: TokenId) -> Result<(), ClientError> {
        let request = self
            .request(
                Method::POST,
                &["tokens", &id.to_string(), "revoke"],
                Auth::Api,
            )
            .await?;
        self.empty(request, NO_CONTENT).await
    }
}
