use std::io::{self, Write};

use clap::{ArgAction, Args, Subcommand};
use efferian_client::{
    Cancellation, ClientError, ExecutionQuery, ExecutionReadQuery, HubClient, Invocation,
    ProfileInvokeRequest, ProfileToolQuery, ResultAccess, ToolTestRequest,
};
use efferian_protocol::{
    EventEnvelope, EventKind, EventStreamFrame, ExecutionId, ExecutionState, MAX_WAIT_MS, NodeId,
    PrincipalId, ProfileId, RequestId, ToolId, error_codes,
};
use serde::{Deserialize, Serialize, de::value::StrDeserializer};
use serde_json::{Map, Value};

use crate::{
    CliError, Result, Runtime,
    support::{Output, Pagination, mutation_outcome_unknown},
};

const CATCH_UP_LIMIT: u32 = 500;

#[derive(Args)]
pub(crate) struct ToolsArgs {
    /// Published profile slug (defaults to the context's profile).
    #[arg(long, global = true)]
    profile: Option<String>,
    /// Search visible names and descriptions.
    #[arg(long)]
    search: Option<String>,
    #[command(flatten)]
    pagination: Pagination,
    #[command(subcommand)]
    command: Option<PublishedToolCommand>,
}

#[derive(Subcommand)]
enum PublishedToolCommand {
    /// Inspect the schema and available targets for a published tool.
    Get { public_name: String },
}

pub(crate) async fn tools(runtime: &Runtime, args: ToolsArgs) -> Result<()> {
    let profile = runtime.profile(args.profile.as_deref())?;
    match args.command {
        Some(PublishedToolCommand::Get { public_name }) => {
            if args.search.is_some()
                || args.pagination.limit.is_some()
                || args.pagination.cursor.is_some()
                || args.pagination.all
            {
                return Err(CliError::message(
                    "search and pagination options apply to the published tools list",
                ));
            }
            let tool = runtime
                .client
                .get_profile_tool(profile, &public_name)
                .await?;
            runtime.output.print(&tool)
        }
        None => {
            let result = args
                .pagination
                .collect(async |page| {
                    let query = ProfileToolQuery {
                        q: args.search.clone(),
                        page,
                    };
                    runtime.client.list_profile_tools(profile, &query).await
                })
                .await?;
            runtime.output.print(&result)
        }
    }
}

#[derive(Args)]
pub(crate) struct CallArgs {
    public_name: String,
    /// Published profile slug (defaults to the context's profile).
    #[arg(long)]
    profile: Option<String>,
    #[command(flatten)]
    invoke: InvokeArgs,
}

#[derive(Args)]
pub(crate) struct ToolTestArgs {
    slug: String,
    /// Tool revision (defaults to the current version).
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    version: Option<u64>,
    #[command(flatten)]
    invoke: InvokeArgs,
}

#[derive(Args)]
struct InvokeArgs {
    /// Node name or ID, resolved by the Hub.
    #[arg(long)]
    target: Option<String>,
    /// String argument as KEY=VALUE (repeatable).
    #[arg(long = "arg", value_name = "KEY=VALUE", conflicts_with = "json")]
    args: Vec<String>,
    /// Arguments as a JSON object.
    #[arg(long, value_name = "OBJECT")]
    json: Option<String>,
    /// Wait up to this many milliseconds for completion.
    #[arg(long, value_parser = clap::value_parser!(u32).range(0..=i64::from(MAX_WAIT_MS)))]
    wait_ms: Option<u32>,
    /// Return as soon as the Hub accepts the execution.
    #[arg(long = "async", conflicts_with = "wait_ms")]
    asynchronous: bool,
    /// Supply a UUIDv7 to replay or correlate a previous invocation.
    #[arg(long, value_name = "UUIDv7")]
    request_id: Option<RequestId>,
}

impl InvokeArgs {
    fn into_request(self) -> Result<(RequestId, ToolTestRequest)> {
        let arguments = if let Some(json) = self.json {
            serde_json::from_str(&json)
                .map_err(|_| CliError::message("--json must contain one JSON object"))?
        } else {
            let mut arguments = Map::new();
            for entry in self.args {
                let (key, value) = entry
                    .split_once('=')
                    .filter(|(key, _)| !key.is_empty())
                    .ok_or_else(|| CliError::message("--arg requires a nonempty KEY=VALUE"))?;
                if arguments
                    .insert(key.to_owned(), Value::String(value.to_owned()))
                    .is_some()
                {
                    return Err(CliError::message("--arg contains a duplicate key"));
                }
            }
            arguments
        };
        let request_id = self.request_id.unwrap_or_else(RequestId::new);
        Ok((
            request_id,
            ToolTestRequest {
                arguments: Some(arguments),
                target: self.target,
                request_id: Some(request_id),
                wait_ms: if self.asynchronous {
                    Some(0)
                } else {
                    self.wait_ms
                },
            },
        ))
    }
}

pub(crate) async fn call(runtime: &Runtime, args: CallArgs) -> Result<()> {
    let profile = runtime.profile(args.profile.as_deref())?;
    let (request_id, input) = args.invoke.into_request()?;
    let request = ProfileInvokeRequest {
        public_name: args.public_name,
        arguments: input.arguments,
        target: input.target,
        request_id: input.request_id,
        wait_ms: input.wait_ms,
    };
    show_invocation(
        runtime,
        runtime.client.invoke_profile(profile, &request).await,
        request_id,
    )
}

pub(crate) async fn tool_test(runtime: &Runtime, args: ToolTestArgs) -> Result<()> {
    let (request_id, request) = args.invoke.into_request()?;
    show_invocation(
        runtime,
        runtime
            .client
            .test_tool(&args.slug, args.version, &request)
            .await,
        request_id,
    )
}

fn show_invocation(
    runtime: &Runtime,
    result: std::result::Result<Invocation, ClientError>,
    request_id: RequestId,
) -> Result<()> {
    let execution = result.map_err(|error| {
        let node_offline = matches!(
            &error,
            ClientError::Problem { status, problem }
                if status.as_u16() == 503
                    && problem.status == 503
                    && problem.code == error_codes::NODE_OFFLINE
                    && problem.retryable
                    && problem.problem_type.strip_prefix("urn:efferian:problem:")
                        == Some(problem.code.as_str())
        );
        if !node_offline && mutation_outcome_unknown(&error) {
            CliError::message(format!(
                "Invocation outcome is unknown for request_id {request_id}. {error}"
            ))
        } else {
            error.into()
        }
    })?;
    let output_error = |id: ExecutionId, error: CliError| {
        CliError::message(format!(
            "Could not write the Hub response for execution {id} (request_id {request_id}). {error}"
        ))
    };
    match execution {
        Invocation::Accepted(metadata) => runtime
            .output
            .print(&metadata)
            .map_err(|error| output_error(metadata.fields.execution_id, error)),
        Invocation::Finished(detail) => {
            runtime
                .output
                .print(&detail)
                .map_err(|error| output_error(detail.fields.execution_id, error))?;
            if detail.fields.state == ExecutionState::Succeeded {
                Ok(())
            } else {
                Err(CliError::message(format!(
                    "execution {} did not succeed",
                    detail.fields.execution_id
                )))
            }
        }
    }
}

#[derive(Subcommand)]
pub(crate) enum ExecutionCommand {
    /// List visible executions.
    List(ExecutionListArgs),
    /// Inspect an execution, optionally waiting for it to finish.
    Get {
        id: ExecutionId,
        #[arg(long, value_parser = clap::value_parser!(u32).range(0..=i64::from(MAX_WAIT_MS)))]
        wait_ms: Option<u32>,
        /// Request the stored result and output it as JSON when available.
        #[arg(long)]
        raw: bool,
    },
    /// Request cancellation of an execution.
    Cancel { id: ExecutionId },
}

#[derive(Args)]
pub(crate) struct ExecutionListArgs {
    #[arg(long, value_parser = parse_wire_enum::<ExecutionState>)]
    state: Option<ExecutionState>,
    #[arg(long)]
    principal_id: Option<PrincipalId>,
    #[arg(long)]
    profile_id: Option<ProfileId>,
    #[arg(long)]
    node_id: Option<NodeId>,
    #[arg(long)]
    tool_id: Option<ToolId>,
    #[command(flatten)]
    pagination: Pagination,
}

pub(crate) async fn execution(runtime: &Runtime, command: ExecutionCommand) -> Result<()> {
    match command {
        ExecutionCommand::List(args) => {
            let result = args
                .pagination
                .collect(async |page| {
                    let query = ExecutionQuery {
                        state: args.state,
                        principal_id: args.principal_id,
                        profile_id: args.profile_id,
                        node_id: args.node_id,
                        tool_id: args.tool_id,
                        page,
                    };
                    runtime.client.list_executions(&query).await
                })
                .await?;
            runtime.output.print(&result)
        }
        ExecutionCommand::Get { id, wait_ms, raw } => {
            let query = ExecutionReadQuery {
                wait_ms,
                sensitive: raw.then_some(true),
            };
            let detail = runtime.client.get_execution(id, &query).await?;
            if !raw {
                return runtime.output.print(&detail);
            }
            if let (ResultAccess::Available, Some(result)) = (detail.result_access, detail.result) {
                return write_json_line(&result);
            }
            let status = serde_json::json!({
                "execution_id": id,
                "state": detail.fields.state,
                "result_access": detail.result_access,
                "result_expired": detail.fields.result_expired,
                "output_discarded_reason": detail.summary.output_discarded_reason,
            });
            Err(CliError::message(format!(
                "Stored result unavailable. {status}"
            )))
        }
        ExecutionCommand::Cancel { id } => {
            let (metadata, message) = match runtime.client.cancel_execution(id).await? {
                Cancellation::Accepted(metadata) => (metadata, "Cancellation requested"),
                Cancellation::Finished(metadata) => (metadata, "Execution finished"),
            };
            runtime.output.print(&metadata)?;
            if matches!(runtime.output, Output::Text) {
                writeln!(io::stderr().lock(), "{message} for execution {id}.")?;
            }
            Ok(())
        }
    }
}

#[derive(Args)]
pub(crate) struct EventsArgs {
    /// Resume after this sequence. Zero starts at the oldest retained event.
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(i64).range(0..))]
    after: i64,
    /// Event kind filter (comma-separated or repeatable).
    #[arg(long, value_delimiter = ',', value_parser = parse_wire_enum::<EventKind>)]
    kinds: Vec<EventKind>,
    /// Follow live events. Use --follow=false to read one page.
    #[arg(long, default_value_t = true, action = ArgAction::Set, require_equals = true)]
    follow: bool,
    /// Page size when --follow=false (default: 50).
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=i64::from(CATCH_UP_LIMIT)))]
    limit: Option<u32>,
}

pub(crate) async fn events(runtime: &Runtime, args: EventsArgs) -> Result<()> {
    if args.follow {
        if args.limit.is_some() {
            return Err(CliError::message("--limit requires --follow=false"));
        }
        follow_events(&runtime.client, args.after, &args.kinds).await
    } else {
        let page = runtime
            .client
            .events(
                Some(args.after),
                Some(args.limit.unwrap_or(50)),
                &args.kinds,
            )
            .await
            .map_err(|error| event_error(&error, args.after))?;
        write_json_line(&page)
    }
}

struct FollowState {
    confirmed: i64,
    recovery_used: bool,
}

impl FollowState {
    fn deliver(&mut self, event: &EventEnvelope) -> Result<()> {
        if event.seq <= 0 {
            return Err(self.error("invalid event sequence"));
        }
        if event.seq > self.confirmed {
            write_json_line(event).map_err(|error| self.error(error))?;
            self.confirmed = event.seq;
            self.recovery_used = false;
        }
        Ok(())
    }

    fn error(&self, message: impl std::fmt::Display) -> CliError {
        cursor_error(message, self.confirmed)
    }

    async fn catch_up(&mut self, client: &HubClient, kinds: &[EventKind]) -> Result<()> {
        loop {
            let after = self.confirmed;
            let page = client
                .events(Some(after), Some(CATCH_UP_LIMIT), kinds)
                .await
                .map_err(|error| event_error(&error, self.confirmed))?;
            if page.next_seq < after
                || (page.has_more && page.next_seq == after)
                || page.next_seq > page.latest_seq
                || page.items.iter().any(|event| event.seq > page.next_seq)
            {
                return Err(self.error("invalid event page cursor"));
            }
            for event in &page.items {
                self.deliver(event)?;
            }
            // The server may have scanned past filtered events, including on an empty page.
            self.confirmed = page.next_seq;
            if !page.has_more {
                return Ok(());
            }
        }
    }
}

async fn follow_events(client: &HubClient, after: i64, kinds: &[EventKind]) -> Result<()> {
    let mut state = FollowState {
        confirmed: after,
        recovery_used: false,
    };
    loop {
        let error = match client.stream_events(Some(state.confirmed), kinds).await {
            Err(error) => error,
            Ok(mut stream) => loop {
                match stream.next_frame().await {
                    Ok(Some(EventStreamFrame::Event { event })) => state.deliver(&event)?,
                    Ok(Some(EventStreamFrame::Ping {})) => {}
                    Ok(Some(EventStreamFrame::ResyncRequired {
                        oldest_available_seq,
                        latest_seq,
                    })) => {
                        return Err(state
                            .error(resync_message(Some(oldest_available_seq), Some(latest_seq))));
                    }
                    Ok(None) => return Err(state.error("event stream closed")),
                    Err(error) => break error,
                }
            },
        };
        if !error.is_transport() {
            return Err(event_error(&error, state.confirmed));
        }
        if state.confirmed == 0 {
            return Err(state.error(format_args!(
                "{error}. Event history may be incomplete because no cursor was established. Restart explicitly to choose where to resume"
            )));
        }
        if state.recovery_used {
            return Err(state.error(error));
        }
        state.recovery_used = true;
        state.catch_up(client, kinds).await?;
    }
}

fn event_error(error: &ClientError, confirmed: i64) -> CliError {
    let suffix = error.problem().and_then(|problem| {
        (problem.status == 410 && problem.code == error_codes::RESYNC_REQUIRED).then(|| {
            resync_message(
                problem
                    .extensions
                    .get("oldest_available_seq")
                    .and_then(Value::as_i64),
                problem.extensions.get("latest_seq").and_then(Value::as_i64),
            )
        })
    });
    let context = suffix.map_or_else(
        || error.to_string(),
        |message| format!("{error}. {message}"),
    );
    cursor_error(context, confirmed)
}

fn cursor_error(message: impl std::fmt::Display, confirmed: i64) -> CliError {
    CliError::message(format!("{message}. Last confirmed sequence is {confirmed}"))
}

fn resync_message(oldest: Option<i64>, latest: Option<i64>) -> String {
    let oldest = oldest.map_or_else(|| "unknown".to_owned(), |seq| seq.to_string());
    let latest = latest.map_or_else(|| "unknown".to_owned(), |seq| seq.to_string());
    format!(
        "event history requires resync (oldest_available_seq={oldest}, latest_seq={latest}). Read current resources or explicitly choose a new cursor"
    )
}

fn write_json_line(value: &impl Serialize) -> Result<()> {
    let mut stdout = io::stdout().lock();
    serde_json::to_writer(&mut stdout, value)?;
    stdout.write_all(b"\n")?;
    stdout.flush()?;
    Ok(())
}

fn parse_wire_enum<T>(value: &str) -> std::result::Result<T, serde::de::value::Error>
where
    T: for<'de> Deserialize<'de>,
{
    T::deserialize(StrDeserializer::new(value))
}
