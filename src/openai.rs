//! OpenAI Responses API transport adapter.
//!
//! This module only transports the already-constructed prompt and records the
//! provider response. It does not parse or validate AIC/0.2 and never retries a
//! request whose remote outcome is unknown.

use std::env;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use reqwest::blocking::Client;
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SamplingSetting {
    pub name: String,
    pub value: Value,
    pub applicable: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PromptMessage {
    pub role: String,
    pub content: String,
}

#[derive(Clone, Debug)]
pub struct OpenAiResponsesConfig {
    pub endpoint: String,
    pub model_id: String,
    pub credential_ref: String,
    pub timeout_ms: u64,
    pub max_input_tokens: u64,
    pub max_output_tokens: u64,
    pub max_response_bytes: u64,
    pub structured_relations: bool,
    pub sampling: Vec<SamplingSetting>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AdapterFailureKind {
    Blocked,
    Rejected,
    Unsupported,
    Limit,
    Failed,
    InterruptedUnknown,
}

#[derive(Clone, Debug, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterFailure {
    pub kind: AdapterFailureKind,
    pub code: String,
    pub detail: String,
    #[serde(skip)]
    pub raw_response: Option<Vec<u8>>,
}

impl AdapterFailure {
    fn new(kind: AdapterFailureKind, code: &str, detail: impl Into<String>) -> Self {
        Self {
            kind,
            code: code.to_owned(),
            detail: detail.into(),
            raw_response: None,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GenerationRecord {
    pub provider_id: String,
    pub model_id: String,
    pub model_revision: Option<String>,
    pub request_id: Option<String>,
    pub http_request_id: Option<String>,
    pub started_at: String,
    pub ended_at: String,
    pub status: String,
    pub candidate_content: Option<String>,
    pub usage_input_tokens: Option<String>,
    pub usage_output_tokens: Option<String>,
    pub preflight_input_tokens: u64,
    pub finish_reason: Option<String>,
    pub http_status: u16,
    pub raw_response: Vec<u8>,
}

/// Send one non-streaming Responses API request. A transport error after
/// starting the HTTP operation is reported as `INTERRUPTED_UNKNOWN`; callers
/// must not automatically resend it.
pub fn generate(
    config: &OpenAiResponsesConfig,
    messages: &[PromptMessage],
    local_env_root: &Path,
) -> Result<GenerationRecord, AdapterFailure> {
    let started_at = timestamp_now();
    let started = Instant::now();
    validate_config(config, messages)?;
    let endpoint = responses_endpoint(&config.endpoint)?;
    let api_key = resolve_credential(&config.credential_ref, local_env_root)?;
    if messages.iter().any(|message| message.content.contains(&api_key)) {
        return Err(AdapterFailure::new(
            AdapterFailureKind::Rejected,
            "E_PROMPT_SECRET",
            "the prompt contains the configured credential",
        ));
    }
    let request_body = request_body(config, messages);
    let client = Client::builder()
        .timeout(Duration::from_millis(config.timeout_ms))
        // Never forward a bearer credential to a redirect destination.
        .redirect(Policy::none())
        .no_proxy()
        .retry(reqwest::retry::never())
        .build()
        .map_err(|_| {
            AdapterFailure::new(
                AdapterFailureKind::Failed,
                "E_API_CLIENT",
                "could not construct the HTTPS client",
            )
        })?;

    // Count the same messages against the selected model before generation. Both
    // requests share the MODEL deadline and the caller's remote-call allowance.
    let preflight_input_tokens = count_input_tokens(&client, &api_key, config, &request_body)?;
    let remaining = Duration::from_millis(config.timeout_ms).saturating_sub(started.elapsed());
    if remaining.is_zero() {
        return Err(AdapterFailure::new(
            AdapterFailureKind::Limit,
            "E_DEADLINE",
            "the MODEL deadline expired before generation",
        ));
    }

    let response = client
        .post(endpoint)
        .timeout(remaining)
        .bearer_auth(&api_key)
        .json(&request_body)
        .send()
        .map_err(|error| {
            let code = if error.is_timeout() {
                "E_API_TIMEOUT"
            } else {
                "E_API_TRANSPORT"
            };
            AdapterFailure::new(
                AdapterFailureKind::InterruptedUnknown,
                code,
                "the provider request outcome could not be confirmed; automatic retry is disabled",
            )
        })?;

    let http_status = response.status().as_u16();
    let http_request_id = response
        .headers()
        .get("x-request-id")
        .and_then(|id| id.to_str().ok())
        .filter(|id| {
            id.starts_with("req_") && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
        .map(str::to_owned);
    let raw_response =
        read_bounded_response(response, config.max_response_bytes).map_err(|mut failure| {
            if failure
                .raw_response
                .as_deref()
                .is_some_and(|body| contains_secret(body, &api_key))
            {
                failure.raw_response = None;
            }
            failure
        })?;
    if contains_secret(&raw_response, &api_key) {
        return Err(AdapterFailure::new(
            AdapterFailureKind::Failed,
            "E_RESPONSE_SECRET",
            "provider response contained the credential and was not retained",
        ));
    }
    if !(200..300).contains(&http_status) {
        let kind = match http_status {
            401 | 403 => AdapterFailureKind::Blocked,
            408 | 425 | 429 => AdapterFailureKind::Limit,
            400..=499 => AdapterFailureKind::Rejected,
            _ => AdapterFailureKind::Failed,
        };
        let mut failure = AdapterFailure::new(
            kind,
            &format!("E_API_HTTP_{http_status}"),
            format!("OpenAI Responses API returned HTTP {http_status}"),
        );
        failure.raw_response = Some(raw_response);
        return Err(failure);
    }

    let response_json: Value = serde_json::from_slice(&raw_response).map_err(|_| {
        let mut failure = AdapterFailure::new(
            AdapterFailureKind::Failed,
            "E_API_RESPONSE_JSON",
            "the provider returned a non-JSON response",
        );
        failure.raw_response = Some(raw_response.clone());
        failure
    })?;
    let response_status = response_json
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let candidate_content = if response_status == "completed" {
        extract_output_text(&response_json)
    } else {
        None
    };
    let usage = response_json.get("usage");
    let ended_at = timestamp_now();

    Ok(GenerationRecord {
        provider_id: "openai".to_owned(),
        model_id: response_json
            .get("model")
            .and_then(Value::as_str)
            .unwrap_or(&config.model_id)
            .to_owned(),
        model_revision: None,
        request_id: response_json
            .get("id")
            .and_then(Value::as_str)
            .map(str::to_owned),
        http_request_id,
        started_at,
        ended_at,
        status: response_status.clone(),
        candidate_content,
        usage_input_tokens: usage
            .and_then(|value| value.get("input_tokens"))
            .and_then(Value::as_u64)
            .map(|value| value.to_string()),
        usage_output_tokens: usage
            .and_then(|value| value.get("output_tokens"))
            .and_then(Value::as_u64)
            .map(|value| value.to_string()),
        preflight_input_tokens,
        finish_reason: response_json
            .get("incomplete_details")
            .and_then(|value| value.get("reason"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or(Some(response_status)),
        http_status,
        raw_response,
    })
}

fn count_input_tokens(
    client: &Client,
    key: &str,
    config: &OpenAiResponsesConfig,
    generated_body: &Value,
) -> Result<u64, AdapterFailure> {
    let mut body = json!({"model":generated_body["model"],"input":generated_body["input"]});
    for field in ["text", "reasoning"] {
        if let Some(value) = generated_body.get(field) {
            body[field] = value.clone();
        }
    }
    let response = client
        .post("https://api.openai.com/v1/responses/input_tokens")
        .bearer_auth(key)
        .json(&body)
        .send()
        .map_err(|_| {
            AdapterFailure::new(
                AdapterFailureKind::Failed,
                "E_MODEL_TRANSPORT",
                "the read-only token count could not be obtained",
            )
        })?;
    let http = response.status().as_u16();
    if http != 200 {
        let kind = match http {
            401 | 403 | 404 => AdapterFailureKind::Blocked,
            429 => AdapterFailureKind::Limit,
            _ => AdapterFailureKind::Failed,
        };
        return Err(AdapterFailure::new(
            kind,
            "E_TOKEN_COUNT_HTTP",
            format!("token count returned HTTP {http}"),
        ));
    }
    let body =
        read_bounded_response(response, config.max_response_bytes.min(65_536)).map_err(|_| {
            AdapterFailure::new(
                AdapterFailureKind::Failed,
                "E_MODEL_TRANSPORT",
                "the read-only token count response could not be read within bounds",
            )
        })?;
    let count = serde_json::from_slice::<Value>(&body)
        .ok()
        .filter(|value| value["object"] == "response.input_tokens")
        .and_then(|value| value["input_tokens"].as_u64())
        .ok_or_else(|| {
            AdapterFailure::new(
                AdapterFailureKind::Failed,
                "E_TOKEN_COUNT_FORMAT",
                "the provider did not report an input token count",
            )
        })?;
    if count > config.max_input_tokens {
        return Err(AdapterFailure::new(
            AdapterFailureKind::Limit,
            "E_RESOURCE_LIMIT",
            "input tokens exceed the declared MODEL budget",
        ));
    }
    Ok(count)
}

pub(crate) fn validate_config(
    config: &OpenAiResponsesConfig,
    messages: &[PromptMessage],
) -> Result<(), AdapterFailure> {
    if config.model_id.is_empty() || config.model_id.len() > 128 || !config.model_id.is_ascii() {
        return Err(AdapterFailure::new(
            AdapterFailureKind::Rejected,
            "E_MODEL_ID",
            "model_id must be a non-empty identifier of at most 128 bytes",
        ));
    }
    if config.timeout_ms == 0
        || config.max_input_tokens == 0
        || config.max_output_tokens < 16
        || config.max_response_bytes == 0
    {
        return Err(AdapterFailure::new(
            AdapterFailureKind::Rejected,
            "E_MODEL_LIMIT",
            "timeout, output-token, and response-byte limits must be positive",
        ));
    }
    if messages.is_empty() {
        return Err(AdapterFailure::new(
            AdapterFailureKind::Rejected,
            "E_PROMPT_EMPTY",
            "at least one prompt message is required",
        ));
    }
    for message in messages {
        if !matches!(message.role.as_str(), "system" | "developer" | "user") {
            return Err(AdapterFailure::new(
                AdapterFailureKind::Unsupported,
                "E_PROMPT_ROLE",
                "only system, developer, and user messages are supported",
            ));
        }
    }
    responses_endpoint(&config.endpoint)?;
    if config.credential_ref != "OPENAI_API_KEY" {
        return Err(AdapterFailure::new(
            AdapterFailureKind::Rejected,
            "E_CREDENTIAL_REF",
            "the OpenAI adapter accepts only the OPENAI_API_KEY credential reference",
        ));
    }
    validate_sampling(&config.sampling)
}

fn validate_sampling(settings: &[SamplingSetting]) -> Result<(), AdapterFailure> {
    let mut seen = std::collections::BTreeSet::new();
    for setting in settings {
        if !seen.insert(setting.name.as_str()) {
            return Err(AdapterFailure::new(
                AdapterFailureKind::Rejected,
                "E_SAMPLING_DUPLICATE",
                "sampling parameter names must be unique",
            ));
        }
        if !setting.applicable {
            continue;
        }
        match setting.name.as_str() {
            "temperature"
                if setting
                    .value
                    .as_f64()
                    .is_some_and(|x| (0.0..=2.0).contains(&x)) => {}
            "top_p"
                if setting
                    .value
                    .as_f64()
                    .is_some_and(|x| (0.0..=1.0).contains(&x)) => {}
            "reasoning.effort"
                if setting.value.as_str().is_some_and(|effort| {
                    matches!(
                        effort,
                        "none" | "minimal" | "low" | "medium" | "high" | "xhigh" | "max"
                    )
                }) => {}
            "temperature" | "top_p" | "reasoning.effort" => {
                return Err(AdapterFailure::new(
                    AdapterFailureKind::Rejected,
                    "E_SAMPLING_TYPE",
                    format!("{} has an invalid value", setting.name),
                ));
            }
            _ => {
                return Err(AdapterFailure::new(
                    AdapterFailureKind::Unsupported,
                    "E_SAMPLING_UNSUPPORTED",
                    format!(
                        "the OpenAI adapter does not support sampling parameter {}",
                        setting.name
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn request_body(config: &OpenAiResponsesConfig, messages: &[PromptMessage]) -> Value {
    let mut body = json!({
        "model": config.model_id,
        "input": messages,
        "max_output_tokens": config.max_output_tokens,
        // Keep provider-side response storage disabled; the caller stores the
        // raw response in the local run record instead.
        "store": false
    });
    if config.structured_relations {
        body["text"] = json!({"format":{
            "type":"json_schema","name":"aic_source_and_relations","strict":true,"schema":{
                "type":"object", "additionalProperties":false, "required":["source","relations"],
                "properties":{
                    "source":{"type":"string"},
                    "relations":{"type":"array","items":{
                        "type":"object","additionalProperties":false,
                        "required":["clause_id","symbol_ids","relation_status","evidence"],
                        "properties":{
                            "clause_id":{"type":"string"},
                            "symbol_ids":{"type":"array","items":{"type":"string"}},
                            "relation_status":{"type":"string","enum":["REPRESENTED","CONTRADICTED","UNREPRESENTED","UNKNOWN","NOT_APPLICABLE"]},
                            "evidence":{"type":"string"},
                        }
                    }}
                }
            }
        }});
    }
    for setting in &config.sampling {
        if setting.applicable {
            if setting.name == "reasoning.effort" {
                body["reasoning"] = json!({"effort": setting.value});
            } else {
                body[setting.name.as_str()] = setting.value.clone();
            }
        }
    }
    body
}

fn responses_endpoint(endpoint: &str) -> Result<String, AdapterFailure> {
    let parsed = reqwest::Url::parse(endpoint).map_err(|_| {
        AdapterFailure::new(
            AdapterFailureKind::Rejected,
            "E_API_ENDPOINT",
            "the configured OpenAI endpoint is invalid",
        )
    })?;
    if parsed.scheme() != "https"
        || parsed.host_str() != Some("api.openai.com")
        || !matches!(parsed.path(), "/v1" | "/v1/" | "/v1/responses")
        || parsed.port().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(AdapterFailure::new(
            AdapterFailureKind::Rejected,
            "E_API_ENDPOINT",
            "this adapter only accepts https://api.openai.com/v1",
        ));
    }
    Ok("https://api.openai.com/v1/responses".to_owned())
}

fn resolve_credential(name: &str, local_env_root: &Path) -> Result<String, AdapterFailure> {
    if !valid_environment_name(name) {
        return Err(AdapterFailure::new(
            AdapterFailureKind::Rejected,
            "E_CREDENTIAL_REF",
            "credential_ref must name an environment variable",
        ));
    }
    if let Some(value) = env::var_os(name) {
        let value = value.into_string().map_err(|_| {
            AdapterFailure::new(
                AdapterFailureKind::Blocked,
                "E_CREDENTIAL_ENCODING",
                "the configured credential is not valid Unicode",
            )
        })?;
        if !value.is_empty() {
            return validate_credential(value);
        }
    }
    read_local_env_credential(local_env_root, name).and_then(validate_credential)
}

fn validate_credential(value: String) -> Result<String, AdapterFailure> {
    if value.len() > 3
        && value.len() <= 1024
        && value.starts_with("sk-")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Ok(value);
    }
    Err(AdapterFailure::new(
        AdapterFailureKind::Blocked,
        "E_CREDENTIAL_ENCODING",
        "the configured OpenAI credential has an invalid format",
    ))
}

fn contains_secret(bytes: &[u8], secret: &str) -> bool {
    bytes
        .windows(secret.len())
        .any(|part| part == secret.as_bytes())
}

fn valid_environment_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_uppercase() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}

fn read_local_env_credential(root: &Path, name: &str) -> Result<String, AdapterFailure> {
    let path = root.join(".env.local");
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(AdapterFailure::new(
                AdapterFailureKind::Blocked,
                "E_CREDENTIAL_MISSING",
                format!(
                    "credential {name} is not available in the process environment or .env.local"
                ),
            ));
        }
        Err(_) => {
            return Err(AdapterFailure::new(
                AdapterFailureKind::Blocked,
                "E_CREDENTIAL_FILE",
                "could not inspect the local credential file",
            ));
        }
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > 65_536 {
        return Err(AdapterFailure::new(
            AdapterFailureKind::Rejected,
            "E_CREDENTIAL_FILE",
            ".env.local must be a regular file no larger than 65536 bytes",
        ));
    }
    let content = fs::read_to_string(&path).map_err(|_| {
        AdapterFailure::new(
            AdapterFailureKind::Blocked,
            "E_CREDENTIAL_FILE",
            "could not read the local credential file",
        )
    })?;
    let prefix = format!("{name}=");
    let mut found: Option<String> = None;
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || !line.starts_with(&prefix) {
            continue;
        }
        if found.is_some() {
            return Err(AdapterFailure::new(
                AdapterFailureKind::Rejected,
                "E_CREDENTIAL_DUPLICATE",
                format!(".env.local contains more than one {name} assignment"),
            ));
        }
        let mut value = line[prefix.len()..].trim().to_owned();
        if value.len() >= 2 {
            let first = value.as_bytes()[0];
            let last = value.as_bytes()[value.len() - 1];
            if (first == b'"' && last == b'"') || (first == b'\'' && last == b'\'') {
                value = value[1..value.len() - 1].to_owned();
            }
        }
        if value.is_empty() || value.contains(['\r', '\n', '\0']) {
            return Err(AdapterFailure::new(
                AdapterFailureKind::Blocked,
                "E_CREDENTIAL_EMPTY",
                format!(".env.local does not contain a usable value for {name}"),
            ));
        }
        found = Some(value);
    }
    found.ok_or_else(|| {
        AdapterFailure::new(
            AdapterFailureKind::Blocked,
            "E_CREDENTIAL_MISSING",
            format!("credential {name} is not available in the process environment or .env.local"),
        )
    })
}

fn read_bounded_response(
    mut response: reqwest::blocking::Response,
    limit: u64,
) -> Result<Vec<u8>, AdapterFailure> {
    let mut bytes = Vec::new();
    let read = response
        .by_ref()
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes);
    if read.is_err() {
        let mut failure = AdapterFailure::new(
            AdapterFailureKind::InterruptedUnknown,
            "E_API_RESPONSE_READ",
            "the provider response could not be read completely",
        );
        if !bytes.is_empty() {
            failure.raw_response = Some(bytes);
        }
        return Err(failure);
    }
    if bytes.len() as u64 > limit {
        let mut failure = AdapterFailure::new(
            AdapterFailureKind::Limit,
            "E_API_RESPONSE_LIMIT",
            "the provider response exceeded max_output_bytes",
        );
        failure.raw_response = Some(bytes);
        return Err(failure);
    }
    Ok(bytes)
}

fn extract_output_text(response: &Value) -> Option<String> {
    let output = response.get("output")?.as_array()?;
    let mut messages = 0;
    let mut text = String::new();
    for item in output {
        match item.get("type").and_then(Value::as_str) {
            Some("reasoning") => continue,
            Some("message") if item.get("role").and_then(Value::as_str) == Some("assistant") => (),
            _ => return None,
        }
        messages += 1;
        let content = item.get("content")?.as_array()?;
        for part in content {
            if part.get("type").and_then(Value::as_str) != Some("output_text") {
                return None;
            }
            text.push_str(part.get("text")?.as_str()?);
        }
    }
    (messages == 1 && !text.is_empty()).then_some(text)
}

pub(crate) fn timestamp_now() -> String {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let seconds = duration.as_secs() as i64;
    let days = seconds.div_euclid(86_400);
    let day_seconds = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = day_seconds / 3_600;
    let minute = (day_seconds % 3_600) / 60;
    let second = day_seconds % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn civil_from_days(days_since_epoch: i64) -> (i64, i64, i64) {
    let z = days_since_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    if month <= 2 {
        year += 1;
    }
    (year, month, day)
}
