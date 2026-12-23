use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    path::PathBuf,
    sync::LazyLock,
};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use url::Url;

use crate::{Error, Result};

fn enabled() -> bool {
    true
}
fn standard() -> String {
    "standard".into()
}
fn context() -> u64 {
    131072
}
fn slots() -> usize {
    4
}

fn priority() -> u16 {
    100
}

#[derive(Clone, Copy, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Balance {
    #[default]
    Performance,
    RoundRobin,
    Priority,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct Gateway {
    pub name: String,
    #[serde(default = "enabled")]
    pub public: bool,
    #[serde(default)]
    pub balance: Balance,
    #[serde(default = "standard")]
    pub style: String,
    #[serde(default)]
    pub ultracave: bool,
    #[serde(default)]
    pub skills: Vec<Skill>,
    #[serde(default)]
    pub providers: Vec<Provider>,
    #[serde(default)]
    pub routes: Vec<Route>,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct Skill {
    pub name: String,
    pub text: String,
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct Provider {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub local: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_machine: Option<String>,
    #[serde(default = "enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub fallback: bool,
    #[serde(default = "priority")]
    pub priority: u16,
    #[serde(default, skip_serializing)]
    pub credential: Option<String>,
    #[serde(default, skip_serializing)]
    pub clear_credential: bool,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct Route {
    pub alias: String,
    pub model: String,
    pub provider: String,
    #[serde(default = "context")]
    pub context: u64,
    #[serde(default = "slots")]
    pub slots: usize,
    #[serde(default)]
    pub images: bool,
    #[serde(default)]
    pub tools: bool,
    #[serde(default)]
    pub schema: bool,
    #[serde(default)]
    pub local_only: bool,
    pub input_price: Option<f64>,
    pub output_price: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub performance: Option<Performance>,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(default)]
pub struct Performance {
    pub prefill_tps: f64,
    pub decode_tps: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batched_decode_tps: Option<f64>,
    pub startup_seconds: f64,
}

impl Default for Performance {
    fn default() -> Self {
        Self {
            prefill_tps: 3000.0,
            decode_tps: 90.0,
            batched_decode_tps: None,
            startup_seconds: 0.4,
        }
    }
}

#[derive(Default)]
pub struct Private {
    pub fixed: HashMap<String, String>,
    pub cidrs: Vec<IpNet>,
    pub sockets: HashMap<String, PathBuf>,
}

impl Private {
    pub fn allows(&self, origin: &str) -> bool {
        self.fixed.contains_key(origin)
            || Url::parse(origin)
                .ok()
                .and_then(|url| match url.host()? {
                    url::Host::Ipv4(ip) => Some(IpAddr::V4(ip)),
                    url::Host::Ipv6(ip) => Some(IpAddr::V6(ip)),
                    _ => None,
                })
                .is_some_and(|ip| self.cidrs.iter().any(|network| network.contains(&ip)))
    }

    pub fn credential_file(&self, origin: &str) -> Option<&str> {
        self.fixed
            .get(origin)
            .filter(|path| !path.is_empty())
            .map(String::as_str)
    }
}

pub static STYLES: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_str(include_str!("styles.json")).unwrap());

pub fn cleaned(value: &str, label: &str, length: usize) -> Result<String> {
    if value.trim().is_empty() || value.chars().count() > length {
        return Err(Error::bad(format!("Invalid {label}")));
    }
    Ok(value.trim().to_owned())
}

impl Gateway {
    pub fn prompt(&self) -> String {
        STYLES[&self.style]
            .as_str()
            .filter(|_| self.ultracave)
            .into_iter()
            .chain(
                self.skills
                    .iter()
                    .filter(|skill| skill.enabled)
                    .map(|skill| skill.text.as_str()),
            )
            .collect::<Vec<_>>()
            .join("\n\n")
    }

    pub async fn validate(&mut self, owner: &str, private: Option<&Private>) -> Result<()> {
        self.name = cleaned(&self.name, "gateway name", 80)?;
        if STYLES.get(&self.style).is_none() {
            return Err(Error::bad("Unknown Ultracave intensity"));
        }
        if self.skills.len() > 16 || self.providers.len() > 32 || self.routes.len() > 128 {
            return Err(Error::bad("Too many skills, providers, or routes"));
        }
        for skill in &mut self.skills {
            skill.name = cleaned(&skill.name, "skill name", 80)?;
            skill.text = cleaned(&skill.text, "skill text", 32768)?;
        }

        let mut providers = HashMap::new();
        for p in &mut self.providers {
            p.name = cleaned(&p.name, "provider name", 80)?;
            if !(1..=1000).contains(&p.priority) {
                return Err(Error::bad("Provider priority must be between 1 and 1000"));
            }
            p.id = cleaned(&p.id, "provider identifier", 64)?;
            if !p
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                || providers.contains_key(&p.id)
            {
                return Err(Error::bad("Provider identifiers must be unique"));
            }
            p.url = cleaned(&p.url, "provider base URL", 2048)?
                .trim_end_matches('/')
                .into();
            let url = Url::parse(&p.url).map_err(|_| Error::bad("Invalid provider URL"))?;
            if !matches!(url.scheme(), "https" | "http")
                || !url.has_host()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
            {
                return Err(Error::bad(
                    "Use a provider HTTP(S) base URL without credentials or query",
                ));
            }
            p.local = private.is_some_and(|pvt| pvt.allows(&p.url));
            // Never accept a client-supplied machine ID, even on an update.
            p.peer_machine = None;
            let enrolled_name = url
                .host_str()
                .is_some_and(|h| h.trim_end_matches('.').ends_with(".phub"));
            let fixed = private.is_some_and(|policy| policy.fixed.contains_key(&p.url));
            if enrolled_name || (!fixed && url.scheme() == "http") {
                p.peer_machine = Some(crate::peer::resolve(owner, &url).await?);
                p.local = true;
            }
            if !p.local && url.scheme() != "https" {
                return Err(Error::bad("Cloud providers require HTTPS. Use an enrolled machine for private HTTP providers."));
            }
            if let Some(key) = p.credential.as_mut().filter(|key| !key.is_empty()) {
                *key = cleaned(key, "credential", 8192)?;
            }
            providers.insert(p.id.clone(), p.local);
        }

        let mut bindings = HashSet::new();
        let mut aliases = HashMap::new();
        for r in &self.routes {
            for id in [&r.alias, &r.model] {
                if !(1..=160).contains(&id.len())
                    || !id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_./:-".contains(&b))
                {
                    return Err(Error::bad("Invalid model ID"));
                }
            }
            let local = providers
                .get(&r.provider)
                .ok_or_else(|| Error::bad("Each target needs a configured provider"))?;
            if !bindings.insert((&r.alias, &r.provider, &r.model)) {
                return Err(Error::bad("Each target needs a unique binding"));
            }
            if aliases
                .insert(&r.alias, r.local_only)
                .is_some_and(|value| value != r.local_only)
            {
                return Err(Error::bad(
                    "All bindings for an alias must agree on local-only routing",
                ));
            }
            if !local && (r.local_only || r.performance.is_some()) {
                return Err(Error::bad(
                    "This binding requires a registered private provider",
                ));
            }
            if !(1..=16_000_000).contains(&r.context) || !(1..=1024).contains(&r.slots) {
                return Err(Error::bad("Invalid context or concurrent slot count"));
            }
            if [r.input_price, r.output_price]
                .into_iter()
                .flatten()
                .any(|price| !(0.0..=100_000.0).contains(&price))
            {
                return Err(Error::bad("Use a nonnegative price per million tokens"));
            }
            if let Some(perf) = r.performance {
                if [
                    perf.prefill_tps,
                    perf.decode_tps,
                    perf.batched_decode_tps.unwrap_or(perf.decode_tps),
                ]
                .into_iter()
                .any(|rate| !(0.01..=10_000_000.0).contains(&rate))
                    || !(0.0..=10_000_000.0).contains(&perf.startup_seconds)
                {
                    return Err(Error::bad("Invalid worker performance profile"));
                }
            }
        }
        Ok(())
    }
}

pub fn attach_prompt(body: &mut Value, prompt: &str) -> Result<()> {
    if prompt.is_empty() {
        return Ok(());
    }
    let messages = body["messages"]
        .as_array_mut()
        .ok_or_else(|| Error::bad("Chat messages are required"))?;
    if let Some(first) = messages
        .first_mut()
        .filter(|first| matches!(first["role"].as_str(), Some("system" | "developer")))
    {
        match &mut first["content"] {
            Value::String(text) => {
                text.push_str("\n\n");
                text.push_str(prompt);
            }
            Value::Array(parts) => parts.push(json!({"type":"text","text":prompt})),
            _ => return Err(Error::bad("Invalid system message")),
        }
    } else {
        messages.insert(0, json!({"role":"system","content":prompt}));
    }
    Ok(())
}
