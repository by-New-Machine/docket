use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::LoopStage;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmRole {
    Proposer,
    Evaluator,
    Rollout,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverIdentity {
    pub provider: String,
    pub model: String,
    pub role: LlmRole,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmRequest {
    pub stage: LoopStage,
    pub system_prompt: String,
    pub user_prompt: String,
    pub max_tokens: u32,
    pub scenario_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmResponse {
    pub content: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub model: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DriverError {
    #[error("driver timeout")]
    Timeout,
    #[error("rate limited")]
    RateLimited,
    #[error("driver unavailable")]
    Unavailable(String),
    #[error("invalid driver response")]
    InvalidResponse(String),
    #[error("script exhausted")]
    ScriptExhausted(String),
}

/// Drivers own transport deadlines. Identity must remain stable for the run.
pub trait LlmDriver: Send + Sync {
    fn identity(&self) -> &DriverIdentity;
    fn complete(&self, req: &LlmRequest) -> Result<LlmResponse, DriverError>;
}

type Reply = Result<LlmResponse, DriverError>;

#[derive(Debug, Default)]
struct Script {
    sequential: VecDeque<Reply>,
    keyed: BTreeMap<(LoopStage, String), VecDeque<Reply>>,
    calls: usize,
}

#[derive(Debug)]
pub struct SimulatedLlmDriver {
    identity: DriverIdentity,
    script: Mutex<Script>,
}

impl SimulatedLlmDriver {
    #[must_use]
    pub fn new(identity: DriverIdentity) -> Self {
        Self {
            identity,
            script: Mutex::default(),
        }
    }

    fn script(&self) -> std::sync::MutexGuard<'_, Script> {
        self.script
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn push(&self, reply: Result<LlmResponse, DriverError>) {
        self.script().sequential.push_back(reply);
    }

    /// Once a key exists, its exhaustion never consumes another scenario's reply.
    pub fn push_for(
        &self,
        stage: LoopStage,
        scenario_id: impl Into<String>,
        reply: Result<LlmResponse, DriverError>,
    ) {
        self.script()
            .keyed
            .entry((stage, scenario_id.into()))
            .or_default()
            .push_back(reply);
    }

    #[must_use]
    pub fn call_count(&self) -> usize {
        self.script().calls
    }
}

impl LlmDriver for SimulatedLlmDriver {
    fn identity(&self) -> &DriverIdentity {
        &self.identity
    }
    fn complete(&self, req: &LlmRequest) -> Result<LlmResponse, DriverError> {
        let mut script = self.script();
        script.calls += 1;
        let reply = match script.keyed.get_mut(&(req.stage, req.scenario_id.clone())) {
            Some(queue) => queue.pop_front(),
            None => script.sequential.pop_front(),
        };
        reply.unwrap_or_else(|| Err(DriverError::ScriptExhausted(req.scenario_id.clone())))
    }
}
