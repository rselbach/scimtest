//! Local 14-tool MCP Server bridge state, Read-Only Lock, and Activity Audit Log.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::watch;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentActivityEntry {
    pub id: String,
    pub timestamp: String,
    pub tool: String,
    pub mutating: bool,
    pub allowed: bool,
    pub summary: String,
}

#[derive(Clone, Debug, Default)]
pub struct AgentBridgeSnapshot {
    pub read_only_lock: bool,
    pub total_calls: u64,
    pub blocked_calls: u64,
    pub activity: Vec<AgentActivityEntry>,
}

struct BridgeState {
    read_only_lock: bool,
    total_calls: u64,
    blocked_calls: u64,
    activity: VecDeque<AgentActivityEntry>,
}

struct Inner {
    state: Mutex<BridgeState>,
    revision: watch::Sender<u64>,
}

#[derive(Clone)]
pub struct AgentBridge(Arc<Inner>);

impl Default for AgentBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl AgentBridge {
    pub fn new() -> Self {
        let (revision, _) = watch::channel(0u64);
        Self(Arc::new(Inner {
            state: Mutex::new(BridgeState {
                read_only_lock: false,
                total_calls: 0,
                blocked_calls: 0,
                activity: VecDeque::new(),
            }),
            revision,
        }))
    }

    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.0.revision.subscribe()
    }

    fn bump(&self) {
        self.0.revision.send_modify(|v| *v = v.wrapping_add(1));
    }

    pub fn set_read_only_lock(&self, locked: bool) {
        {
            let mut guard = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.read_only_lock = locked;
        }
        self.bump();
    }

    pub fn is_read_only_locked(&self) -> bool {
        self.0
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .read_only_lock
    }

    pub fn snapshot(&self) -> AgentBridgeSnapshot {
        let guard = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        AgentBridgeSnapshot {
            read_only_lock: guard.read_only_lock,
            total_calls: guard.total_calls,
            blocked_calls: guard.blocked_calls,
            activity: guard.activity.iter().cloned().collect(),
        }
    }

    pub fn record(&self, tool: &str, mutating: bool, allowed: bool, summary: String) {
        {
            let mut guard = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.total_calls += 1;
            if !allowed {
                guard.blocked_calls += 1;
            }
            guard.activity.push_front(AgentActivityEntry {
                id: format!("mcp_{}", uuid::Uuid::new_v4().simple()),
                timestamp: Utc::now().format("%H:%M:%S").to_string(),
                tool: tool.to_owned(),
                mutating,
                allowed,
                summary,
            });
            while guard.activity.len() > 100 {
                guard.activity.pop_back();
            }
        }
        self.bump();
    }

    pub fn clear_activity(&self) {
        {
            let mut guard = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.activity.clear();
        }
        self.bump();
    }
}

pub struct McpToolSpec {
    pub name: &'static str,
    pub mutating: bool,
    pub description: &'static str,
}

/// Curated 14-tool MCP manifest for coding agents debugging identity integrations.
pub const MCP_TOOLS: &[McpToolSpec] = &[
    McpToolSpec {
        name: "list_environments",
        mutating: false,
        description: "List all local scimtest environments, slugs, and active protocols.",
    },
    McpToolSpec {
        name: "get_directory",
        mutating: false,
        description: "Return users, groups, and settings for an environment_id.",
    },
    McpToolSpec {
        name: "create_user",
        mutating: true,
        description: "Create a user in an environment (blocked when Read-Only Lock is active).",
    },
    McpToolSpec {
        name: "update_user",
        mutating: true,
        description: "Patch an existing user's fields (blocked when Read-Only Lock is active).",
    },
    McpToolSpec {
        name: "delete_user",
        mutating: true,
        description: "Delete a user from an environment (blocked when Read-Only Lock is active).",
    },
    McpToolSpec {
        name: "create_group",
        mutating: true,
        description: "Create a group with member_ids (blocked when Read-Only Lock is active).",
    },
    McpToolSpec {
        name: "get_traffic",
        mutating: false,
        description: "Read recent live OIDC, SAML, and SCIM traffic exchanges.",
    },
    McpToolSpec {
        name: "inspect_artifact",
        mutating: false,
        description: "Dissect any JWT, SAML XML, X.509 cert, or JWKS offline via Pillar 2 Lab.",
    },
    McpToolSpec {
        name: "arm_fault",
        mutating: true,
        description: "Arm a resilience preset on an environment (blocked by Read-Only Lock).",
    },
    McpToolSpec {
        name: "disarm_faults",
        mutating: true,
        description: "Disarm all active faults on an environment (blocked by Read-Only Lock).",
    },
    McpToolSpec {
        name: "toggle_breakpoints",
        mutating: true,
        description: "Arm or disarm live async breakpoints (blocked by Read-Only Lock).",
    },
    McpToolSpec {
        name: "emit_ssf_event",
        mutating: true,
        description: "Mint and queue a signed SSF/CAEP Security Event Token (blocked by Read-Only Lock).",
    },
    McpToolSpec {
        name: "run_conformance",
        mutating: false,
        description: "Run an automated SCIM/OIDC conformance pack against a loopback target URL.",
    },
    McpToolSpec {
        name: "run_security_gauntlet",
        mutating: false,
        description: "Run the 42-probe Auth Security Gauntlet and return an Ed25519-attested scorecard.",
    },
];

pub fn is_mutating_tool(name: &str) -> bool {
    MCP_TOOLS
        .iter()
        .find(|t| t.name == name)
        .is_some_and(|t| t.mutating)
}

pub fn mcp_tools_list_json() -> Value {
    let tools: Vec<Value> = MCP_TOOLS
        .iter()
        .map(|t| {
            json!({
                "name": t.name,
                "description": t.description,
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": true
                }
            })
        })
        .collect();
    json!({ "tools": tools })
}
