pub const SUPPORTED_AGENTS: &[&str] =
    &["chatgpt", "antigravity", "omp", "pi", "codex", "fx", "dsh"];

pub fn render_snippet(agent: &str) -> Result<String, String> {
    if !SUPPORTED_AGENTS.contains(&agent) {
        return Err(format!(
            "unknown agent '{agent}'. Supported agents: {}",
            SUPPORTED_AGENTS.join(", ")
        ));
    }

    let lease_note = "# Deny agent file reads under $XDG_RUNTIME_DIR/kkeeper/leases/\n";

    let body = match agent {
        "chatgpt" => format!(
            "{lease_note}# Streamable HTTP endpoint (requires bearer token via env placeholder)\n\
             url: http://127.0.0.1:8787/mcp\n\
             headers:\n  Authorization: \"Bearer ${{KKEEPER_BEARER_TOKEN}}\"\n"
        ),
        "antigravity" => format!(
            "{lease_note}# MCP stdio server entry for antigravity\n\
             {{\n  \"mcpServers\": {{\n    \"kkeeper\": {{\n      \"command\": \"kkeeper\",\n      \"args\": [\"stdio\", \"--agent\", \"antigravity\"]\n    }}\n  }}\n}}\n"
        ),
        "codex" => format!(
            "{lease_note}[mcp_servers.kkeeper]\ncommand = \"kkeeper\"\nargs = [\"stdio\", \"--agent\", \"codex\"]\n"
        ),
        other => format!(
            "{lease_note}{{\n  \"mcpServers\": {{\n    \"kkeeper\": {{\n      \"command\": \"kkeeper\",\n      \"args\": [\"stdio\", \"--agent\", \"{other}\"]\n    }}\n  }}\n}}\n"
        ),
    };

    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::{SUPPORTED_AGENTS, render_snippet};

    #[test]
    fn emits_clean_snippets_for_all_seven_agents_and_rejects_unknown() {
        assert_eq!(SUPPORTED_AGENTS.len(), 7);
        for &agent in SUPPORTED_AGENTS {
            let s = render_snippet(agent).unwrap();
            assert!(!s.contains("kk_tok_"));
            assert!(s.contains("$XDG_RUNTIME_DIR/kkeeper/leases/"));
            if agent == "chatgpt" {
                assert!(s.contains("/mcp"));
                assert!(s.contains("KKEEPER_BEARER_TOKEN"));
            } else {
                assert!(s.contains(&format!("stdio\", \"--agent\", \"{agent}\"")));
            }
        }
        let err = render_snippet("unknown-agent").unwrap_err();
        for &agent in SUPPORTED_AGENTS {
            assert!(err.contains(agent));
        }
    }
}
