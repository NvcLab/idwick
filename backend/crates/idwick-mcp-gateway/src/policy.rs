//! Tool-level RBAC and Access Bundle policy evaluation with safe glob matching.
//!
//! Invariants:
//! - Deny always wins over allow (server `denied_tools` or any matching bundle `deny_tools`).
//! - Glob matching supports `*` wildcards via a linear/two-pointer matcher (immune to ReDoS).
//! - Patterns containing `__` match against `<server_slug>__<raw_tool_name>`; all other patterns
//!   match against `<raw_tool_name>` (and `*` matches everything).

use idwick_core::domain::{McpAccessBundle, McpServer};
use idwick_core::ids::McpServerId;

use crate::gateway::McpCallerContext;
use crate::protocol::namespace_item;

/// Matches `text` against a wildcard glob `pattern` where `*` matches zero or more characters.
///
/// Uses an iterative two-pointer algorithm (no recursion, no regex compilation, immune to ReDoS).
#[must_use]
pub fn glob_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx: usize = 0;

    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(star) = star_idx {
            pi = star + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }

    pi == p.len()
}

/// Evaluates whether a tool policy `pattern` matches `(server_slug, raw_tool_name)`.
#[must_use]
pub fn pattern_matches_tool(pattern: &str, server_slug: &str, raw_tool_name: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if pattern.contains("__") {
        let namespaced = namespace_item(server_slug, raw_tool_name);
        glob_matches(pattern, &namespaced)
    } else {
        glob_matches(pattern, raw_tool_name)
    }
}

/// Returns `true` when `bundle` is enabled and applies to `caller` (by role or explicit user ID).
#[must_use]
pub fn bundle_applies_to_caller(bundle: &McpAccessBundle, caller: &McpCallerContext) -> bool {
    if !bundle.enabled {
        return false;
    }
    if bundle.allowed_roles.is_empty() && bundle.allowed_user_ids.is_empty() {
        return true;
    }
    let role_match = bundle
        .allowed_roles
        .iter()
        .any(|r| r.eq_ignore_ascii_case(&caller.role));
    let user_match = bundle.allowed_user_ids.contains(&caller.user_id);
    role_match || user_match
}

/// Returns `true` when `bundle` applies to `server_id` (empty `server_ids` targets all servers).
#[must_use]
pub fn bundle_targets_server(bundle: &McpAccessBundle, server_id: McpServerId) -> bool {
    bundle.server_ids.is_empty() || bundle.server_ids.contains(&server_id)
}

/// Returns `true` when `server` is enabled and accessible to `caller` directly via server
/// `allowed_roles` OR explicitly granted by an enabled matching `McpAccessBundle`.
#[must_use]
pub fn is_server_accessible_with_bundles(
    server: &McpServer,
    bundles: &[McpAccessBundle],
    caller: &McpCallerContext,
) -> bool {
    if !server.enabled {
        return false;
    }
    if server.allowed_roles.is_empty()
        || server
            .allowed_roles
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&caller.role))
    {
        return true;
    }
    bundles
        .iter()
        .any(|b| bundle_applies_to_caller(b, caller) && b.server_ids.contains(&server.id))
}

/// Evaluates effective tool-level RBAC combining server-level policies and matching active
/// `McpAccessBundle`s. Deny always wins over allow.
#[must_use]
pub fn is_tool_allowed_with_bundles(
    server: &McpServer,
    bundles: &[McpAccessBundle],
    caller: &McpCallerContext,
    raw_tool_name: &str,
) -> bool {
    if !is_server_accessible_with_bundles(server, bundles, caller) {
        return false;
    }

    // 1. Server-level deny always wins.
    if server
        .denied_tools
        .iter()
        .any(|p| pattern_matches_tool(p, &server.slug, raw_tool_name))
    {
        return false;
    }

    let matching_bundles: Vec<&McpAccessBundle> = bundles
        .iter()
        .filter(|b| bundle_applies_to_caller(b, caller) && bundle_targets_server(b, server.id))
        .collect();

    // 2. Any matching bundle's deny_tools always wins over allow.
    if matching_bundles.iter().any(|b| {
        b.deny_tools
            .iter()
            .any(|p| pattern_matches_tool(p, &server.slug, raw_tool_name))
    }) {
        return false;
    }

    // 3. Server-level allow_tools (if non-empty) must permit the tool.
    if !server.allowed_tools.is_empty()
        && !server
            .allowed_tools
            .iter()
            .any(|p| pattern_matches_tool(p, &server.slug, raw_tool_name))
    {
        return false;
    }

    // 4. If matching bundles exist for this caller + server, at least one must allow the tool
    //    (empty `allow_tools` on a bundle allows all non-denied tools).
    if !matching_bundles.is_empty() {
        let allowed_by_bundle = matching_bundles.iter().any(|b| {
            b.allow_tools.is_empty()
                || b.allow_tools
                    .iter()
                    .any(|p| pattern_matches_tool(p, &server.slug, raw_tool_name))
        });
        if !allowed_by_bundle {
            return false;
        }
    }

    true
}

/// Returns `true` if any active matching `McpAccessBundle` requires AAL2 step-up authentication
/// for `(server, raw_tool_name)`.
#[must_use]
pub fn is_step_up_required(
    server: &McpServer,
    bundles: &[McpAccessBundle],
    caller: &McpCallerContext,
    raw_tool_name: &str,
) -> bool {
    bundles.iter().any(|b| {
        bundle_applies_to_caller(b, caller)
            && bundle_targets_server(b, server.id)
            && b.step_up_tools
                .iter()
                .any(|p| pattern_matches_tool(p, &server.slug, raw_tool_name))
    })
}

#[cfg(test)]
mod tests {
    use idwick_core::domain::{DEFAULT_MCP_SERVER_TIMEOUT_SECS, McpAuthType};
    use idwick_core::ids::{McpAccessBundleId, UserId};
    use time::OffsetDateTime;

    use super::*;

    fn test_server(slug: &str) -> McpServer {
        let now = OffsetDateTime::UNIX_EPOCH;
        McpServer {
            id: McpServerId::new_at(now),
            slug: slug.to_owned(),
            name: "Test".to_owned(),
            upstream_url: "https://mcp.example.com/mcp".to_owned(),
            auth_type: McpAuthType::None,
            kek_version: None,
            encrypted_credentials: None,
            enabled: true,
            timeout_secs: DEFAULT_MCP_SERVER_TIMEOUT_SECS,
            allowed_roles: vec![],
            allowed_tools: vec![],
            denied_tools: vec![],
            created_at: now,
            updated_at: now,
        }
    }

    fn test_caller(user_id: UserId, role: &str) -> McpCallerContext {
        McpCallerContext {
            user_id,
            role: role.to_owned(),
            scopes: vec![],
            acr: None,
            raw_bearer_token: None,
        }
    }

    #[test]
    fn glob_matching_handles_prefixes_suffixes_and_wildcards() {
        assert!(glob_matches("*", "anything"));
        assert!(glob_matches("read_*", "read_file"));
        assert!(glob_matches("read_*", "read_"));
        assert!(!glob_matches("read_*", "write_file"));
        assert!(glob_matches("github__*", "github__create_issue"));
        assert!(!glob_matches("github__*", "gitlab__create_issue"));
        assert!(glob_matches("*_delete_*", "repo_delete_branch"));
        assert!(glob_matches("exact", "exact"));
        assert!(!glob_matches("exact", "exact_extra"));
    }

    #[test]
    fn deny_always_wins_over_allow_across_bundles() {
        let now = OffsetDateTime::UNIX_EPOCH;
        let server = test_server("github");
        let alice_id = UserId::new_at(now);
        let caller = test_caller(alice_id, "user");

        let allow_bundle = McpAccessBundle {
            id: McpAccessBundleId::new_at(now),
            slug: "gh_all".to_owned(),
            name: "GH All".to_owned(),
            description: None,
            enabled: true,
            server_ids: vec![server.id],
            allowed_roles: vec!["user".to_owned()],
            allowed_user_ids: vec![],
            allow_tools: vec!["github__*".to_owned()],
            deny_tools: vec![],
            step_up_tools: vec!["delete_*".to_owned()],
            created_at: now,
            updated_at: now,
        };
        let deny_bundle = McpAccessBundle {
            id: McpAccessBundleId::new_at(now),
            slug: "no_force_push".to_owned(),
            name: "No Force Push".to_owned(),
            description: None,
            enabled: true,
            server_ids: vec![server.id],
            allowed_roles: vec![],
            allowed_user_ids: vec![alice_id],
            allow_tools: vec![],
            deny_tools: vec!["force_*".to_owned()],
            step_up_tools: vec![],
            created_at: now,
            updated_at: now,
        };

        let bundles = vec![allow_bundle, deny_bundle];
        assert!(is_tool_allowed_with_bundles(
            &server,
            &bundles,
            &caller,
            "list_issues"
        ));
        assert!(!is_tool_allowed_with_bundles(
            &server,
            &bundles,
            &caller,
            "force_push"
        ));
        assert!(is_step_up_required(
            &server,
            &bundles,
            &caller,
            "delete_repo"
        ));
        assert!(!is_step_up_required(
            &server,
            &bundles,
            &caller,
            "list_issues"
        ));
    }

    #[test]
    fn bundle_can_grant_user_access_to_role_restricted_server() {
        let now = OffsetDateTime::UNIX_EPOCH;
        let mut server = test_server("ops");
        server.allowed_roles = vec!["admin".to_owned()];

        let alice_id = UserId::new_at(now);
        let bob_id = UserId::new_at(now);
        let alice = test_caller(alice_id, "user");
        let bob = test_caller(bob_id, "user");

        let bundle = McpAccessBundle {
            id: McpAccessBundleId::new_at(now),
            slug: "alice_ops_ro".to_owned(),
            name: "Alice Ops RO".to_owned(),
            description: None,
            enabled: true,
            server_ids: vec![server.id],
            allowed_roles: vec![],
            allowed_user_ids: vec![alice_id],
            allow_tools: vec!["read_*".to_owned()],
            deny_tools: vec![],
            step_up_tools: vec![],
            created_at: now,
            updated_at: now,
        };

        assert!(is_tool_allowed_with_bundles(
            &server,
            std::slice::from_ref(&bundle),
            &alice,
            "read_logs"
        ));
        assert!(!is_tool_allowed_with_bundles(
            &server,
            std::slice::from_ref(&bundle),
            &alice,
            "restart_node"
        ));
        assert!(!is_tool_allowed_with_bundles(
            &server,
            std::slice::from_ref(&bundle),
            &bob,
            "read_logs"
        ));
    }
}
