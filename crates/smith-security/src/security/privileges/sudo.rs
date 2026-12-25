//! Sudo access discovery.
//! Read-only inspection of sudoers configuration files.
//! Never executes sudo, never modifies sudoers, never reads passwords.
//!
//! Parsing limitations:
//! - Negated commands (`!command`) are detected but NOT represented as allowed access.
//! - Alias directives (User_Alias, Host_Alias, Runas_Alias, Cmnd_Alias) are
//!   detected as unsupported and reported as incomplete inspection.
//! - `@include` and `@includedir` directives are followed with recursion
//!   protection. Unresolvable includes are reported as incomplete.
//! - This parser does not calculate effective sudo privileges; it only
//!   reports parsed rule lines.

use smith_core::errors::SmithResult;
use smith_core::types::security::access::{
    NegatedCommand, ParsedSudoLine, SudoAccess, SudoersInspectionResult, SudoersSourceStatus,
};
use std::collections::HashSet;

// === Sudoers inspection result models are in models/access.rs ===

/// Discover sudo access from all configured sudoers sources.
///
/// Reads `/etc/sudoers` and follows `@include`/`@includedir` directives
/// with recursion protection. Missing, unreadable, and empty files are
/// reported with explicit status rather than being silently ignored.
pub fn discover_sudo_access() -> SmithResult<SudoersInspectionResult> {
    let mut visited = HashSet::new();
    let mut result = SudoersInspectionResult::new();

    // Start with the main sudoers file.
    inspect_sudoers_file("/etc/sudoers", &mut visited, &mut result)?;

    Ok(result)
}

/// Inspect a single sudoers file and its includes.
fn inspect_sudoers_file(
    path: &str,
    visited: &mut HashSet<String>,
    result: &mut SudoersInspectionResult,
) -> SmithResult<()> {
    // Avoid infinite recursion and duplicate file processing.
    if !visited.insert(path.to_string()) {
        return Ok(());
    }

    let contents = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) => {
            let status = if e.kind() == std::io::ErrorKind::NotFound {
                SudoersSourceStatus::Missing
            } else {
                SudoersSourceStatus::Unreadable
            };
            result.source_statuses.push((path.to_string(), status));
            result.incomplete = true;
            return Ok(());
        }
    };

    if contents.trim().is_empty() {
        result
            .source_statuses
            .push((path.to_string(), SudoersSourceStatus::Empty));
        return Ok(());
    }

    let mut file_complete = true;
    let mut has_include = false;

    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // Handle include directives safely.
        if let Some(rest) = trimmed.strip_prefix("@includedir") {
            has_include = true;
            let dir = rest.trim();
            if let Err(_e) = inspect_sudoers_dir(dir, visited, result) {
                file_complete = false;
                result.incomplete = true;
            }
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("@include") {
            has_include = true;
            let file = rest.trim();
            if let Err(_e) = inspect_sudoers_file(file, visited, result) {
                file_complete = false;
                result.incomplete = true;
            }
            continue;
        }

        // Detect unsupported alias directives.
        if trimmed.starts_with("User_Alias")
            || trimmed.starts_with("Host_Alias")
            || trimmed.starts_with("Runas_Alias")
            || trimmed.starts_with("Cmnd_Alias")
        {
            result.unsupported_directives.push(trimmed.to_string());
            result.incomplete = true;
            continue;
        }

        // Parse regular rule lines.
        match parse_sudoers_line(trimmed, path) {
            Some(ParsedSudoLine::RegularRule(rule)) => {
                result.rules.push(rule);
            }
            Some(ParsedSudoLine::NegatedCommand(cmd)) => {
                result.negated_commands.push(cmd);
            }
            Some(ParsedSudoLine::UnsupportedDirective(directive)) => {
                result.unsupported_directives.push(directive);
                result.incomplete = true;
            }
            Some(ParsedSudoLine::NotARule) => {}
            None => {}
        }
    }

    if has_include && !file_complete {
        result.incomplete = true;
    }

    let status = if file_complete {
        SudoersSourceStatus::Inspected { complete: true }
    } else {
        SudoersSourceStatus::Inspected { complete: false }
    };
    result.source_statuses.push((path.to_string(), status));

    Ok(())
}

/// Inspect a sudoers include directory.
fn inspect_sudoers_dir(
    dir: &str,
    visited: &mut HashSet<String>,
    result: &mut SudoersInspectionResult,
) -> SmithResult<()> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => {
            let status = if e.kind() == std::io::ErrorKind::NotFound {
                SudoersSourceStatus::Missing
            } else {
                SudoersSourceStatus::Unreadable
            };
            result.source_statuses.push((dir.to_string(), status));
            result.incomplete = true;
            return Ok(());
        }
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        // Skip backup/edit files (common sudoers convention).
        if name.contains('~') || name.contains('.') {
            continue;
        }
        let path_str = path.to_str().unwrap_or("");
        if let Err(_e) = inspect_sudoers_file(path_str, visited, result) {
            result.incomplete = true;
        }
    }

    Ok(())
}

/// Parse a single sudoers rule line.
///
/// Returns `ParsedSudoLine` to distinguish regular rules, negated commands,
/// unsupported directives, and non-rule lines.
fn parse_sudoers_line(line: &str, source: &str) -> Option<ParsedSudoLine> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Some(ParsedSudoLine::NotARule);
    }

    // Detect unsupported alias directives - they must not be parsed as rules.
    if trimmed.starts_with("User_Alias")
        || trimmed.starts_with("Host_Alias")
        || trimmed.starts_with("Runas_Alias")
        || trimmed.starts_with("Cmnd_Alias")
    {
        return Some(ParsedSudoLine::UnsupportedDirective(trimmed.to_string()));
    }

    let mut parts = trimmed.split_whitespace();
    let target = parts.next()?;

    let rest: Vec<&str> = parts.collect();
    if rest.is_empty() {
        return Some(ParsedSudoLine::NotARule);
    }

    let hosts_and_run_as = rest[0];

    // Split `hosts=(run_as)` into hosts and optional run_as.
    let (hosts, run_as) = if let Some((host_part, run_as_part)) = hosts_and_run_as.split_once('=') {
        let hosts = vec![host_part.to_string()];
        let run_as = run_as_part
            .trim_start_matches('(')
            .trim_end_matches(')')
            .split(',')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect();
        (hosts, run_as)
    } else {
        (vec![hosts_and_run_as.to_string()], Vec::new())
    };

    // Remaining tokens are commands and options.
    let mut commands = Vec::new();
    let mut nopasswd = false;
    let mut has_negated = false;
    let mut negated_command = String::new();

    for token in &rest[1..] {
        let token = token.trim_end_matches(':');
        match token {
            "NOPASSWD" => nopasswd = true,
            "PASSWD" => nopasswd = false,
            "NOEXEC" | "EXEC" => {}
            neg if neg.starts_with('!') => {
                has_negated = true;
                negated_command = neg[1..].to_string();
            }
            _ => commands.push(token.to_string()),
        }
    }

    // If any command is negated, return a NegatedCommand instead of a regular rule.
    // Negated commands explicitly deny access and must not be represented as allowed.
    if has_negated {
        return Some(ParsedSudoLine::NegatedCommand(NegatedCommand {
            target: target.to_string(),
            command: negated_command,
            source: source.to_string(),
        }));
    }

    if commands.is_empty() {
        return Some(ParsedSudoLine::NotARule);
    }

    Some(ParsedSudoLine::RegularRule(SudoAccess::new(
        target, source, hosts, run_as, commands, nopasswd,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_sudoers_line_group_all() {
        let s = parse_sudoers_line("%sudo ALL=(ALL:ALL) ALL", "/etc/sudoers");
        assert!(matches!(s, Some(ParsedSudoLine::RegularRule(_))));
        if let Some(ParsedSudoLine::RegularRule(r)) = s {
            assert_eq!(r.target, "%sudo");
            assert!(r.is_group());
            assert!(r.all_commands());
            assert!(!r.nopasswd);
            assert_eq!(r.hosts, vec!["ALL"]);
        }
    }

    #[test]
    fn parse_sudoers_line_user_specific() {
        let s = parse_sudoers_line("alice ALL=(root) /usr/bin/apt", "/etc/sudoers.d/alice");
        assert!(matches!(s, Some(ParsedSudoLine::RegularRule(_))));
        if let Some(ParsedSudoLine::RegularRule(r)) = s {
            assert_eq!(r.target, "alice");
            assert!(!r.is_group());
            assert!(!r.all_commands());
            assert!(!r.nopasswd);
            assert_eq!(r.run_as, vec!["root"]);
            assert_eq!(r.commands, vec!["/usr/bin/apt".to_string()]);
        }
    }

    #[test]
    fn parse_sudoers_line_nopasswd() {
        let s = parse_sudoers_line("bob ALL=(ALL) NOPASSWD: ALL", "/etc/sudoers");
        assert!(matches!(s, Some(ParsedSudoLine::RegularRule(_))));
        if let Some(ParsedSudoLine::RegularRule(r)) = s {
            assert!(r.nopasswd);
            assert!(r.all_commands());
        }
    }

    #[test]
    fn parse_sudoers_line_negated_command() {
        let s = parse_sudoers_line("alice ALL=(root) !/usr/bin/apt", "/etc/sudoers");
        assert!(matches!(s, Some(ParsedSudoLine::NegatedCommand(_))));
        if let Some(ParsedSudoLine::NegatedCommand(cmd)) = s {
            assert_eq!(cmd.target, "alice");
            assert_eq!(cmd.command, "/usr/bin/apt");
            assert_eq!(cmd.source, "/etc/sudoers");
        }
    }

    #[test]
    fn parse_sudoers_line_negated_not_allowed() {
        // A negated command must NOT be represented as a RegularRule with
        // the command in the allowed list.
        let s = parse_sudoers_line("bob ALL=(ALL) !/bin/bash", "/etc/sudoers");
        match s {
            Some(ParsedSudoLine::NegatedCommand(cmd)) => {
                assert_eq!(cmd.command, "/bin/bash");
            }
            Some(ParsedSudoLine::RegularRule(rule)) => {
                panic!(
                    "Negated command !/bin/bash was incorrectly represented as allowed rule: {:?}",
                    rule.commands
                );
            }
            _ => panic!("Expected a negated command result"),
        }
    }

    #[test]
    fn parse_sudoers_line_comments_ignored() {
        assert!(matches!(
            parse_sudoers_line("# Defaults specification", "/etc/sudoers"),
            Some(ParsedSudoLine::NotARule)
        ));
        assert!(matches!(
            parse_sudoers_line("@includedir /etc/sudoers.d", "/etc/sudoers"),
            Some(ParsedSudoLine::NotARule)
        ));
        assert!(matches!(
            parse_sudoers_line("", "/etc/sudoers"),
            Some(ParsedSudoLine::NotARule)
        ));
    }

    #[test]
    fn parse_sudoers_line_no_commands() {
        // Just Defaults line - not a user rule.
        assert!(matches!(
            parse_sudoers_line("Defaults env_reset", "/etc/sudoers"),
            Some(ParsedSudoLine::NotARule)
        ));
    }

    #[test]
    fn parse_sudoers_line_alias_directives() {
        // User_Alias is unsupported and should not be parsed as a rule.
        let s = parse_sudoers_line("User_Alias ADMINS = alice, bob", "/etc/sudoers");
        assert!(
            matches!(s, Some(ParsedSudoLine::UnsupportedDirective(_))),
            "User_Alias should not parse as a rule, got: {:?}",
            s
        );

        // Host_Alias
        let s = parse_sudoers_line("Host_Alias SERVERS = server1, server2", "/etc/sudoers");
        assert!(
            matches!(s, Some(ParsedSudoLine::UnsupportedDirective(_))),
            "Host_Alias should not parse as a rule"
        );

        // Runas_Alias
        let s = parse_sudoers_line("Runas_Alias OP = root, operator", "/etc/sudoers");
        assert!(
            matches!(s, Some(ParsedSudoLine::UnsupportedDirective(_))),
            "Runas_Alias should not parse as a rule"
        );

        // Cmnd_Alias
        let s = parse_sudoers_line(
            "Cmnd_Alias PACKAGES = /usr/bin/apt, /usr/bin/dpkg",
            "/etc/sudoers",
        );
        assert!(
            matches!(s, Some(ParsedSudoLine::UnsupportedDirective(_))),
            "Cmnd_Alias should not parse as a rule"
        );
    }
}
