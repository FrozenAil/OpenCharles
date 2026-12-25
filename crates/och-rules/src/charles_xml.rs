use std::path::PathBuf;

use och_core::OchError;
use roxmltree::{Document, Node};
use serde::{Deserialize, Serialize};

use crate::matcher::{HeaderCondition, RuleMatcher};
use crate::model::{
    BreakpointRule, MapLocalRule, MapRemoteRule, RewriteAction, RewriteActionKind, RewritePhase,
    RewriteRule, RuleSetConfig, TextMatch,
};
use crate::ssl::LocationPattern;
use crate::throttle::{ThrottlePreset, ThrottleProfile};

/// Summary of a Charles XML tool configuration import.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CharlesImportReport {
    pub ssl_includes_imported: usize,
    pub ssl_excludes_imported: usize,
    pub map_local_imported: usize,
    pub map_remote_imported: usize,
    pub rewrite_sets_imported: usize,
    pub rewrite_actions_imported: usize,
    #[serde(default)]
    pub breakpoints_imported: usize,
    #[serde(default)]
    pub throttle_hosts_imported: usize,
    pub warnings: Vec<String>,
}

/// Imports Charles Proxy XML configuration files (`<sslProxying>`, `<sslLocations>`,
/// `<mapLocal>`, `<map>`/`<mapRemote>`, and `<rewrite>`).
pub fn import_charles_xml(xml: &str) -> Result<(RuleSetConfig, CharlesImportReport), OchError> {
    let doc = Document::parse(xml)
        .map_err(|e| OchError::invalid_input(format!("invalid Charles XML: {e}")))?;

    let mut cfg = RuleSetConfig::default();
    let mut report = CharlesImportReport::default();

    let root = doc.root_element();
    let sections: Vec<Node<'_, '_>> = if matches!(
        root.tag_name().name(),
        "sslProxying"
            | "sslLocations"
            | "mapLocal"
            | "map"
            | "mapRemote"
            | "rewrite"
            | "breakpoints"
            | "throttling"
    ) {
        vec![root]
    } else {
        root.children().filter(|n| n.is_element()).collect()
    };

    for node in sections {
        match node.tag_name().name() {
            "sslProxying" | "sslLocations" => {
                parse_ssl_section(node, &mut cfg, &mut report);
            }
            "mapLocal" => {
                parse_map_local_section(node, &mut cfg, &mut report);
            }
            "map" | "mapRemote" => {
                parse_map_remote_section(node, &mut cfg, &mut report);
            }
            "rewrite" => {
                parse_rewrite_section(node, &mut cfg, &mut report);
            }
            "breakpoints" => {
                parse_breakpoints_section(node, &mut cfg, &mut report);
            }
            "throttling" => {
                parse_throttling_section(node, &mut cfg, &mut report);
            }
            other => {
                report.warnings.push(format!(
                    "unsupported Charles XML section <{other}> at offset {}",
                    node.range().start
                ));
            }
        }
    }

    Ok((cfg, report))
}

fn parse_ssl_section(node: Node<'_, '_>, cfg: &mut RuleSetConfig, report: &mut CharlesImportReport) {
    if let Some(enabled) = child_bool(node, "enabled").or_else(|| child_bool(node, "toolEnabled")) {
        cfg.ssl_proxying.enabled = enabled;
    }

    for child in node.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "enabled" | "toolEnabled" => {}
            "locations" | "includeLocations" => {
                for loc_node in child.children().filter(|n| n.is_element()) {
                    if let Some(loc) = parse_location_node(loc_node) {
                        cfg.ssl_proxying.include.push(loc);
                        report.ssl_includes_imported += 1;
                    }
                }
            }
            "excludeLocations" => {
                for loc_node in child.children().filter(|n| n.is_element()) {
                    if let Some(loc) = parse_location_node(loc_node) {
                        cfg.ssl_proxying.exclude.push(loc);
                        report.ssl_excludes_imported += 1;
                    }
                }
            }
            other => {
                report.warnings.push(format!(
                    "unsupported SSL Proxying field <{other}> at offset {}",
                    child.range().start
                ));
            }
        }
    }
}

fn parse_map_local_section(
    node: Node<'_, '_>,
    cfg: &mut RuleSetConfig,
    report: &mut CharlesImportReport,
) {
    let tool_enabled = child_bool(node, "toolEnabled").unwrap_or(true);
    let mut seq = 1usize;

    for child in node.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "toolEnabled" => {}
            "mappings" => {
                for mapping in child.children().filter(|n| n.is_element()) {
                    if mapping.tag_name().name() != "mapLocalMapping" {
                        report.warnings.push(format!(
                            "unexpected Map Local entry <{}>",
                            mapping.tag_name().name()
                        ));
                        continue;
                    }
                    let enabled = tool_enabled && child_bool(mapping, "enabled").unwrap_or(true);
                    let matcher = child_elem(mapping, "sourceLocation")
                        .map(parse_source_matcher)
                        .unwrap_or_default();
                    let dest = child_text(mapping, "dest").map(PathBuf::from);
                    let case_sensitive = child_bool(mapping, "caseSensitive");
                    if case_sensitive == Some(true) {
                        report.warnings.push(
                            "Map Local <caseSensitive=true> is normalized to case-insensitive host matching"
                                .to_string(),
                        );
                    }
                    let name = matcher
                        .host
                        .clone()
                        .unwrap_or_else(|| format!("map-local-{seq}"));
                    cfg.map_local.push(MapLocalRule {
                        id: format!("charles-ml-{seq}"),
                        name,
                        enabled,
                        matcher,
                        local_path: dest,
                        inline_body: None,
                        inline_body_b64: None,
                        status: 200,
                        content_type: None,
                        headers: Vec::new(),
                    });
                    report.map_local_imported += 1;
                    seq += 1;
                }
            }
            other => {
                report.warnings.push(format!(
                    "unsupported Map Local field <{other}> at offset {}",
                    child.range().start
                ));
            }
        }
    }
}

fn parse_map_remote_section(
    node: Node<'_, '_>,
    cfg: &mut RuleSetConfig,
    report: &mut CharlesImportReport,
) {
    let tool_enabled = child_bool(node, "toolEnabled").unwrap_or(true);
    let mut seq = 1usize;

    for child in node.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "toolEnabled" => {}
            "mappings" => {
                for mapping in child.children().filter(|n| n.is_element()) {
                    if mapping.tag_name().name() != "mapMapping" {
                        report.warnings.push(format!(
                            "unexpected Map Remote entry <{}>",
                            mapping.tag_name().name()
                        ));
                        continue;
                    }
                    let enabled = tool_enabled && child_bool(mapping, "enabled").unwrap_or(true);
                    let matcher = child_elem(mapping, "sourceLocation")
                        .map(parse_source_matcher)
                        .unwrap_or_default();
                    let dest_node = child_elem(mapping, "destLocation");
                    let dest_scheme = dest_node.and_then(|n| child_text(n, "protocol"));
                    let dest_host = dest_node.and_then(|n| child_text(n, "host"));
                    let dest_port = dest_node.and_then(|n| child_u16(n, "port"));
                    let dest_path = dest_node.and_then(|n| child_text(n, "path"));
                    let dest_query = dest_node.and_then(|n| child_text(n, "query"));
                    let preserve_host = child_bool(mapping, "preserveHostHeader").unwrap_or(false);
                    let name = matcher
                        .host
                        .clone()
                        .unwrap_or_else(|| format!("map-remote-{seq}"));
                    cfg.map_remote.push(MapRemoteRule {
                        id: format!("charles-mr-{seq}"),
                        name,
                        enabled,
                        matcher,
                        dest_scheme,
                        dest_host,
                        dest_port,
                        dest_path,
                        dest_query,
                        preserve_host,
                        preserve_header_case: true,
                    });
                    report.map_remote_imported += 1;
                    seq += 1;
                }
            }
            other => {
                report.warnings.push(format!(
                    "unsupported Map Remote field <{other}> at offset {}",
                    child.range().start
                ));
            }
        }
    }
}

fn parse_rewrite_section(
    node: Node<'_, '_>,
    cfg: &mut RuleSetConfig,
    report: &mut CharlesImportReport,
) {
    let tool_enabled = child_bool(node, "toolEnabled").unwrap_or(true);
    let mut seq = 1usize;

    for child in node.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "toolEnabled" => {}
            "sets" => {
                for set_node in child.children().filter(|n| n.is_element()) {
                    if set_node.tag_name().name() != "rewriteSet" {
                        report.warnings.push(format!(
                            "unexpected Rewrite entry <{}>",
                            set_node.tag_name().name()
                        ));
                        continue;
                    }
                    let active = tool_enabled && child_bool(set_node, "active").unwrap_or(true);
                    let name = child_text(set_node, "name")
                        .unwrap_or_else(|| format!("rewrite-set-{seq}"));

                    let mut matchers = Vec::new();
                    if let Some(hosts_node) = child_elem(set_node, "hosts") {
                        for loc in hosts_node.children().filter(|n| n.is_element()) {
                            matchers.push(parse_source_matcher(loc));
                        }
                    }
                    if matchers.is_empty() {
                        matchers.push(RuleMatcher::default());
                    }

                    let mut actions = Vec::new();
                    if let Some(rules_node) = child_elem(set_node, "rules") {
                        for rn in rules_node.children().filter(|n| n.is_element()) {
                            if rn.tag_name().name() != "rewriteRule" {
                                report.warnings.push(format!(
                                    "unsupported rewrite rule tag <{}>",
                                    rn.tag_name().name()
                                ));
                                continue;
                            }
                            if let Some(action) = parse_rewrite_rule_node(rn, report) {
                                actions.push(action);
                                report.rewrite_actions_imported += 1;
                            }
                        }
                    }

                    for (idx, matcher) in matchers.into_iter().enumerate() {
                        let id = if idx == 0 {
                            format!("charles-rw-{seq}")
                        } else {
                            format!("charles-rw-{seq}-{idx}")
                        };
                        cfg.rewrite.push(RewriteRule {
                            id,
                            name: name.clone(),
                            enabled: active,
                            matcher,
                            actions: actions.clone(),
                        });
                    }
                    report.rewrite_sets_imported += 1;
                    seq += 1;
                }
            }
            other => {
                report.warnings.push(format!(
                    "unsupported Rewrite field <{other}> at offset {}",
                    child.range().start
                ));
            }
        }
    }
}

fn parse_rewrite_rule_node(
    node: Node<'_, '_>,
    report: &mut CharlesImportReport,
) -> Option<RewriteAction> {
    let enabled = child_bool(node, "active").or_else(|| child_bool(node, "enabled")).unwrap_or(true);
    let match_req = child_bool(node, "matchRequest").unwrap_or(false);
    let match_res = child_bool(node, "matchResponse").unwrap_or(false);
    let phase = match (match_req, match_res) {
        (true, true) => RewritePhase::Both,
        (true, false) => RewritePhase::Request,
        (false, true) => RewritePhase::Response,
        (false, false) => RewritePhase::Both,
    };

    let rule_type = child_text(node, "ruleType")?;
    let match_header = child_text(node, "matchHeader").unwrap_or_default();
    let match_value = child_text(node, "matchValue");
    let match_value_regex = child_bool(node, "matchValueRegex").unwrap_or(false);
    let new_header = child_text(node, "newHeader");
    let new_value = child_text(node, "newValue").unwrap_or_default();

    let value_match = match_value.map(|pattern| TextMatch {
        pattern,
        is_regex: match_value_regex,
    });

    let action = match rule_type.to_ascii_uppercase().as_str() {
        "1" | "ADD_HEADER" => RewriteActionKind::AddHeader {
            name: new_header.unwrap_or(match_header),
            value: new_value,
        },
        "2" | "MODIFY_HEADER" => RewriteActionKind::ModifyHeader {
            name: match_header,
            value_match,
            new_name: new_header.filter(|s| !s.is_empty()),
            new_value,
        },
        "3" | "REMOVE_HEADER" => RewriteActionKind::RemoveHeader {
            name: if match_header.is_empty() {
                "*".to_string()
            } else {
                match_header
            },
        },
        "4" | "HOST" => RewriteActionKind::SetHost { host: new_value },
        "5" | "PATH" => RewriteActionKind::RewritePath {
            match_spec: value_match.unwrap_or(TextMatch {
                pattern: ".*".to_string(),
                is_regex: true,
            }),
            replace_with: new_value,
        },
        "6" | "URL" => {
            report.warnings.push(
                "Charles rewrite ruleType=URL (6) mapped to RewritePath; scheme/host changes should use Map Remote"
                    .to_string(),
            );
            RewriteActionKind::RewritePath {
                match_spec: value_match.unwrap_or(TextMatch {
                    pattern: ".*".to_string(),
                    is_regex: true,
                }),
                replace_with: new_value,
            }
        }
        "7" | "BODY" => RewriteActionKind::RewriteBody {
            match_spec: value_match.unwrap_or(TextMatch {
                pattern: ".*".to_string(),
                is_regex: true,
            }),
            replace_with: new_value,
        },
        "8" | "ADD_QUERY_PARAM" => RewriteActionKind::SetQueryParam {
            name: new_header.unwrap_or(match_header),
            value: new_value,
        },
        "9" | "MODIFY_QUERY_PARAM" => RewriteActionKind::ModifyQueryParam {
            name: match_header,
            value_match,
            new_value,
        },
        "10" | "REMOVE_QUERY_PARAM" => RewriteActionKind::RemoveQueryParam { name: match_header },
        "11" | "RESPONSE_STATUS" => {
            let from = value_match
                .as_ref()
                .and_then(|vm| vm.pattern.trim().parse::<u16>().ok());
            let to = new_value.trim().parse::<u16>().unwrap_or(200);
            RewriteActionKind::SetStatusCode { from, to }
        }
        other => {
            report.warnings.push(format!(
                "unsupported Charles rewrite ruleType '{other}' at offset {}",
                node.range().start
            ));
            return None;
        }
    };

    Some(RewriteAction {
        phase,
        enabled,
        action,
    })
}

fn parse_location_node(node: Node<'_, '_>) -> Option<LocationPattern> {
    let inner = if node.tag_name().name() == "locationMatch" {
        child_elem(node, "location").unwrap_or(node)
    } else {
        node
    };
    let host = child_text(inner, "host")?;
    let port = child_u16(inner, "port");
    Some(LocationPattern::new(host, port))
}

fn parse_source_matcher(node: Node<'_, '_>) -> RuleMatcher {
    let inner = if node.tag_name().name() == "locationMatch" {
        child_elem(node, "location").unwrap_or(node)
    } else {
        node
    };
    let scheme = child_text(inner, "protocol");
    let host = child_text(inner, "host");
    let port = child_u16(inner, "port");
    let path = child_text(inner, "path");
    let query = child_text(inner, "query");
    let header = child_text(inner, "matchHeader").map(|name| HeaderCondition {
        name,
        value_pattern: None,
        is_regex: false,
    });
    RuleMatcher {
        scheme,
        host,
        port,
        method: None,
        path,
        path_is_regex: false,
        query,
        header,
        body_contains: None,
        body_regex: None,
    }
}

fn parse_breakpoints_section(
    node: Node<'_, '_>,
    cfg: &mut RuleSetConfig,
    report: &mut CharlesImportReport,
) {
    let tool_enabled = child_bool(node, "toolEnabled").unwrap_or(false);
    if tool_enabled {
        cfg.breakpoints_enabled = true;
    }
    let mut seq = 1usize;
    for child in node.children().filter(|n| n.is_element()) {
        if child.tag_name().name() != "breakpoints" && child.tag_name().name() != "locations" {
            continue;
        }
        for bp in child.children().filter(|n| n.is_element()) {
            let enabled = child_bool(bp, "enabled").unwrap_or(true);
            let intercept_request = child_bool(bp, "request").unwrap_or(true);
            let intercept_response = child_bool(bp, "response").unwrap_or(false);
            let matcher = child_elem(bp, "location")
                .map(parse_source_matcher)
                .unwrap_or_else(|| parse_source_matcher(bp));
            let name = matcher
                .host
                .clone()
                .unwrap_or_else(|| format!("breakpoint-{seq}"));
            cfg.breakpoints.push(BreakpointRule {
                id: format!("charles-bp-{seq}"),
                name,
                enabled,
                matcher,
                intercept_request,
                intercept_response,
                timeout_secs: None,
                on_timeout: None,
            });
            report.breakpoints_imported += 1;
            seq += 1;
        }
    }
}

fn parse_throttling_section(
    node: Node<'_, '_>,
    cfg: &mut RuleSetConfig,
    report: &mut CharlesImportReport,
) {
    if let Some(enabled) = child_bool(node, "toolEnabled").or_else(|| child_bool(node, "enabled")) {
        cfg.throttle.enabled = enabled;
    }
    if let Some(only_sel) = child_bool(node, "onlySelectedHosts") {
        cfg.throttle.only_selected_hosts = only_sel;
    }
    let down = child_text(node, "bandwidthDown").and_then(|s| s.parse::<u64>().ok());
    let up = child_text(node, "bandwidthUp").and_then(|s| s.parse::<u64>().ok());
    let latency = child_text(node, "roundTrip")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    if down.is_some() || up.is_some() || latency > 0 {
        cfg.throttle.default_profile = ThrottleProfile {
            preset: ThrottlePreset::Custom,
            downlink_kbps: down,
            uplink_kbps: up,
            latency_ms: latency,
            jitter_ms: 0,
        };
    }
    for child in node.children().filter(|n| n.is_element()) {
        if child.tag_name().name() != "hosts" {
            continue;
        }
        for loc_node in child.children().filter(|n| n.is_element()) {
            if let Some(loc) = parse_location_node(loc_node) {
                cfg.throttle.selected_hosts.push(loc);
                report.throttle_hosts_imported += 1;
            }
        }
    }
}

fn child_elem<'a, 'input>(node: Node<'a, 'input>, tag: &str) -> Option<Node<'a, 'input>> {
    node.children()
        .find(|n| n.is_element() && n.tag_name().name() == tag)
}

fn child_text(node: Node<'_, '_>, tag: &str) -> Option<String> {
    child_elem(node, tag)
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn child_bool(node: Node<'_, '_>, tag: &str) -> Option<bool> {
    match child_text(node, tag)?.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Some(true),
        "false" | "0" | "no" => Some(false),
        _ => None,
    }
}

fn child_u16(node: Node<'_, '_>, tag: &str) -> Option<u16> {
    child_text(node, tag)?.parse::<u16>().ok()
}
