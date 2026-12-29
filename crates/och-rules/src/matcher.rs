use globset::{Glob, GlobBuilder, GlobMatcher};
use och_core::{HeaderPair, OchError};
use serde::{Deserialize, Serialize};

use crate::regex_router::CompiledRegex;

/// Header presence / value matching condition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderCondition {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_pattern: Option<String>,
    #[serde(default)]
    pub is_regex: bool,
}

/// Serializable declarative matcher shared by Map Local, Map Remote, and Rewrite rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleMatcher {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default)]
    pub path_is_regex: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<HeaderCondition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_contains: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_regex: Option<String>,
}

/// Input view evaluated against a [`CompiledMatcher`].
pub struct RequestMatchInput<'a> {
    pub scheme: &'a str,
    pub method: &'a str,
    pub host: &'a str,
    pub port: u16,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a [HeaderPair],
    pub body: Option<&'a str>,
}

enum HostPattern {
    Glob(GlobMatcher),
    Regex(CompiledRegex),
}

enum PathPattern {
    Glob(GlobMatcher),
    Regex(CompiledRegex),
}

enum QueryPattern {
    Substring(String),
    Glob(GlobMatcher),
    Regex(CompiledRegex),
}

enum HeaderValuePattern {
    Contains(String),
    Regex(CompiledRegex),
}

/// Pre-compiled representation of [`RuleMatcher`] for wait-free hot-path evaluation.
pub struct CompiledMatcher {
    scheme: Option<String>,
    host: Option<HostPattern>,
    port: Option<u16>,
    methods: Vec<String>,
    path: Option<PathPattern>,
    query: Option<QueryPattern>,
    header_name_lower: Option<String>,
    header_value: Option<HeaderValuePattern>,
    body_contains: Option<String>,
    body_regex: Option<CompiledRegex>,
}

impl CompiledMatcher {
    pub fn compile(raw: &RuleMatcher) -> Result<Self, OchError> {
        let scheme = raw
            .scheme
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "*")
            .map(str::to_ascii_lowercase);

        let host = match raw
            .host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "*")
        {
            None => None,
            Some(pat) => {
                if let Some(re_pat) = pat.strip_prefix("regex:") {
                    Some(HostPattern::Regex(CompiledRegex::compile(re_pat)?))
                } else {
                    let norm = normalize_host(pat);
                    let glob = GlobBuilder::new(&norm)
                        .case_insensitive(true)
                        .build()
                        .map_err(|e| OchError::config(format!("invalid host glob '{pat}': {e}")))?;
                    Some(HostPattern::Glob(glob.compile_matcher()))
                }
            }
        };

        let methods = raw
            .method
            .as_deref()
            .map(|m| {
                m.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && *s != "*")
                    .map(str::to_ascii_uppercase)
                    .collect()
            })
            .unwrap_or_default();

        let path = match raw
            .path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "*")
        {
            None => None,
            Some(pat) => {
                if raw.path_is_regex {
                    Some(PathPattern::Regex(CompiledRegex::compile(pat)?))
                } else if let Some(re_pat) = pat.strip_prefix("regex:") {
                    Some(PathPattern::Regex(CompiledRegex::compile(re_pat)?))
                } else {
                    let glob = Glob::new(pat)
                        .map_err(|e| OchError::config(format!("invalid path glob '{pat}': {e}")))?;
                    Some(PathPattern::Glob(glob.compile_matcher()))
                }
            }
        };

        let query = match raw
            .query
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "*")
        {
            None => None,
            Some(pat) => {
                if let Some(re_pat) = pat.strip_prefix("regex:") {
                    Some(QueryPattern::Regex(CompiledRegex::compile(re_pat)?))
                } else if pat.contains('*') || pat.contains('?') {
                    let glob = Glob::new(pat).map_err(|e| {
                        OchError::config(format!("invalid query glob '{pat}': {e}"))
                    })?;
                    Some(QueryPattern::Glob(glob.compile_matcher()))
                } else {
                    Some(QueryPattern::Substring(pat.to_string()))
                }
            }
        };

        let (header_name_lower, header_value) = match &raw.header {
            None => (None, None),
            Some(cond) => {
                let name = cond.name.trim().to_ascii_lowercase();
                if name.is_empty() {
                    (None, None)
                } else {
                    let val_pat = match cond
                        .value_pattern
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        None => None,
                        Some(vp) if cond.is_regex => {
                            Some(HeaderValuePattern::Regex(CompiledRegex::compile(vp)?))
                        }
                        Some(vp) => Some(HeaderValuePattern::Contains(vp.to_string())),
                    };
                    (Some(name), val_pat)
                }
            }
        };

        let body_contains = raw
            .body_contains
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let body_regex = match raw
            .body_regex
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            Some(pat) => Some(CompiledRegex::compile(pat)?),
            None => None,
        };

        Ok(Self {
            scheme,
            host,
            port: raw.port,
            methods,
            path,
            query,
            header_name_lower,
            header_value,
            body_contains,
            body_regex,
        })
    }

    pub fn requires_body(&self) -> bool {
        self.body_contains.is_some() || self.body_regex.is_some()
    }

    pub fn is_host_port_only(&self) -> bool {
        self.methods.is_empty()
            && self.path.is_none()
            && self.query.is_none()
            && self.header_name_lower.is_none()
            && self.body_contains.is_none()
            && self.body_regex.is_none()
    }

    pub fn matches_connect_host_port(&self, scheme: &str, host: &str, port: u16) -> bool {
        if let Some(ref s) = self.scheme
            && !scheme.eq_ignore_ascii_case(s)
        {
            return false;
        }
        if let Some(p) = self.port
            && port != p
        {
            return false;
        }
        if let Some(ref host_pat) = self.host {
            let norm_host = normalize_host(host);
            let ok = match host_pat {
                HostPattern::Glob(g) => g.is_match(&norm_host),
                HostPattern::Regex(re) => re.is_match(&norm_host),
            };
            if !ok {
                return false;
            }
        }
        true
    }

    pub fn matches(&self, input: &RequestMatchInput<'_>) -> bool {
        if let Some(ref scheme) = self.scheme
            && !input.scheme.eq_ignore_ascii_case(scheme)
        {
            return false;
        }
        if let Some(port) = self.port
            && input.port != port
        {
            return false;
        }
        if !self.methods.is_empty()
            && !self
                .methods
                .iter()
                .any(|m| input.method.eq_ignore_ascii_case(m))
        {
            return false;
        }
        if let Some(ref host_pat) = self.host {
            let norm_host = normalize_host(input.host);
            let ok = match host_pat {
                HostPattern::Glob(g) => g.is_match(&norm_host),
                HostPattern::Regex(re) => re.is_match(&norm_host),
            };
            if !ok {
                return false;
            }
        }
        if let Some(ref path_pat) = self.path {
            let ok = match path_pat {
                PathPattern::Glob(g) => g.is_match(input.path),
                PathPattern::Regex(re) => re.is_match(input.path),
            };
            if !ok {
                return false;
            }
        }
        if let Some(ref query_pat) = self.query {
            let ok = match query_pat {
                QueryPattern::Substring(sub) => input.query.contains(sub.as_str()),
                QueryPattern::Glob(g) => g.is_match(input.query),
                QueryPattern::Regex(re) => re.is_match(input.query),
            };
            if !ok {
                return false;
            }
        }
        if let Some(ref h_name) = self.header_name_lower {
            let matched = input.headers.iter().any(|pair| {
                if !pair.name.eq_ignore_ascii_case(h_name) {
                    return false;
                }
                match &self.header_value {
                    None => true,
                    Some(HeaderValuePattern::Contains(sub)) => pair.value.contains(sub.as_str()),
                    Some(HeaderValuePattern::Regex(re)) => re.is_match(&pair.value),
                }
            });
            if !matched {
                return false;
            }
        }
        if let Some(ref needle) = self.body_contains {
            let Some(body) = input.body else {
                return false;
            };
            if !body.contains(needle.as_str()) {
                return false;
            }
        }
        if let Some(ref re) = self.body_regex {
            let Some(body) = input.body else {
                return false;
            };
            if !re.is_match(body) {
                return false;
            }
        }
        true
    }
}

pub(crate) fn normalize_host(host: &str) -> String {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.trim_end_matches('.').to_ascii_lowercase()
}
