use och_core::OchError;

/// Default backtracking budget applied to `fancy-regex` fallback patterns to prevent ReDoS.
pub const DEFAULT_BACKTRACK_LIMIT: usize = 100_000;

/// Regex engine that prefers linear-time `regex` and transparently falls back to
/// `fancy-regex` (with a bounded backtrack limit) for Java-compatible lookarounds/backreferences.
#[derive(Debug, Clone)]
pub enum CompiledRegex {
    Linear(regex::Regex),
    Fancy(Box<fancy_regex::Regex>),
}

impl CompiledRegex {
    pub fn compile(pattern: &str) -> Result<Self, OchError> {
        Self::compile_with_limit(pattern, DEFAULT_BACKTRACK_LIMIT)
    }

    pub fn compile_with_limit(pattern: &str, backtrack_limit: usize) -> Result<Self, OchError> {
        if let Ok(re) = regex::Regex::new(pattern) {
            return Ok(Self::Linear(re));
        }
        let fancy = fancy_regex::RegexBuilder::new(pattern)
            .backtrack_limit(backtrack_limit)
            .build()
            .map_err(|e| OchError::invalid_input(format!("invalid regex '{pattern}': {e}")))?;
        Ok(Self::Fancy(Box::new(fancy)))
    }

    pub fn is_fancy_fallback(&self) -> bool {
        matches!(self, Self::Fancy(_))
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Linear(re) => re.as_str(),
            Self::Fancy(re) => re.as_str(),
        }
    }

    pub fn is_match(&self, text: &str) -> bool {
        match self {
            Self::Linear(re) => re.is_match(text),
            Self::Fancy(re) => re.is_match(text).unwrap_or(false),
        }
    }

    pub fn find_all(&self, text: &str, max_hits: usize) -> Vec<String> {
        if max_hits == 0 {
            return Vec::new();
        }
        match self {
            Self::Linear(re) => re
                .find_iter(text)
                .take(max_hits)
                .map(|m| m.as_str().to_string())
                .collect(),
            Self::Fancy(re) => {
                let mut hits = Vec::new();
                for res in re.find_iter(text) {
                    match res {
                        Ok(m) => {
                            hits.push(m.as_str().to_string());
                            if hits.len() >= max_hits {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                hits
            }
        }
    }

    pub fn replace_all(&self, text: &str, replacement: &str) -> String {
        match self {
            Self::Linear(re) => re.replace_all(text, replacement).into_owned(),
            Self::Fancy(re) => {
                let mut out = String::with_capacity(text.len());
                let mut last_end = 0usize;
                for res in re.captures_iter(text) {
                    let Ok(caps) = res else {
                        return text.to_string();
                    };
                    let Some(full) = caps.get(0) else {
                        continue;
                    };
                    out.push_str(&text[last_end..full.start()]);
                    let mut expanded = String::new();
                    caps.expand(replacement, &mut expanded);
                    out.push_str(&expanded);
                    last_end = full.end();
                }
                out.push_str(&text[last_end..]);
                out
            }
        }
    }
}
