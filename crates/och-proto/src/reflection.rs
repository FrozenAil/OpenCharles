use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use och_core::OchError;
use parking_lot::Mutex;
use prost::Message;
use prost_reflect::DescriptorPool;
use prost_types::FileDescriptorProto;
use tokio::sync::Notify;

pub const REFLECTION_V1_PATH: &str = "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo";
pub const REFLECTION_V1ALPHA_PATH: &str =
    "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo";
pub const REFLECTION_POSITIVE_TTL: Duration = Duration::from_secs(10 * 60);
pub const REFLECTION_NEGATIVE_TTL: Duration = Duration::from_secs(60);
pub const REFLECTION_MAX_DEPTH: usize = 32;
pub const REFLECTION_TIMEOUT: Duration = Duration::from_secs(3);

/// Wire-compatible `ServerReflectionRequest` across both `v1` and `v1alpha`.
#[derive(Clone, PartialEq, Message)]
pub struct ServerReflectionRequest {
    #[prost(string, tag = "1")]
    pub host: String,
    #[prost(string, optional, tag = "3")]
    pub file_by_filename: Option<String>,
    #[prost(string, optional, tag = "4")]
    pub file_containing_symbol: Option<String>,
}

/// Wire-compatible `ServerReflectionResponse` across both `v1` and `v1alpha`.
#[derive(Clone, PartialEq, Message)]
pub struct ServerReflectionResponse {
    #[prost(string, tag = "1")]
    pub valid_host: String,
    #[prost(message, optional, tag = "4")]
    pub file_descriptor_response: Option<FileDescriptorResponse>,
    #[prost(message, optional, tag = "7")]
    pub error_response: Option<ErrorResponse>,
}

#[derive(Clone, PartialEq, Message)]
pub struct FileDescriptorResponse {
    #[prost(bytes = "vec", repeated, tag = "1")]
    pub file_descriptor_proto: Vec<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ErrorResponse {
    #[prost(int32, tag = "1")]
    pub error_code: i32,
    #[prost(string, tag = "2")]
    pub error_message: String,
}

/// Outcome of a single gRPC Server Reflection RPC exchange.
#[derive(Debug, Clone)]
pub struct ReflectionRpcReply {
    pub grpc_status: i32,
    pub responses: Vec<ServerReflectionResponse>,
}

/// Network abstraction injected by `och-host` so `och-proto` stays zero-network.
#[async_trait]
pub trait ReflectionTransport: Send + Sync {
    async fn call_reflection(
        &self,
        authority: &str,
        reflection_path: &str,
        requests: Vec<ServerReflectionRequest>,
        timeout: Duration,
    ) -> Result<ReflectionRpcReply, OchError>;
}

enum CacheEntry {
    Positive {
        pool: Arc<DescriptorPool>,
        expires_at: Instant,
    },
    Negative {
        expires_at: Instant,
    },
}

struct CacheState {
    entries: HashMap<(String, String), CacheEntry>,
    inflight: HashMap<(String, String), Arc<Notify>>,
}

/// Bounded TTL cache + `v1` -> `v1alpha` fallback client for gRPC Server Reflection.
pub struct ReflectionCache {
    transport: Mutex<Option<Arc<dyn ReflectionTransport>>>,
    state: Mutex<CacheState>,
    positive_ttl: Duration,
    negative_ttl: Duration,
}

impl Default for ReflectionCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ReflectionCache {
    pub fn new() -> Self {
        Self {
            transport: Mutex::new(None),
            state: Mutex::new(CacheState {
                entries: HashMap::new(),
                inflight: HashMap::new(),
            }),
            positive_ttl: REFLECTION_POSITIVE_TTL,
            negative_ttl: REFLECTION_NEGATIVE_TTL,
        }
    }

    pub fn with_ttls(mut self, positive_ttl: Duration, negative_ttl: Duration) -> Self {
        self.positive_ttl = positive_ttl;
        self.negative_ttl = negative_ttl;
        self
    }

    pub fn set_transport(&self, transport: Arc<dyn ReflectionTransport>) {
        *self.transport.lock() = Some(transport);
    }

    /// Non-blocking positive cache lookup for `(authority, symbol)`.
    pub fn get_cached_pool(&self, authority: &str, symbol: &str) -> Option<Arc<DescriptorPool>> {
        let key = normalize_key(authority, symbol);
        let mut st = self.state.lock();
        match st.entries.get(&key) {
            Some(CacheEntry::Positive { pool, expires_at }) if *expires_at > Instant::now() => {
                Some(Arc::clone(pool))
            }
            Some(CacheEntry::Positive { .. }) | Some(CacheEntry::Negative { .. }) => {
                if let Some(CacheEntry::Negative { expires_at }) = st.entries.get(&key)
                    && *expires_at > Instant::now()
                {
                    return None;
                }
                st.entries.remove(&key);
                None
            }
            None => None,
        }
    }

    /// Resolves descriptors for `(authority, symbol)` using positive/negative caching,
    /// in-flight deduplication, `v1` -> `v1alpha` fallback, and transitive dependency recursion.
    pub async fn resolve_symbol(
        &self,
        authority: &str,
        symbol: &str,
    ) -> Option<Arc<DescriptorPool>> {
        let transport = self.transport.lock().clone()?;
        let key = normalize_key(authority, symbol);

        loop {
            let wait_notify = {
                let mut st = self.state.lock();
                if let Some(entry) = st.entries.get(&key) {
                    match entry {
                        CacheEntry::Positive { pool, expires_at }
                            if *expires_at > Instant::now() =>
                        {
                            return Some(Arc::clone(pool));
                        }
                        CacheEntry::Negative { expires_at } if *expires_at > Instant::now() => {
                            return None;
                        }
                        _ => {
                            st.entries.remove(&key);
                        }
                    }
                }
                if let Some(notify) = st.inflight.get(&key) {
                    Some(Arc::clone(notify))
                } else {
                    st.inflight.insert(key.clone(), Arc::new(Notify::new()));
                    None
                }
            };

            if let Some(notify) = wait_notify {
                notify.notified().await;
                continue;
            }
            break;
        }

        let res = fetch_with_fallback(&*transport, authority, symbol).await;
        let notify = {
            let mut st = self.state.lock();
            match &res {
                Some(pool) => {
                    st.entries.insert(
                        key.clone(),
                        CacheEntry::Positive {
                            pool: Arc::clone(pool),
                            expires_at: Instant::now() + self.positive_ttl,
                        },
                    );
                }
                None => {
                    st.entries.insert(
                        key.clone(),
                        CacheEntry::Negative {
                            expires_at: Instant::now() + self.negative_ttl,
                        },
                    );
                }
            }
            st.inflight.remove(&key)
        };
        if let Some(n) = notify {
            n.notify_waiters();
        }
        res
    }
}

async fn fetch_with_fallback(
    transport: &dyn ReflectionTransport,
    authority: &str,
    symbol: &str,
) -> Option<Arc<DescriptorPool>> {
    let deadline = Instant::now() + REFLECTION_TIMEOUT;
    let init_req = vec![ServerReflectionRequest {
        host: authority.to_string(),
        file_by_filename: None,
        file_containing_symbol: Some(symbol.to_string()),
    }];

    let (reflection_path, first_reply) = match transport
        .call_reflection(authority, REFLECTION_V1_PATH, init_req.clone(), REFLECTION_TIMEOUT)
        .await
    {
        Ok(rep) if rep.grpc_status == 12 => {
            // v1 UNIMPLEMENTED -> fall back cleanly to v1alpha.
            let remaining = deadline.saturating_duration_since(Instant::now());
            let rep2 = transport
                .call_reflection(authority, REFLECTION_V1ALPHA_PATH, init_req, remaining)
                .await
                .ok()?;
            (REFLECTION_V1ALPHA_PATH, rep2)
        }
        Ok(rep) => (REFLECTION_V1_PATH, rep),
        Err(_) => return None,
    };

    if first_reply.grpc_status != 0 {
        return None;
    }

    let mut files_by_name: HashMap<String, Vec<u8>> = HashMap::new();
    let mut deps_queue: VecDeque<(String, usize)> = VecDeque::new();
    let mut requested: HashSet<String> = HashSet::new();

    collect_descriptor_bytes(&first_reply.responses, &mut files_by_name, &mut deps_queue, &mut requested, 0);

    while let Some((dep, depth)) = deps_queue.pop_front() {
        if files_by_name.contains_key(&dep) || depth >= REFLECTION_MAX_DEPTH {
            continue;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let req = vec![ServerReflectionRequest {
            host: authority.to_string(),
            file_by_filename: Some(dep.clone()),
            file_containing_symbol: None,
        }];
        if let Ok(reply) = transport
            .call_reflection(authority, reflection_path, req, remaining)
            .await
            && reply.grpc_status == 0
        {
            collect_descriptor_bytes(&reply.responses, &mut files_by_name, &mut deps_queue, &mut requested, depth + 1);
        }
    }

    if files_by_name.is_empty() {
        return None;
    }

    let mut pool = DescriptorPool::global();
    // Iteratively decode files once their dependencies are satisfied.
    let mut remaining: Vec<FileDescriptorProto> = files_by_name
        .values()
        .filter_map(|raw| FileDescriptorProto::decode(raw.as_slice()).ok())
        .collect();
    let mut progress = true;
    while progress && !remaining.is_empty() {
        progress = false;
        let mut next = Vec::new();
        for fdp in remaining {
            if pool.add_file_descriptor_proto(fdp.clone()).is_ok() {
                progress = true;
            } else {
                next.push(fdp);
            }
        }
        remaining = next;
    }
    Some(Arc::new(pool))
}

fn collect_descriptor_bytes(
    responses: &[ServerReflectionResponse],
    files_by_name: &mut HashMap<String, Vec<u8>>,
    deps_queue: &mut VecDeque<(String, usize)>,
    requested: &mut HashSet<String>,
    depth: usize,
) {
    for resp in responses {
        let Some(ref fd_resp) = resp.file_descriptor_response else {
            continue;
        };
        for raw in &fd_resp.file_descriptor_proto {
            let Ok(fdp) = FileDescriptorProto::decode(raw.as_slice()) else {
                continue;
            };
            let name = fdp.name.clone().unwrap_or_default();
            if name.is_empty() || files_by_name.contains_key(&name) {
                continue;
            }
            for dep in &fdp.dependency {
                if !dep.starts_with("google/protobuf/") && requested.insert(dep.clone()) {
                    deps_queue.push_back((dep.clone(), depth + 1));
                }
            }
            files_by_name.insert(name, raw.clone());
        }
    }
}

fn normalize_key(authority: &str, symbol: &str) -> (String, String) {
    (
        authority.trim().to_ascii_lowercase(),
        symbol.trim_start_matches('.').to_string(),
    )
}
