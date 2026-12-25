use bytes::Bytes;
use dashmap::DashMap;
use http::{header, HeaderMap, HeaderValue, StatusCode};
use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const MAX_CACHE_ENTRIES: usize = 500;
const MAX_CACHE_BODY_BYTES: usize = 2 * 1024 * 1024; // 2 MB per item

#[derive(Clone)]
pub struct CachedResponse {
    pub status: StatusCode,
    pub content_type: Option<HeaderValue>,
    pub content_encoding: Option<HeaderValue>,
    pub body: Bytes,
    pub stored_at: Instant,
    pub ttl: Duration,
}

#[derive(Debug, Serialize)]
pub struct CacheStats {
    pub entries: usize,
    pub hits: u64,
    pub misses: u64,
}

pub struct HttpCache {
    store: DashMap<String, CachedResponse>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl HttpCache {
    pub fn new() -> Self {
        Self {
            store: DashMap::new(),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    pub fn is_request_cacheable(method: &str, headers: &HeaderMap) -> bool {
        if method != "GET" && method != "HEAD" {
            return false;
        }
        // Never cache authenticated or cookie-scoped requests
        if headers.contains_key(header::AUTHORIZATION) || headers.contains_key(header::COOKIE) {
            return false;
        }
        true
    }

    pub fn is_response_cacheable(status: StatusCode, headers: &HeaderMap, body_len: usize) -> bool {
        if status != StatusCode::OK || body_len == 0 || body_len > MAX_CACHE_BODY_BYTES {
            return false;
        }
        if headers.contains_key(header::SET_COOKIE) {
            return false;
        }
        if let Some(cc) = headers.get(header::CACHE_CONTROL).and_then(|v| v.to_str().ok()) {
            let lower = cc.to_lowercase();
            if lower.contains("no-store") || lower.contains("no-cache") || lower.contains("private") {
                return false;
            }
        }
        true
    }

    pub fn get(&self, key: &str) -> Option<CachedResponse> {
        if let Some(entry) = self.store.get(key) {
            if entry.stored_at.elapsed() <= entry.ttl {
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Some(entry.value().clone());
            }
            drop(entry);
            self.store.remove(key);
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        None
    }

    pub fn insert(&self, key: String, item: CachedResponse) {
        if self.store.len() >= MAX_CACHE_ENTRIES {
            // Simple eviction: prune expired first, otherwise drop one arbitrary key
            let now_keys: Vec<String> = self
                .store
                .iter()
                .filter(|e| e.stored_at.elapsed() > e.ttl)
                .map(|e| e.key().clone())
                .collect();
            for k in now_keys {
                self.store.remove(&k);
            }
            if self.store.len() >= MAX_CACHE_ENTRIES {
                if let Some(first) = self.store.iter().next().map(|e| e.key().clone()) {
                    self.store.remove(&first);
                }
            }
        }
        self.store.insert(key, item);
    }

    pub fn purge_all(&self) -> usize {
        let count = self.store.len();
        self.store.clear();
        count
    }

    pub fn stats(&self) -> CacheStats {
        CacheStats {
            entries: self.store.len(),
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_caches_authenticated_or_private_responses() {
        let mut req_h = HeaderMap::new();
        assert!(HttpCache::is_request_cacheable("GET", &req_h));
        req_h.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer abc"));
        assert!(!HttpCache::is_request_cacheable("GET", &req_h));

        let mut resp_h = HeaderMap::new();
        assert!(HttpCache::is_response_cacheable(StatusCode::OK, &resp_h, 128));
        resp_h.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, max-age=60"));
        assert!(!HttpCache::is_response_cacheable(StatusCode::OK, &resp_h, 128));
    }
}
