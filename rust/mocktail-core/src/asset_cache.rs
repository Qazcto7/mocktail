//! Concurrent, zero-allocation-on-hit Android asset path resolver & cache.
//!
//! Uses a `RwLock` + zero-dependency `FxHash` two-level map `(root -> (requested -> resolved))`
//! so concurrent `AAssetManager_open` calls across Roblox worker threads never block each
//! other on an exclusive mutex and perform zero heap allocations on cache hits.

use std::collections::HashMap;
use std::ffi::{c_char, c_int, CStr};
use std::hash::{BuildHasherDefault, Hasher};
use std::path::Path;
use std::sync::{OnceLock, RwLock};

const MAX_CACHED_ASSET_PATHS: usize = 5 * 1024;

#[derive(Default)]
struct FxHasher {
    hash: u64,
}

impl FxHasher {
    const K: u64 = 0x517c_c1b7_2722_0a95;
    #[inline]
    fn add_word(&mut self, word: u64) {
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(Self::K);
    }
}

impl Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.hash
    }
    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 {
            let chunk = u64::from_ne_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
            self.add_word(chunk);
            bytes = &bytes[8..];
        }
        if bytes.len() >= 4 {
            let chunk = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64;
            self.add_word(chunk);
            bytes = &bytes[4..];
        }
        for &b in bytes {
            self.add_word(b as u64);
        }
    }
}

type FxHashMap<K, V> = HashMap<K, V, BuildHasherDefault<FxHasher>>;

struct AssetCacheState {
    by_root: FxHashMap<String, FxHashMap<String, String>>,
    total_entries: usize,
}

impl AssetCacheState {
    fn new() -> Self {
        Self {
            by_root: FxHashMap::default(),
            total_entries: 0,
        }
    }

    fn lookup(&self, root: &str, requested: &str) -> Option<&str> {
        self.by_root
            .get(root)
            .and_then(|inner| inner.get(requested))
            .map(String::as_str)
    }

    fn insert(&mut self, root: &str, requested: &str, resolved: String) {
        if self.total_entries >= MAX_CACHED_ASSET_PATHS {
            // Evict one bucket entry cleanly to stay bounded.
            'evict: for inner in self.by_root.values_mut() {
                if let Some(key) = inner.keys().next().cloned() {
                    if inner.remove(&key).is_some() {
                        self.total_entries = self.total_entries.saturating_sub(1);
                        break 'evict;
                    }
                }
            }
        }
        let inner = if let Some(existing) = self.by_root.get_mut(root) {
            existing
        } else {
            self.by_root.entry(root.to_owned()).or_default()
        };
        if let Some(existing_val) = inner.get_mut(requested) {
            *existing_val = resolved;
        } else {
            inner.insert(requested.to_owned(), resolved);
            self.total_entries += 1;
        }
    }

    fn remove(&mut self, root: &str, requested: &str) {
        if let Some(inner) = self.by_root.get_mut(root) {
            if inner.remove(requested).is_some() {
                self.total_entries = self.total_entries.saturating_sub(1);
            }
        }
    }

    fn trim(&mut self, android_trim_level: c_int) {
        if android_trim_level >= 15 {
            self.by_root.clear();
            self.total_entries = 0;
        } else if android_trim_level >= 10 && self.total_entries > 256 {
            let target_keep = self.total_entries / 2;
            for inner in self.by_root.values_mut() {
                if self.total_entries <= target_keep {
                    break;
                }
                let to_drop = (self.total_entries - target_keep).min(inner.len());
                let keys: Vec<String> = inner.keys().take(to_drop).cloned().collect();
                for k in keys {
                    if inner.remove(&k).is_some() {
                        self.total_entries = self.total_entries.saturating_sub(1);
                    }
                }
            }
            self.by_root.retain(|_, v| !v.is_empty());
        }
    }
}

fn cache() -> &'static RwLock<AssetCacheState> {
    static CACHE: OnceLock<RwLock<AssetCacheState>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(AssetCacheState::new()))
}

#[inline]
fn strip_asset_uri_prefix(path: &str) -> &str {
    if let Some(rest) = path.strip_prefix("file:///android_asset/") {
        return rest;
    }
    if let Some(rest) = path.strip_prefix("rbxasset://") {
        return rest;
    }
    path
}

#[inline]
fn has_unsafe_segment(path: &str) -> bool {
    if path.is_empty() || path.starts_with('/') {
        return true;
    }
    path == "."
        || path == ".."
        || path.contains("/../")
        || path.starts_with("../")
        || path.ends_with("/..")
        || path.contains("//")
}

#[inline]
fn strip_android_asset_prefix(path: &str) -> &str {
    if let Some(rest) = path.strip_prefix("assets/") {
        return rest;
    }
    if let Some(rest) = path.strip_prefix("content/") {
        return rest;
    }
    path
}

#[inline]
fn is_regular_file(path: &str) -> bool {
    !path.is_empty() && Path::new(path).is_file()
}

fn copy_out(path: &str, out_buf: *mut c_char, out_cap: usize) -> c_int {
    let bytes = path.as_bytes();
    if bytes.len() + 1 > out_cap {
        return -2;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr().cast::<c_char>(), out_buf, bytes.len());
        *out_buf.add(bytes.len()) = 0;
    }
    bytes.len() as c_int
}

/// Resolves an Android asset filename against `root` using the concurrent Rust RwLock cache.
/// Returns length (> 0) written to `out_buf` on success, `0` if not found, `< 0` on error.
#[no_mangle]
pub extern "C" fn mocktail_rust_asset_cache_resolve(
    root: *const c_char,
    filename: *const c_char,
    out_buf: *mut c_char,
    out_cap: usize,
) -> c_int {
    if root.is_null() || filename.is_null() || out_buf.is_null() || out_cap == 0 {
        return -1;
    }
    let Ok(root_str) = unsafe { CStr::from_ptr(root) }.to_str() else {
        return -1;
    };
    let Ok(file_str) = unsafe { CStr::from_ptr(filename) }.to_str() else {
        return -1;
    };
    let requested = strip_asset_uri_prefix(file_str);
    if has_unsafe_segment(requested) {
        return 0;
    }

    // 1) Concurrent shared-read lookup (zero heap allocations on hit).
    {
        let guard = cache().read().unwrap_or_else(|e| e.into_inner());
        if let Some(cached) = guard.lookup(root_str, requested) {
            if is_regular_file(cached) {
                return copy_out(cached, out_buf, out_cap);
            }
        }
    }

    // Remove stale entry if the file disappeared on disk.
    {
        let mut guard = cache().write().unwrap_or_else(|e| e.into_inner());
        if let Some(cached) = guard.lookup(root_str, requested) {
            if is_regular_file(cached) {
                return copy_out(cached, out_buf, out_cap);
            }
            guard.remove(root_str, requested);
        }
    }

    // 2) Probe filesystem candidates without holding any lock.
    let stripped = strip_android_asset_prefix(requested);
    let mut candidate = String::with_capacity(root_str.len() + requested.len() + 20);
    let prefixes: [(&str, &str); 4] = [
        ("/", requested),
        ("/", stripped),
        ("/ExtraContent/", requested),
        ("/ExtraContent/", stripped),
    ];
    for (mid, tail) in prefixes {
        candidate.clear();
        candidate.push_str(root_str);
        candidate.push_str(mid);
        candidate.push_str(tail);
        if is_regular_file(&candidate) {
            let rc = copy_out(&candidate, out_buf, out_cap);
            let mut guard = cache().write().unwrap_or_else(|e| e.into_inner());
            guard.insert(root_str, requested, candidate);
            return rc;
        }
    }

    0
}

#[no_mangle]
pub extern "C" fn mocktail_rust_asset_cache_trim(android_trim_level: c_int) {
    let mut guard = cache().write().unwrap_or_else(|e| e.into_inner());
    guard.trim(android_trim_level);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn resolves_caches_invalidates_and_trims_assets() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mocktail_asset_cache_{}_{}",
            std::process::id(),
            nanos
        ));
        let extra = dir.join("ExtraContent/textures");
        fs::create_dir_all(&extra).unwrap();
        let target = extra.join("logo.png");
        fs::write(&target, b"png").unwrap();

        let root_c = CString::new(dir.to_str().unwrap()).unwrap();
        let req_c = CString::new("rbxasset://assets/textures/logo.png").unwrap();
        let unsafe_c = CString::new("../etc/passwd").unwrap();
        let mut out = vec![0 as c_char; 4096];

        assert_eq!(
            mocktail_rust_asset_cache_resolve(root_c.as_ptr(), unsafe_c.as_ptr(), out.as_mut_ptr(), out.len()),
            0
        );

        let n1 = mocktail_rust_asset_cache_resolve(
            root_c.as_ptr(),
            req_c.as_ptr(),
            out.as_mut_ptr(),
            out.len(),
        );
        assert!(n1 > 0);
        let p1 = unsafe { CStr::from_ptr(out.as_ptr()) }.to_str().unwrap();
        assert_eq!(p1, target.to_str().unwrap());

        // Second lookup hits RwLock cache cleanly.
        let n2 = mocktail_rust_asset_cache_resolve(
            root_c.as_ptr(),
            req_c.as_ptr(),
            out.as_mut_ptr(),
            out.len(),
        );
        assert_eq!(n2, n1);

        // Removing the backing file invalidates the cached path safely.
        fs::remove_file(&target).unwrap();
        assert_eq!(
            mocktail_rust_asset_cache_resolve(root_c.as_ptr(), req_c.as_ptr(), out.as_mut_ptr(), out.len()),
            0
        );

        mocktail_rust_asset_cache_trim(15);
        let _ = fs::remove_dir_all(&dir);
    }
}
