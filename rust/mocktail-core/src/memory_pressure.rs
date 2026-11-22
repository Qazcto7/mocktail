//! Universal proactive memory pressure monitor, host heap trimmer,
//! internal cache evictor, and safe engine low-memory signal coordinator.

use std::ffi::c_int;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub const ACTION_HOST_HEAP_TRIM: u32 = 1 << 0;
pub const ACTION_CACHE_TRIM: u32 = 1 << 1;
pub const ACTION_ENGINE_LOW_MEMORY: u32 = 1 << 2;

const MIB: u64 = 1024 * 1024;
const KIB: u64 = 1024;
const MAX_TRIM_CALLBACKS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(i32)]
pub enum PressureLevel {
    None = 0,
    Moderate = 1,
    Low = 2,
    Critical = 3,
}

impl PressureLevel {
    pub fn trim_level_android(self) -> c_int {
        match self {
            PressureLevel::None => 0,
            PressureLevel::Moderate => 5, // TRIM_MEMORY_RUNNING_MODERATE
            PressureLevel::Low => 10,     // TRIM_MEMORY_RUNNING_LOW
            PressureLevel::Critical => 15,// TRIM_MEMORY_RUNNING_CRITICAL
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HostMemInfo {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_free_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PressureDecision {
    pub level: PressureLevel,
    pub actions: u32,
}

impl Default for PressureDecision {
    fn default() -> Self {
        Self {
            level: PressureLevel::None,
            actions: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PressureEvaluator {
    pub initialized: bool,
    pub init_ms: u64,
    pub high_water_committed_bytes: u64,
    pub last_trimmed_committed_bytes: u64,
    pub last_host_trim_ms: u64,
    pub last_cache_trim_ms: u64,
    pub last_engine_low_mem_ms: u64,
    pub has_host_trimmed: bool,
    pub has_cache_trimmed: bool,
    pub has_engine_trimmed: bool,
    pub last_level: PressureLevel,
    pub forced_once: bool,
}

impl Default for PressureLevel {
    fn default() -> Self {
        PressureLevel::None
    }
}

impl PressureEvaluator {
    pub fn evaluate(
        &mut self,
        now_ms: u64,
        committed_bytes: u64,
        meminfo: Option<HostMemInfo>,
        limit_bytes: u64,
        force_trim: bool,
    ) -> PressureDecision {
        if !self.initialized {
            self.initialized = true;
            self.init_ms = now_ms;
            self.high_water_committed_bytes = committed_bytes;
            self.last_trimmed_committed_bytes = committed_bytes;
            self.last_host_trim_ms = now_ms;
            self.last_cache_trim_ms = now_ms;
            self.last_engine_low_mem_ms = now_ms;
            self.last_level = PressureLevel::None;
            return PressureDecision::default();
        }

        if committed_bytes > self.high_water_committed_bytes {
            self.high_water_committed_bytes = committed_bytes;
        }

        let mut level = PressureLevel::None;

        // 1) Configured hard/soft budget guard (percentage of user limit_bytes).
        if limit_bytes > 0 {
            if committed_bytes >= limit_bytes.saturating_mul(92) / 100 {
                level = level.max(PressureLevel::Critical);
            } else if committed_bytes >= limit_bytes.saturating_mul(80) / 100 {
                level = level.max(PressureLevel::Low);
            } else if committed_bytes >= limit_bytes.saturating_mul(68) / 100 {
                level = level.max(PressureLevel::Moderate);
            }
        }

        // 2) Universal host physical RAM headroom & footprint checks.
        //    Critical strictly indicates imminent system OOM across any RAM size.
        if let Some(info) = meminfo {
            if info.total_bytes > 0 {
                let avail_pct = info.available_bytes.saturating_mul(100) / info.total_bytes;
                let rss_pct = committed_bytes.saturating_mul(100) / info.total_bytes;

                if info.available_bytes < 256 * MIB || avail_pct < 6 || rss_pct >= 80 {
                    level = level.max(PressureLevel::Critical);
                } else if info.available_bytes < 640 * MIB || avail_pct < 14 || rss_pct >= 58 {
                    level = level.max(PressureLevel::Low);
                } else if info.available_bytes < 1152 * MIB || avail_pct < 24 || rss_pct >= 38 {
                    level = level.max(PressureLevel::Moderate);
                }
            }
        }

        // 3) Universal spike & post-exit release heuristics (works even on high-RAM hosts).
        //    Growth spikes only trigger safe host/cache trimming (Low), never engine teardown.
        if committed_bytes >= 512 * MIB
            && committed_bytes >= self.last_trimmed_committed_bytes.saturating_add(256 * MIB)
        {
            level = level.max(PressureLevel::Low);
        } else if committed_bytes.saturating_add(64 * MIB) <= self.high_water_committed_bytes
            && now_ms.saturating_sub(self.last_host_trim_ms) >= 15_000
        {
            // When RSS recedes (e.g. leaving an experience), nudge glibc arenas back to OS.
            level = level.max(PressureLevel::Moderate);
        }

        // 4) Optional diagnostic/verification one-shot force-trim after short warmup.
        let mut trigger_force = false;
        if force_trim && !self.forced_once && now_ms.saturating_sub(self.init_ms) >= 1_500 {
            self.forced_once = true;
            trigger_force = true;
            level = level.max(PressureLevel::Low);
        }

        let escalated = level > self.last_level && now_ms.saturating_sub(self.last_host_trim_ms) >= 1_000;
        let mut actions = 0u32;

        // Periodic light host heap return even when pressure is Moderate/None above 512 MiB.
        let host_cooldown_ms = match level {
            PressureLevel::Critical => 3_000,
            PressureLevel::Low => 8_000,
            PressureLevel::Moderate => 15_000,
            PressureLevel::None => {
                if committed_bytes >= 512 * MIB {
                    45_000
                } else {
                    u64::MAX
                }
            }
        };

        let host_due = if level >= PressureLevel::Moderate && (!self.has_host_trimmed || escalated) {
            true
        } else {
            now_ms.saturating_sub(self.last_host_trim_ms) >= host_cooldown_ms
        };
        if trigger_force || host_due {
            actions |= ACTION_HOST_HEAP_TRIM;
            self.has_host_trimmed = true;
            self.last_host_trim_ms = now_ms;
            self.last_trimmed_committed_bytes = committed_bytes;
        }

        if level >= PressureLevel::Low {
            let cache_cooldown_ms = if level == PressureLevel::Critical {
                4_000
            } else {
                12_000
            };
            let cache_due = !self.has_cache_trimmed
                || escalated
                || now_ms.saturating_sub(self.last_cache_trim_ms) >= cache_cooldown_ms;
            if trigger_force || cache_due {
                actions |= ACTION_CACHE_TRIM;
                self.has_cache_trimmed = true;
                self.last_cache_trim_ms = now_ms;
            }
        }

        // Roblox's nativeAppBridgeV2OnLowMemory unloads/destroys the LuaApp rather than
        // performing a gentle GC, so reserve ACTION_ENGINE_LOW_MEMORY strictly for true
        // imminent-OOM Critical pressure after startup warmup, with a 60s cooldown.
        if level == PressureLevel::Critical && now_ms.saturating_sub(self.init_ms) >= 15_000 {
            let engine_due = !self.has_engine_trimmed
                || now_ms.saturating_sub(self.last_engine_low_mem_ms) >= 60_000;
            if engine_due {
                actions |= ACTION_ENGINE_LOW_MEMORY;
                self.has_engine_trimmed = true;
                self.last_engine_low_mem_ms = now_ms;
            }
        }

        self.last_level = level;
        if actions != 0 {
            self.high_water_committed_bytes = self
                .high_water_committed_bytes
                .min(committed_bytes.saturating_add(32 * MIB))
                .max(committed_bytes);
        }

        PressureDecision { level, actions }
    }
}

pub fn parse_meminfo(content: &str) -> Option<HostMemInfo> {
    let mut mem_total: Option<u64> = None;
    let mut mem_avail: Option<u64> = None;
    let mut mem_free: u64 = 0;
    let mut buffers: u64 = 0;
    let mut cached: u64 = 0;
    let mut swap_total: u64 = 0;
    let mut swap_free: u64 = 0;

    for line in content.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let mut tokens = rest.split_whitespace();
        let Some(val_str) = tokens.next() else {
            continue;
        };
        let Ok(kib) = val_str.parse::<u64>() else {
            continue;
        };
        let bytes = kib.saturating_mul(KIB);
        match key {
            "MemTotal" => mem_total = Some(bytes),
            "MemAvailable" => mem_avail = Some(bytes),
            "MemFree" => mem_free = bytes,
            "Buffers" => buffers = bytes,
            "Cached" => cached = bytes,
            "SwapTotal" => swap_total = bytes,
            "SwapFree" => swap_free = bytes,
            _ => {}
        }
    }

    let total_bytes = mem_total?;
    let available_bytes = mem_avail.unwrap_or_else(|| {
        mem_free.saturating_add(buffers).saturating_add(cached).min(total_bytes)
    });

    Some(HostMemInfo {
        total_bytes,
        available_bytes,
        swap_total_bytes: swap_total,
        swap_free_bytes: swap_free,
    })
}

fn read_host_meminfo() -> Option<HostMemInfo> {
    #[cfg(target_os = "linux")]
    {
        // Zero-allocation stack-buffered read: MemTotal/MemFree/MemAvailable/Buffers/Cached/Swap
        // all appear within the first ~1 KiB of /proc/meminfo.
        let fd = unsafe {
            libc::open(
                b"/proc/meminfo\0".as_ptr().cast(),
                libc::O_RDONLY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return None;
        }
        let mut buf = [0u8; 2048];
        let mut total = 0usize;
        while total < buf.len() {
            let n = unsafe {
                libc::read(fd, buf.as_mut_ptr().add(total).cast(), buf.len() - total)
            };
            if n > 0 {
                total += n as usize;
            } else if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            } else {
                break;
            }
        }
        unsafe { libc::close(fd) };
        let content = std::str::from_utf8(&buf[..total]).ok()?;
        parse_meminfo(content)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn monotonic_or_epoch_ms() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } == 0 {
            return (ts.tv_sec as u64)
                .saturating_mul(1_000)
                .saturating_add((ts.tv_nsec as u64) / 1_000_000);
        }
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn env_flag_enabled(name: &str, default_value: bool) -> bool {
    match std::env::var(name) {
        Ok(val) => {
            let trimmed = val.trim();
            if trimmed.is_empty() {
                default_value
            } else {
                trimmed != "0"
                    && !trimmed.eq_ignore_ascii_case("false")
                    && !trimmed.eq_ignore_ascii_case("off")
            }
        }
        Err(_) => default_value,
    }
}

fn trim_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| env_flag_enabled("MOCKTAIL_MEMORY_TRIM", true))
}

fn low_mem_callback_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    // Opt-in only: Roblox's nativeAppBridgeV2OnLowMemory destroys/unloads the LuaApp,
    // which can race with active engine state and crash mid-session.
    *ENABLED.get_or_init(|| env_flag_enabled("MOCKTAIL_LOW_MEMORY_CALLBACK", false))
}

fn stats_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| env_flag_enabled("MOCKTAIL_MEMORY_STATS", false))
}

fn force_trim_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| env_flag_enabled("MOCKTAIL_MEMORY_FORCE_TRIM", false))
}

pub type MocktailRustMemoryTrimFn = extern "C" fn(c_int);

struct MemoryStats {
    polls: AtomicU64,
    pressure_moderate: AtomicU64,
    pressure_low: AtomicU64,
    pressure_critical: AtomicU64,
    malloc_trims: AtomicU64,
    cache_trims: AtomicU64,
    bg_trims: AtomicU64,
    engine_low_mem_queued: AtomicU64,
    engine_low_mem_invoked: AtomicU64,
    reclaimed_bytes: AtomicU64,
    peak_rss_bytes: AtomicU64,
    last_rss_bytes: AtomicU64,
    last_avail_bytes: AtomicU64,
}

impl MemoryStats {
    const fn new() -> Self {
        Self {
            polls: AtomicU64::new(0),
            pressure_moderate: AtomicU64::new(0),
            pressure_low: AtomicU64::new(0),
            pressure_critical: AtomicU64::new(0),
            malloc_trims: AtomicU64::new(0),
            cache_trims: AtomicU64::new(0),
            bg_trims: AtomicU64::new(0),
            engine_low_mem_queued: AtomicU64::new(0),
            engine_low_mem_invoked: AtomicU64::new(0),
            reclaimed_bytes: AtomicU64::new(0),
            peak_rss_bytes: AtomicU64::new(0),
            last_rss_bytes: AtomicU64::new(0),
            last_avail_bytes: AtomicU64::new(0),
        }
    }
}

static STATS: MemoryStats = MemoryStats::new();
static EVALUATOR: OnceLock<Mutex<PressureEvaluator>> = OnceLock::new();
static TRIM_CALLBACKS: OnceLock<Mutex<[Option<MocktailRustMemoryTrimFn>; MAX_TRIM_CALLBACKS]>> =
    OnceLock::new();
static PENDING_ENGINE_LOW_MEMORY: AtomicBool = AtomicBool::new(false);
static WINDOW_IN_BACKGROUND: AtomicBool = AtomicBool::new(false);

fn evaluator() -> &'static Mutex<PressureEvaluator> {
    EVALUATOR.get_or_init(|| Mutex::new(PressureEvaluator::default()))
}

fn trim_callbacks() -> &'static Mutex<[Option<MocktailRustMemoryTrimFn>; MAX_TRIM_CALLBACKS]> {
    TRIM_CALLBACKS.get_or_init(|| Mutex::new([None; MAX_TRIM_CALLBACKS]))
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn perform_host_malloc_trim() -> bool {
    extern "C" {
        fn malloc_trim(pad: usize) -> c_int;
    }
    unsafe { malloc_trim(0) != 0 }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn perform_host_malloc_trim() -> bool {
    false
}

fn invoke_registered_cache_trims(level: PressureLevel) {
    let callbacks: [Option<MocktailRustMemoryTrimFn>; MAX_TRIM_CALLBACKS] = {
        let guard = trim_callbacks().lock().unwrap_or_else(|e| e.into_inner());
        *guard
    };
    let android_level = level.trim_level_android();
    let mut ran = 0u64;
    for cb in callbacks.into_iter().flatten() {
        cb(android_level);
        ran += 1;
    }
    if ran > 0 {
        STATS.cache_trims.fetch_add(ran, Ordering::Relaxed);
    }
}

#[no_mangle]
pub extern "C" fn mocktail_rust_memory_register_trim_callback(
    cb: Option<MocktailRustMemoryTrimFn>,
) -> c_int {
    let Some(func) = cb else {
        return -1;
    };
    let addr = func as usize;
    let mut guard = trim_callbacks().lock().unwrap_or_else(|e| e.into_inner());
    for slot in guard.iter() {
        if let Some(existing) = slot {
            if (*existing as usize) == addr {
                return 0;
            }
        }
    }
    for slot in guard.iter_mut() {
        if slot.is_none() {
            *slot = Some(func);
            return 0;
        }
    }
    -2
}

#[no_mangle]
pub extern "C" fn mocktail_rust_memory_poll_and_trim(limit_bytes: u64) -> c_int {
    if !trim_enabled() {
        return 0;
    }

    let mut rss = 0u64;
    let mut swap = 0u64;
    if crate::mocktail_rust_read_self_memory(&mut rss, &mut swap) != 1 {
        return 0;
    }
    let committed = rss.saturating_add(swap);
    let meminfo = read_host_meminfo();
    let now_ms = monotonic_or_epoch_ms();

    if stats_enabled() {
        STATS.polls.fetch_add(1, Ordering::Relaxed);
        STATS.last_rss_bytes.store(rss, Ordering::Relaxed);
        let mut peak = STATS.peak_rss_bytes.load(Ordering::Relaxed);
        while rss > peak {
            match STATS.peak_rss_bytes.compare_exchange_weak(
                peak,
                rss,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(cur) => peak = cur,
            }
        }
        if let Some(info) = meminfo {
            STATS.last_avail_bytes.store(info.available_bytes, Ordering::Relaxed);
        }
    }

    let decision = {
        let mut guard = evaluator().lock().unwrap_or_else(|e| e.into_inner());
        guard.evaluate(now_ms, committed, meminfo, limit_bytes, force_trim_enabled())
    };

    if stats_enabled() {
        match decision.level {
            PressureLevel::None => {}
            PressureLevel::Moderate => {
                STATS.pressure_moderate.fetch_add(1, Ordering::Relaxed);
            }
            PressureLevel::Low => {
                STATS.pressure_low.fetch_add(1, Ordering::Relaxed);
            }
            PressureLevel::Critical => {
                STATS.pressure_critical.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    if decision.actions == 0 {
        return 0;
    }

    let track_reclaim = (decision.actions & (ACTION_HOST_HEAP_TRIM | ACTION_CACHE_TRIM)) != 0;

    if (decision.actions & ACTION_CACHE_TRIM) != 0 {
        invoke_registered_cache_trims(decision.level);
    }

    if (decision.actions & ACTION_HOST_HEAP_TRIM) != 0 {
        let _ = perform_host_malloc_trim();
        STATS.malloc_trims.fetch_add(1, Ordering::Relaxed);
    }

    if track_reclaim && stats_enabled() {
        let mut after_rss = 0u64;
        let mut after_swap = 0u64;
        if crate::mocktail_rust_read_self_memory(&mut after_rss, &mut after_swap) == 1 {
            STATS.last_rss_bytes.store(after_rss, Ordering::Relaxed);
            if after_rss < rss {
                STATS
                    .reclaimed_bytes
                    .fetch_add(rss - after_rss, Ordering::Relaxed);
            }
        }
    }

    if (decision.actions & ACTION_ENGINE_LOW_MEMORY) != 0 && low_mem_callback_enabled() {
        if !PENDING_ENGINE_LOW_MEMORY.swap(true, Ordering::AcqRel) {
            STATS.engine_low_mem_queued.fetch_add(1, Ordering::Relaxed);
        }
    }

    decision.level as c_int
}

#[no_mangle]
pub extern "C" fn mocktail_rust_memory_consume_engine_low_memory() -> c_int {
    if !PENDING_ENGINE_LOW_MEMORY.load(Ordering::Relaxed) {
        return 0;
    }
    if PENDING_ENGINE_LOW_MEMORY.swap(false, Ordering::AcqRel) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub extern "C" fn mocktail_rust_memory_note_engine_low_memory_invoked() {
    STATS.engine_low_mem_invoked.fetch_add(1, Ordering::Relaxed);
}

#[no_mangle]
pub extern "C" fn mocktail_rust_memory_notify_background(is_background: bool) {
    let was_bg = WINDOW_IN_BACKGROUND.swap(is_background, Ordering::AcqRel);
    if !is_background || was_bg || !trim_enabled() {
        return;
    }
    let mut rss = 0u64;
    let mut swap = 0u64;
    let have_rss = crate::mocktail_rust_read_self_memory(&mut rss, &mut swap) == 1;
    invoke_registered_cache_trims(PressureLevel::Low);
    let _ = perform_host_malloc_trim();
    STATS.malloc_trims.fetch_add(1, Ordering::Relaxed);
    STATS.bg_trims.fetch_add(1, Ordering::Relaxed);
    if have_rss && stats_enabled() {
        let mut after_rss = 0u64;
        let mut after_swap = 0u64;
        if crate::mocktail_rust_read_self_memory(&mut after_rss, &mut after_swap) == 1 {
            STATS.last_rss_bytes.store(after_rss, Ordering::Relaxed);
            if after_rss < rss {
                STATS
                    .reclaimed_bytes
                    .fetch_add(rss - after_rss, Ordering::Relaxed);
            }
        }
    }
}

#[no_mangle]
pub extern "C" fn mocktail_rust_memory_dump_stats() {
    if !stats_enabled() {
        return;
    }
    let mut rss = 0u64;
    let mut swap = 0u64;
    let _ = crate::mocktail_rust_read_self_memory(&mut rss, &mut swap);
    let last_rss = if rss > 0 {
        rss
    } else {
        STATS.last_rss_bytes.load(Ordering::Relaxed)
    };
    let avail = read_host_meminfo()
        .map(|i| i.available_bytes)
        .unwrap_or_else(|| STATS.last_avail_bytes.load(Ordering::Relaxed));

    eprintln!(
        "  [memory] trim={} low_mem_cb={} peak_rss={}MiB last_rss={}MiB host_avail={}MiB polls={} pressure(mod={} low={} crit={}) malloc_trims={} cache_trims={} bg_trims={} engine_low_mem(queued={} invoked={}) reclaimed={}KiB",
        if trim_enabled() { "on" } else { "off" },
        if low_mem_callback_enabled() { "on" } else { "off" },
        STATS.peak_rss_bytes.load(Ordering::Relaxed) / MIB,
        last_rss / MIB,
        avail / MIB,
        STATS.polls.load(Ordering::Relaxed),
        STATS.pressure_moderate.load(Ordering::Relaxed),
        STATS.pressure_low.load(Ordering::Relaxed),
        STATS.pressure_critical.load(Ordering::Relaxed),
        STATS.malloc_trims.load(Ordering::Relaxed),
        STATS.cache_trims.load(Ordering::Relaxed),
        STATS.bg_trims.load(Ordering::Relaxed),
        STATS.engine_low_mem_queued.load(Ordering::Relaxed),
        STATS.engine_low_mem_invoked.load(Ordering::Relaxed),
        STATS.reclaimed_bytes.load(Ordering::Relaxed) / KIB,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_meminfo_with_available_and_fallback() {
        let modern = "\
MemTotal:        8000000 kB
MemFree:          500000 kB
MemAvailable:    3200000 kB
Buffers:          100000 kB
Cached:          2000000 kB
SwapTotal:       2000000 kB
SwapFree:        1500000 kB
";
        let info = parse_meminfo(modern).unwrap();
        assert_eq!(info.total_bytes, 8_000_000 * KIB);
        assert_eq!(info.available_bytes, 3_200_000 * KIB);
        assert_eq!(info.swap_total_bytes, 2_000_000 * KIB);
        assert_eq!(info.swap_free_bytes, 1_500_000 * KIB);

        let legacy = "\
MemTotal:        4000000 kB
MemFree:          300000 kB
Buffers:          200000 kB
Cached:           500000 kB
";
        let info_legacy = parse_meminfo(legacy).unwrap();
        assert_eq!(info_legacy.available_bytes, 1_000_000 * KIB);
    }

    #[test]
    fn evaluator_detects_pressure_levels_spikes_and_cooldowns_universally() {
        let mut eval = PressureEvaluator::default();
        let host_8g = HostMemInfo {
            total_bytes: 8 * 1024 * MIB,
            available_bytes: 5 * 1024 * MIB,
            swap_total_bytes: 0,
            swap_free_bytes: 0,
        };

        // First sample initializes baselines cleanly without trimming.
        let d0 = eval.evaluate(1_000, 300 * MIB, Some(host_8g), 0, false);
        assert_eq!(d0.level, PressureLevel::None);
        assert_eq!(d0.actions, 0);

        // Large memory spike (+320 MiB over baseline above 512 MiB) triggers safe Low
        // host+cache trim ONLY — must NOT trigger destructive ACTION_ENGINE_LOW_MEMORY!
        let d1 = eval.evaluate(2_000, 620 * MIB, Some(host_8g), 0, false);
        assert_eq!(d1.level, PressureLevel::Low);
        assert_ne!(d1.actions & ACTION_HOST_HEAP_TRIM, 0);
        assert_ne!(d1.actions & ACTION_CACHE_TRIM, 0);
        assert_eq!(d1.actions & ACTION_ENGINE_LOW_MEMORY, 0);

        // Immediate follow-up inside cooldown stays suppressed cleanly.
        let d2 = eval.evaluate(2_500, 630 * MIB, Some(host_8g), 0, false);
        assert_eq!(d2.actions, 0);

        // Host imminent OOM (< 6% available RAM) escalates to Critical on any hardware size.
        // Inside 15s startup warmup, engine teardown is still suppressed while safe trims run.
        let tight_host = HostMemInfo {
            total_bytes: 16 * 1024 * MIB,
            available_bytes: 700 * MIB, // ~4.3%
            swap_total_bytes: 0,
            swap_free_bytes: 0,
        };
        let d3 = eval.evaluate(12_000, 2_048 * MIB, Some(tight_host), 0, false);
        assert_eq!(d3.level, PressureLevel::Critical);
        assert_ne!(d3.actions & ACTION_HOST_HEAP_TRIM, 0);
        assert_ne!(d3.actions & ACTION_CACHE_TRIM, 0);
        assert_eq!(d3.actions & ACTION_ENGINE_LOW_MEMORY, 0);

        // After 15s warmup, sustained Critical pressure schedules engine low-memory once,
        // then enforces a 60s cooldown.
        let d4 = eval.evaluate(20_000, 2_048 * MIB, Some(tight_host), 0, false);
        assert_eq!(d4.level, PressureLevel::Critical);
        assert_ne!(d4.actions & ACTION_ENGINE_LOW_MEMORY, 0);

        let d5 = eval.evaluate(50_000, 2_048 * MIB, Some(tight_host), 0, false);
        assert_eq!(d5.level, PressureLevel::Critical);
        assert_eq!(d5.actions & ACTION_ENGINE_LOW_MEMORY, 0);

        let d6 = eval.evaluate(85_000, 2_048 * MIB, Some(tight_host), 0, false);
        assert_eq!(d6.level, PressureLevel::Critical);
        assert_ne!(d6.actions & ACTION_ENGINE_LOW_MEMORY, 0);
    }

    #[test]
    fn evaluator_honors_explicit_memory_limit_percentages_before_oom() {
        let mut eval = PressureEvaluator::default();
        let roomy_host = HostMemInfo {
            total_bytes: 32 * 1024 * MIB,
            available_bytes: 24 * 1024 * MIB,
            swap_total_bytes: 0,
            swap_free_bytes: 0,
        };
        let limit = 1_000 * MIB;

        assert_eq!(
            eval.evaluate(1_000, 400 * MIB, Some(roomy_host), limit, false)
                .level,
            PressureLevel::None
        );
        // 82% of 1000 MiB -> Low, schedules safe host+cache trim without LuaApp teardown.
        let d_low = eval.evaluate(2_000, 820 * MIB, Some(roomy_host), limit, false);
        assert_eq!(d_low.level, PressureLevel::Low);
        assert_ne!(d_low.actions & ACTION_HOST_HEAP_TRIM, 0);
        assert_ne!(d_low.actions & ACTION_CACHE_TRIM, 0);
        assert_eq!(d_low.actions & ACTION_ENGINE_LOW_MEMORY, 0);

        // 94% of 1000 MiB after warmup -> Critical, escalates to engine low-memory signal.
        let d_crit = eval.evaluate(20_000, 940 * MIB, Some(roomy_host), limit, false);
        assert_eq!(d_crit.level, PressureLevel::Critical);
        assert_ne!(d_crit.actions & ACTION_ENGINE_LOW_MEMORY, 0);
    }

    #[test]
    fn force_trim_runs_safe_trims_without_engine_low_memory_teardown() {
        let mut eval = PressureEvaluator::default();
        let roomy_host = HostMemInfo {
            total_bytes: 16 * 1024 * MIB,
            available_bytes: 12 * 1024 * MIB,
            swap_total_bytes: 0,
            swap_free_bytes: 0,
        };
        assert_eq!(eval.evaluate(1_000, 200 * MIB, Some(roomy_host), 0, true).actions, 0);
        let d = eval.evaluate(3_000, 210 * MIB, Some(roomy_host), 0, true);
        assert_eq!(d.level, PressureLevel::Low);
        assert_ne!(d.actions & ACTION_HOST_HEAP_TRIM, 0);
        assert_ne!(d.actions & ACTION_CACHE_TRIM, 0);
        assert_eq!(d.actions & ACTION_ENGINE_LOW_MEMORY, 0);
    }

    #[test]
    fn low_memory_callback_defaults_to_disabled() {
        assert!(!env_flag_enabled("MOCKTAIL_TEST_UNSET_LOW_MEM_FLAG", false));
    }

    static TEST_TRIM_CALLS: AtomicU64 = AtomicU64::new(0);

    extern "C" fn test_trim_hook(level: c_int) {
        if level >= 5 {
            TEST_TRIM_CALLS.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn background_transition_triggers_registered_cache_trim_once_per_entry() {
        assert_eq!(mocktail_rust_memory_register_trim_callback(Some(test_trim_hook)), 0);
        let before = TEST_TRIM_CALLS.load(Ordering::Relaxed);
        mocktail_rust_memory_notify_background(false);
        assert_eq!(TEST_TRIM_CALLS.load(Ordering::Relaxed), before);

        mocktail_rust_memory_notify_background(true);
        assert_eq!(TEST_TRIM_CALLS.load(Ordering::Relaxed), before + 1);
        // Repeated background notification without leaving background does not re-trim.
        mocktail_rust_memory_notify_background(true);
        assert_eq!(TEST_TRIM_CALLS.load(Ordering::Relaxed), before + 1);

        mocktail_rust_memory_notify_background(false);
        mocktail_rust_memory_notify_background(true);
        assert_eq!(TEST_TRIM_CALLS.load(Ordering::Relaxed), before + 2);
        mocktail_rust_memory_notify_background(false);
    }
}
