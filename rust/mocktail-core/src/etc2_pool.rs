//! Topology-aware parallel ETC1/ETC2/EAC texture decoding worker pool.
//!
//! Replaces the C++ `DecodeWorkerPool` so multi-band texture decoding runs
//! entirely inside Rust with zero per-band FFI boundary crossings and automatic
//! worker sizing aligned with `cpu_runtime::host_topology()`.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::thread;

use crate::legacy_etc_payload::{
    decode_etc_image_block_rows_internal, etc_block_bytes, etc_decoded_texel_bytes,
    MocktailRustEtcFormat,
};

const BLOCKS_PER_BAND: u64 = 1024;
const PARALLEL_MINIMUM_BLOCKS: u64 = 4096;

#[repr(C)]
pub struct MocktailRustEtcDecodeJob {
    pub format: MocktailRustEtcFormat,
    pub source: *const u8,
    pub source_bytes: usize,
    pub width: u32,
    pub height: u32,
    pub destination: *mut u8,
    pub destination_bytes: usize,
    pub ok: bool,
}

#[derive(Clone, Copy)]
struct BandSpec {
    format: MocktailRustEtcFormat,
    source: usize,
    source_bytes: usize,
    width: u32,
    height: u32,
    first_block_row: u32,
    block_row_count: u32,
    destination: usize,
    destination_bytes: usize,
}

struct BandQueue {
    bands: Vec<BandSpec>,
    next: AtomicUsize,
    remaining_workers: AtomicUsize,
    done_mutex: Mutex<()>,
    done_cv: Condvar,
}

impl BandQueue {
    fn run_bands(&self) {
        let len = self.bands.len();
        loop {
            let idx = self.next.fetch_add(1, Ordering::Relaxed);
            if idx >= len {
                return;
            }
            let b = self.bands[idx];
            let _ = decode_etc_image_block_rows_internal(
                b.format,
                b.source as *const u8,
                b.source_bytes,
                b.width,
                b.height,
                b.first_block_row,
                b.block_row_count,
                b.destination as *mut u8,
                b.destination_bytes,
            );
        }
    }
}

struct PendingDispatch {
    queue_ptr: usize,
}

struct PoolInner {
    pending: VecDeque<PendingDispatch>,
}

struct EtcWorkerPool {
    worker_count: usize,
    mutex: Mutex<PoolInner>,
    ready: Condvar,
}

impl EtcWorkerPool {
    fn new() -> &'static Self {
        static POOL: OnceLock<EtcWorkerPool> = OnceLock::new();
        POOL.get_or_init(|| {
            let topo = crate::cpu_runtime::host_topology();
            // Align helpers with physical cores (avoiding SMT thrashing on 2c/4t CPUs
            // while scaling cleanly up to 7 helpers + caller = 8 threads on large CPUs).
            let physical = topo.physical_cores.max(1);
            let logical = topo.allowed_logical.len().max(1);
            let target_workers = physical.min(logical).saturating_sub(1).min(7);
            let pool = EtcWorkerPool {
                worker_count: target_workers,
                mutex: Mutex::new(PoolInner {
                    pending: VecDeque::new(),
                }),
                ready: Condvar::new(),
            };
            pool
        })
    }

    fn ensure_started(&'static self) {
        static STARTED: OnceLock<()> = OnceLock::new();
        STARTED.get_or_init(|| {
            for idx in 0..self.worker_count {
                let _ = thread::Builder::new()
                    .name(format!("mocktail-etc2-{idx}"))
                    .spawn(move || self.worker_loop());
            }
        });
    }

    fn worker_loop(&'static self) {
        loop {
            let dispatch = {
                let mut guard = self.mutex.lock().unwrap_or_else(|e| e.into_inner());
                while guard.pending.is_empty() {
                    guard = self.ready.wait(guard).unwrap_or_else(|e| e.into_inner());
                }
                guard.pending.pop_front().unwrap()
            };
            let queue = unsafe { &*(dispatch.queue_ptr as *const BandQueue) };
            queue.run_bands();
            if queue.remaining_workers.fetch_sub(1, Ordering::AcqRel) == 1 {
                let _guard = queue.done_mutex.lock().unwrap_or_else(|e| e.into_inner());
                queue.done_cv.notify_one();
            }
        }
    }

    fn run(&'static self, queue: &BandQueue, requested_helpers: usize) {
        let helpers = requested_helpers.min(self.worker_count);
        if helpers == 0 {
            queue.run_bands();
            return;
        }
        self.ensure_started();
        queue.remaining_workers.store(helpers, Ordering::Release);
        {
            let mut guard = self.mutex.lock().unwrap_or_else(|e| e.into_inner());
            let ptr = (queue as *const BandQueue) as usize;
            for _ in 0..helpers {
                guard.pending.push_back(PendingDispatch { queue_ptr: ptr });
            }
        }
        if helpers == 1 {
            self.ready.notify_one();
        } else {
            self.ready.notify_all();
        }

        queue.run_bands();

        if queue.remaining_workers.load(Ordering::Acquire) != 0 {
            let mut guard = queue.done_mutex.lock().unwrap_or_else(|e| e.into_inner());
            while queue.remaining_workers.load(Ordering::Acquire) != 0 {
                guard = queue.done_cv.wait(guard).unwrap_or_else(|e| e.into_inner());
            }
        }
    }
}

#[inline]
fn job_image_fits(job: &MocktailRustEtcDecodeJob) -> bool {
    if job.source.is_null() || job.destination.is_null() || job.width == 0 || job.height == 0 {
        return false;
    }
    let blocks_wide = ((job.width as u64) + 3) / 4;
    let blocks_high = ((job.height as u64) + 3) / 4;
    let block_bytes = etc_block_bytes(job.format) as u64;
    let texel_bytes = etc_decoded_texel_bytes(job.format) as u64;
    let Some(total_blocks) = blocks_wide.checked_mul(blocks_high) else {
        return false;
    };
    let Some(req_src) = total_blocks.checked_mul(block_bytes) else {
        return false;
    };
    if req_src > job.source_bytes as u64 {
        return false;
    }
    let Some(total_pixels) = (job.width as u64).checked_mul(job.height as u64) else {
        return false;
    };
    let Some(req_dst) = total_pixels.checked_mul(texel_bytes) else {
        return false;
    };
    req_dst <= job.destination_bytes as u64
}

#[no_mangle]
pub unsafe extern "C" fn mocktail_rust_decode_etc_jobs(
    jobs: *mut MocktailRustEtcDecodeJob,
    count: usize,
    worker_count: u32,
) {
    if jobs.is_null() || count == 0 {
        return;
    }
    let slice = std::slice::from_raw_parts_mut(jobs, count);
    let mut bands = Vec::with_capacity(count.saturating_mul(4));
    let mut total_blocks = 0u64;

    for job in slice.iter_mut() {
        job.ok = job_image_fits(job);
        if !job.ok {
            continue;
        }
        let blocks_wide = ((job.width as u64) + 3) / 4;
        let blocks_high = (((job.height as u64) + 3) / 4) as u32;
        let rows_per_band = (BLOCKS_PER_BAND / blocks_wide).max(1) as u32;
        let mut row = 0u32;
        while row < blocks_high {
            let chunk = rows_per_band.min(blocks_high - row);
            bands.push(BandSpec {
                format: job.format,
                source: job.source as usize,
                source_bytes: job.source_bytes,
                width: job.width,
                height: job.height,
                first_block_row: row,
                block_row_count: chunk,
                destination: job.destination as usize,
                destination_bytes: job.destination_bytes,
            });
            row += chunk;
        }
        total_blocks = total_blocks.saturating_add(blocks_wide.saturating_mul(blocks_high as u64));
    }

    if bands.is_empty() {
        return;
    }
    let queue = BandQueue {
        bands,
        next: AtomicUsize::new(0),
        remaining_workers: AtomicUsize::new(0),
        done_mutex: Mutex::new(()),
        done_cv: Condvar::new(),
    };
    let threads = if total_blocks < PARALLEL_MINIMUM_BLOCKS {
        1
    } else {
        (worker_count.max(1) as usize).min(queue.bands.len())
    };
    if threads <= 1 {
        queue.run_bands();
    } else {
        EtcWorkerPool::new().run(&queue, threads - 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parallel_decode_etc_jobs_matches_single_threaded_output() {
        // 256x256 = 4096 blocks -> triggers parallel worker pool path cleanly.
        let width = 256u32;
        let height = 256u32;
        let blocks = ((width / 4) * (height / 4)) as usize;
        let mut src = vec![0u8; blocks * 16];
        for (i, b) in src.iter_mut().enumerate() {
            *b = ((i * 73 + 19) & 0xFF) as u8;
        }
        let mut dst_par = vec![0u8; (width * height * 4) as usize];
        let mut dst_seq = vec![0u8; (width * height * 4) as usize];

        let mut job = MocktailRustEtcDecodeJob {
            format: MocktailRustEtcFormat::Etc2Rgba8,
            source: src.as_ptr(),
            source_bytes: src.len(),
            width,
            height,
            destination: dst_par.as_mut_ptr(),
            destination_bytes: dst_par.len(),
            ok: false,
        };
        unsafe { mocktail_rust_decode_etc_jobs(&mut job, 1, 4) };
        assert!(job.ok);

        assert_eq!(
            decode_etc_image_block_rows_internal(
                MocktailRustEtcFormat::Etc2Rgba8,
                src.as_ptr(),
                src.len(),
                width,
                height,
                0,
                height / 4,
                dst_seq.as_mut_ptr(),
                dst_seq.len(),
            ),
            1
        );
        assert_eq!(dst_par, dst_seq);
    }
}
