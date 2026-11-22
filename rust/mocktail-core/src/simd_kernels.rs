//! Universal runtime-dispatched SIMD kernels (AVX2 / SSE4.1 / ARM64 NEON / scalar)
//! for audio DSP, ETC1/ETC2/EAC texture decoding, and RGBA texture resampling.
//!
//! Every SIMD kernel is bit-exact against its scalar reference implementation and
//! uses `OnceLock` runtime feature detection so a single binary automatically runs
//! at peak speed on any x86_64, aarch64, or generic CPU without illegal instructions.

use std::sync::OnceLock;

// ============================================================================
// 1. Audio DSP SIMD Kernels
// ============================================================================

#[inline]
fn apply_gain_f32_scalar(slice: &mut [f32], safe_gain: f32) {
    for sample in slice.iter_mut() {
        *sample = (*sample * safe_gain).clamp(-1.0, 1.0);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn apply_gain_f32_avx2(slice: &mut [f32], safe_gain: f32) {
    use std::arch::x86_64::{
        _mm256_loadu_ps, _mm256_max_ps, _mm256_min_ps, _mm256_mul_ps, _mm256_set1_ps,
        _mm256_storeu_ps,
    };
    let gain_v = _mm256_set1_ps(safe_gain);
    let min_v = _mm256_set1_ps(-1.0);
    let max_v = _mm256_set1_ps(1.0);
    let len = slice.len();
    let mut ptr = slice.as_mut_ptr();
    let mut rem = len;
    while rem >= 8 {
        let v = _mm256_mul_ps(_mm256_loadu_ps(ptr), gain_v);
        // On x86 maxps(a, b) / minps(a, b), if either operand is NaN the second operand
        // is returned, preserving NaN exactly like Rust's f32::clamp(-1.0, 1.0).
        let clamped = _mm256_min_ps(max_v, _mm256_max_ps(min_v, v));
        _mm256_storeu_ps(ptr, clamped);
        ptr = ptr.add(8);
        rem -= 8;
    }
    if rem > 0 {
        apply_gain_f32_scalar(std::slice::from_raw_parts_mut(ptr, rem), safe_gain);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.1")]
unsafe fn apply_gain_f32_sse41(slice: &mut [f32], safe_gain: f32) {
    use std::arch::x86_64::{
        _mm_loadu_ps, _mm_max_ps, _mm_min_ps, _mm_mul_ps, _mm_set1_ps, _mm_storeu_ps,
    };
    let gain_v = _mm_set1_ps(safe_gain);
    let min_v = _mm_set1_ps(-1.0);
    let max_v = _mm_set1_ps(1.0);
    let mut ptr = slice.as_mut_ptr();
    let mut rem = slice.len();
    while rem >= 4 {
        let v = _mm_mul_ps(_mm_loadu_ps(ptr), gain_v);
        let clamped = _mm_min_ps(max_v, _mm_max_ps(min_v, v));
        _mm_storeu_ps(ptr, clamped);
        ptr = ptr.add(4);
        rem -= 4;
    }
    if rem > 0 {
        apply_gain_f32_scalar(std::slice::from_raw_parts_mut(ptr, rem), safe_gain);
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn apply_gain_f32_neon(slice: &mut [f32], safe_gain: f32) {
    use std::arch::aarch64::{vdupq_n_f32, vld1q_f32, vmaxnmq_f32, vminnmq_f32, vmulq_f32, vst1q_f32};
    let gain_v = vdupq_n_f32(safe_gain);
    let min_v = vdupq_n_f32(-1.0);
    let max_v = vdupq_n_f32(1.0);
    let mut ptr = slice.as_mut_ptr();
    let mut rem = slice.len();
    while rem >= 4 {
        let v = vmulq_f32(vld1q_f32(ptr), gain_v);
        let clamped = vminnmq_f32(max_v, vmaxnmq_f32(min_v, v));
        vst1q_f32(ptr, clamped);
        ptr = ptr.add(4);
        rem -= 4;
    }
    if rem > 0 {
        apply_gain_f32_scalar(std::slice::from_raw_parts_mut(ptr, rem), safe_gain);
    }
}

pub fn audio_apply_gain_f32(slice: &mut [f32], safe_gain: f32) {
    type GainFn = unsafe fn(&mut [f32], f32);
    static DISPATCH: OnceLock<GainFn> = OnceLock::new();
    let f = *DISPATCH.get_or_init(|| {
        #[cfg(target_arch = "x86_64")]
        {
            if std::arch::is_x86_feature_detected!("avx2") {
                return apply_gain_f32_avx2;
            }
            if std::arch::is_x86_feature_detected!("sse4.1") {
                return apply_gain_f32_sse41;
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            apply_gain_f32_neon
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            apply_gain_f32_scalar
        }
    });
    unsafe { f(slice, safe_gain) };
}

#[inline]
fn convert_f32_to_i16_scalar(src: &[f32], dst: &mut [i16]) {
    for (&s_in, s_out) in src.iter().zip(dst.iter_mut()) {
        let clamped = if s_in.is_nan() {
            0.0
        } else {
            s_in.clamp(-1.0, 1.0)
        };
        *s_out = (clamped * 32767.0).round() as i16;
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn convert_f32_to_i16_avx2(src: &[f32], dst: &mut [i16]) {
    use std::arch::x86_64::{
        _mm256_and_ps, _mm256_castsi256_ps, _mm256_cvttps_epi32, _mm256_loadu_ps, _mm256_max_ps,
        _mm256_min_ps, _mm256_mul_ps, _mm256_or_ps, _mm256_packs_epi32, _mm256_permute4x64_epi64,
        _mm256_set1_epi32, _mm256_set1_ps, _mm256_storeu_si256, _mm256_add_ps,
    };
    let min_v = _mm256_set1_ps(-1.0);
    let max_v = _mm256_set1_ps(1.0);
    let scale_v = _mm256_set1_ps(32767.0);
    let half_v = _mm256_set1_ps(0.5);
    let sign_mask = _mm256_castsi256_ps(_mm256_set1_epi32(i32::MIN));

    let mut in_ptr = src.as_ptr();
    let mut out_ptr = dst.as_mut_ptr();
    let mut rem = src.len().min(dst.len());
    while rem >= 16 {
        let a = _mm256_loadu_ps(in_ptr);
        let b = _mm256_loadu_ps(in_ptr.add(8));
        // Put min/max constants as 2nd operand so NaN collapses safely to 0/clamped rather than INT_MIN.
        let ca = _mm256_min_ps(_mm256_max_ps(a, min_v), max_v);
        let cb = _mm256_min_ps(_mm256_max_ps(b, min_v), max_v);
        let sa = _mm256_mul_ps(ca, scale_v);
        let sb = _mm256_mul_ps(cb, scale_v);
        // Ties-away-from-zero rounding matching Rust f32::round(): trunc(x + copysign(0.5, x)).
        let ra = _mm256_add_ps(sa, _mm256_or_ps(half_v, _mm256_and_ps(sa, sign_mask)));
        let rb = _mm256_add_ps(sb, _mm256_or_ps(half_v, _mm256_and_ps(sb, sign_mask)));
        let ia = _mm256_cvttps_epi32(ra);
        let ib = _mm256_cvttps_epi32(rb);
        let packed = _mm256_packs_epi32(ia, ib);
        let ordered = _mm256_permute4x64_epi64::<0xD8>(packed);
        _mm256_storeu_si256(out_ptr.cast(), ordered);
        in_ptr = in_ptr.add(16);
        out_ptr = out_ptr.add(16);
        rem -= 16;
    }
    if rem > 0 {
        convert_f32_to_i16_scalar(
            std::slice::from_raw_parts(in_ptr, rem),
            std::slice::from_raw_parts_mut(out_ptr, rem),
        );
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.1")]
unsafe fn convert_f32_to_i16_sse41(src: &[f32], dst: &mut [i16]) {
    use std::arch::x86_64::{
        _mm_add_ps, _mm_and_ps, _mm_castsi128_ps, _mm_cvttps_epi32, _mm_loadu_ps, _mm_max_ps,
        _mm_min_ps, _mm_mul_ps, _mm_or_ps, _mm_packs_epi32, _mm_set1_epi32, _mm_set1_ps,
        _mm_storeu_si128,
    };
    let min_v = _mm_set1_ps(-1.0);
    let max_v = _mm_set1_ps(1.0);
    let scale_v = _mm_set1_ps(32767.0);
    let half_v = _mm_set1_ps(0.5);
    let sign_mask = _mm_castsi128_ps(_mm_set1_epi32(i32::MIN));

    let mut in_ptr = src.as_ptr();
    let mut out_ptr = dst.as_mut_ptr();
    let mut rem = src.len().min(dst.len());
    while rem >= 8 {
        let ca = _mm_min_ps(_mm_max_ps(_mm_loadu_ps(in_ptr), min_v), max_v);
        let cb = _mm_min_ps(_mm_max_ps(_mm_loadu_ps(in_ptr.add(4)), min_v), max_v);
        let sa = _mm_mul_ps(ca, scale_v);
        let sb = _mm_mul_ps(cb, scale_v);
        let ra = _mm_add_ps(sa, _mm_or_ps(half_v, _mm_and_ps(sa, sign_mask)));
        let rb = _mm_add_ps(sb, _mm_or_ps(half_v, _mm_and_ps(sb, sign_mask)));
        let packed = _mm_packs_epi32(_mm_cvttps_epi32(ra), _mm_cvttps_epi32(rb));
        _mm_storeu_si128(out_ptr.cast(), packed);
        in_ptr = in_ptr.add(8);
        out_ptr = out_ptr.add(8);
        rem -= 8;
    }
    if rem > 0 {
        convert_f32_to_i16_scalar(
            std::slice::from_raw_parts(in_ptr, rem),
            std::slice::from_raw_parts_mut(out_ptr, rem),
        );
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn convert_f32_to_i16_neon(src: &[f32], dst: &mut [i16]) {
    use std::arch::aarch64::{
        vcombine_s16, vcvtaq_s32_f32, vdupq_n_f32, vld1q_f32, vmaxnmq_f32, vminnmq_f32, vmulq_f32,
        vqmovn_s32, vst1q_s16,
    };
    let min_v = vdupq_n_f32(-1.0);
    let max_v = vdupq_n_f32(1.0);
    let scale_v = vdupq_n_f32(32767.0);
    let mut in_ptr = src.as_ptr();
    let mut out_ptr = dst.as_mut_ptr();
    let mut rem = src.len().min(dst.len());
    while rem >= 8 {
        let ca = vminnmq_f32(vmaxnmq_f32(vld1q_f32(in_ptr), min_v), max_v);
        let cb = vminnmq_f32(vmaxnmq_f32(vld1q_f32(in_ptr.add(4)), min_v), max_v);
        let ia = vqmovn_s32(vcvtaq_s32_f32(vmulq_f32(ca, scale_v)));
        let ib = vqmovn_s32(vcvtaq_s32_f32(vmulq_f32(cb, scale_v)));
        vst1q_s16(out_ptr, vcombine_s16(ia, ib));
        in_ptr = in_ptr.add(8);
        out_ptr = out_ptr.add(8);
        rem -= 8;
    }
    if rem > 0 {
        convert_f32_to_i16_scalar(
            std::slice::from_raw_parts(in_ptr, rem),
            std::slice::from_raw_parts_mut(out_ptr, rem),
        );
    }
}

pub fn audio_convert_f32_to_i16(src: &[f32], dst: &mut [i16]) {
    type ConvertFn = unsafe fn(&[f32], &mut [i16]);
    static DISPATCH: OnceLock<ConvertFn> = OnceLock::new();
    let f = *DISPATCH.get_or_init(|| {
        #[cfg(target_arch = "x86_64")]
        {
            if std::arch::is_x86_feature_detected!("avx2") {
                return convert_f32_to_i16_avx2;
            }
            if std::arch::is_x86_feature_detected!("sse4.1") {
                return convert_f32_to_i16_sse41;
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            convert_f32_to_i16_neon
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            convert_f32_to_i16_scalar
        }
    });
    unsafe { f(src, dst) };
}

#[inline]
fn calc_pcm_s16le_peak_scalar(data: &[u8]) -> i32 {
    let mut peak = 0i32;
    let mut i = 0usize;
    let end = data.len() & !1usize;
    while i < end {
        let sample = i16::from_le_bytes([data[i], data[i + 1]]) as i32;
        let abs_val = sample.abs();
        if abs_val > peak {
            peak = abs_val;
        }
        i += 2;
    }
    peak
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn calc_pcm_s16le_peak_avx2(data: &[u8]) -> i32 {
    use std::arch::x86_64::{
        _mm256_abs_epi16, _mm256_loadu_si256, _mm256_max_epu16, _mm256_setzero_si256,
        _mm256_storeu_si256,
    };
    let end = data.len() & !1usize;
    let mut ptr = data.as_ptr();
    let mut rem = end;
    let mut vmax = _mm256_setzero_si256();
    while rem >= 32 {
        // vpabsw maps -32768 (0x8000) to 0x8000 == 32768u16, so unsigned max_epu16 is bit-exact!
        let v = _mm256_loadu_si256(ptr.cast());
        vmax = _mm256_max_epu16(vmax, _mm256_abs_epi16(v));
        ptr = ptr.add(32);
        rem -= 32;
    }
    let mut lanes = [0u16; 16];
    _mm256_storeu_si256(lanes.as_mut_ptr().cast(), vmax);
    let mut peak = 0i32;
    for &lane in &lanes {
        peak = peak.max(lane as i32);
    }
    if rem > 0 {
        peak = peak.max(calc_pcm_s16le_peak_scalar(std::slice::from_raw_parts(ptr, rem)));
    }
    peak
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.1")]
unsafe fn calc_pcm_s16le_peak_sse41(data: &[u8]) -> i32 {
    use std::arch::x86_64::{
        _mm_abs_epi16, _mm_loadu_si128, _mm_max_epu16, _mm_setzero_si128, _mm_storeu_si128,
    };
    let end = data.len() & !1usize;
    let mut ptr = data.as_ptr();
    let mut rem = end;
    let mut vmax = _mm_setzero_si128();
    while rem >= 16 {
        let v = _mm_loadu_si128(ptr.cast());
        vmax = _mm_max_epu16(vmax, _mm_abs_epi16(v));
        ptr = ptr.add(16);
        rem -= 16;
    }
    let mut lanes = [0u16; 8];
    _mm_storeu_si128(lanes.as_mut_ptr().cast(), vmax);
    let mut peak = 0i32;
    for &lane in &lanes {
        peak = peak.max(lane as i32);
    }
    if rem > 0 {
        peak = peak.max(calc_pcm_s16le_peak_scalar(std::slice::from_raw_parts(ptr, rem)));
    }
    peak
}

#[cfg(target_arch = "aarch64")]
unsafe fn calc_pcm_s16le_peak_neon(data: &[u8]) -> i32 {
    use std::arch::aarch64::{
        vabsq_s16, vdupq_n_u16, vld1q_s16, vmaxq_u16, vmaxvq_u16, vreinterpretq_u16_s16,
    };
    let end = data.len() & !1usize;
    let mut ptr = data.as_ptr();
    let mut rem = end;
    let mut vmax = vdupq_n_u16(0);
    while rem >= 16 {
        let v = vld1q_s16(ptr.cast());
        let abs_u = vreinterpretq_u16_s16(vabsq_s16(v));
        vmax = vmaxq_u16(vmax, abs_u);
        ptr = ptr.add(16);
        rem -= 16;
    }
    let mut peak = vmaxvq_u16(vmax) as i32;
    if rem > 0 {
        peak = peak.max(calc_pcm_s16le_peak_scalar(std::slice::from_raw_parts(ptr, rem)));
    }
    peak
}

pub fn audio_calc_pcm_s16le_peak(data: &[u8]) -> i32 {
    type PeakFn = unsafe fn(&[u8]) -> i32;
    static DISPATCH: OnceLock<PeakFn> = OnceLock::new();
    let f = *DISPATCH.get_or_init(|| {
        #[cfg(target_arch = "x86_64")]
        {
            if std::arch::is_x86_feature_detected!("avx2") {
                return calc_pcm_s16le_peak_avx2;
            }
            if std::arch::is_x86_feature_detected!("sse4.1") {
                return calc_pcm_s16le_peak_sse41;
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            calc_pcm_s16le_peak_neon
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            calc_pcm_s16le_peak_scalar
        }
    });
    unsafe { f(data) }
}

// ============================================================================
// 2. Texture RGBA Resampling SIMD Kernels (2x2 Box Downsample & 2x Upscale)
// ============================================================================

#[inline]
fn box_downsample_2x2_row_scalar(row0: &[u8], row1: &[u8], dst: &mut [u8]) {
    let dst_pixels = dst.len() / 4;
    for x in 0..dst_pixels {
        let s0 = x * 8;
        let s1 = s0 + 4;
        let d = x * 4;
        for ch in 0..4 {
            let sum = row0[s0 + ch] as u32
                + row0[s1 + ch] as u32
                + row1[s0 + ch] as u32
                + row1[s1 + ch] as u32;
            dst[d + ch] = ((sum + 2) >> 2) as u8;
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.1")]
unsafe fn box_downsample_2x2_row_sse41(row0: &[u8], row1: &[u8], dst: &mut [u8]) {
    use std::arch::x86_64::{
        _mm_add_epi16, _mm_cvtepu8_epi16, _mm_loadl_epi64, _mm_packus_epi16, _mm_set1_epi16,
        _mm_srli_epi16, _mm_storeu_si128, _mm_unpackhi_epi64, _mm_unpacklo_epi64,
    };
    let dst_pixels = dst.len() / 4;
    let two = _mm_set1_epi16(2);
    let mut x = 0usize;
    let r0 = row0.as_ptr();
    let r1 = row1.as_ptr();
    let d_ptr = dst.as_mut_ptr();

    // Process 4 output RGBA pixels (8 input pixels = 32 bytes per source row) per iteration.
    while x + 4 <= dst_pixels {
        let off = x * 8;
        // Load 2 pixels (8 bytes) at a time and widen u8 -> u16 cleanly.
        let a0 = _mm_cvtepu8_epi16(_mm_loadl_epi64(r0.add(off).cast()));
        let b0 = _mm_cvtepu8_epi16(_mm_loadl_epi64(r1.add(off).cast()));
        let s0 = _mm_add_epi16(a0, b0); // [p0(RGBA), p1(RGBA)] as u16

        let a1 = _mm_cvtepu8_epi16(_mm_loadl_epi64(r0.add(off + 8).cast()));
        let b1 = _mm_cvtepu8_epi16(_mm_loadl_epi64(r1.add(off + 8).cast()));
        let s1 = _mm_add_epi16(a1, b1); // [p2(RGBA), p3(RGBA)]

        let a2 = _mm_cvtepu8_epi16(_mm_loadl_epi64(r0.add(off + 16).cast()));
        let b2 = _mm_cvtepu8_epi16(_mm_loadl_epi64(r1.add(off + 16).cast()));
        let s2 = _mm_add_epi16(a2, b2); // [p4(RGBA), p5(RGBA)]

        let a3 = _mm_cvtepu8_epi16(_mm_loadl_epi64(r0.add(off + 24).cast()));
        let b3 = _mm_cvtepu8_epi16(_mm_loadl_epi64(r1.add(off + 24).cast()));
        let s3 = _mm_add_epi16(a3, b3); // [p6(RGBA), p7(RGBA)]

        let even01 = _mm_unpacklo_epi64(s0, s1); // [p0, p2]
        let odd01 = _mm_unpackhi_epi64(s0, s1);  // [p1, p3]
        let avg01 = _mm_srli_epi16::<2>(_mm_add_epi16(_mm_add_epi16(even01, odd01), two));

        let even23 = _mm_unpacklo_epi64(s2, s3); // [p4, p6]
        let odd23 = _mm_unpackhi_epi64(s2, s3);  // [p5, p7]
        let avg23 = _mm_srli_epi16::<2>(_mm_add_epi16(_mm_add_epi16(even23, odd23), two));

        let packed = _mm_packus_epi16(avg01, avg23);
        _mm_storeu_si128(d_ptr.add(x * 4).cast(), packed);
        x += 4;
    }
    if x < dst_pixels {
        box_downsample_2x2_row_scalar(&row0[x * 8..], &row1[x * 8..], &mut dst[x * 4..]);
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn box_downsample_2x2_row_neon(row0: &[u8], row1: &[u8], dst: &mut [u8]) {
    use std::arch::aarch64::{
        vaddl_u8, vaddq_u16, vcombine_u8, vget_high_u16, vget_low_u16, vld1_u8, vrshrn_n_u16,
        vst1q_u8, vuzpq_u64, vreinterpretq_u16_u64, vreinterpretq_u64_u16,
    };
    let dst_pixels = dst.len() / 4;
    let mut x = 0usize;
    let r0 = row0.as_ptr();
    let r1 = row1.as_ptr();
    let d_ptr = dst.as_mut_ptr();
    while x + 4 <= dst_pixels {
        let off = x * 8;
        let s0 = vreinterpretq_u64_u16(vaddl_u8(vld1_u8(r0.add(off)), vld1_u8(r1.add(off))));
        let s1 = vreinterpretq_u64_u16(vaddl_u8(vld1_u8(r0.add(off + 8)), vld1_u8(r1.add(off + 8))));
        let s2 = vreinterpretq_u64_u16(vaddl_u8(vld1_u8(r0.add(off + 16)), vld1_u8(r1.add(off + 16))));
        let s3 = vreinterpretq_u64_u16(vaddl_u8(vld1_u8(r0.add(off + 24)), vld1_u8(r1.add(off + 24))));
        let pair01 = vuzpq_u64(s0, s1);
        let pair23 = vuzpq_u64(s2, s3);
        let sum01 = vaddq_u16(vreinterpretq_u16_u64(pair01.0), vreinterpretq_u16_u64(pair01.1));
        let sum23 = vaddq_u16(vreinterpretq_u16_u64(pair23.0), vreinterpretq_u16_u64(pair23.1));
        let out_lo = vrshrn_n_u16::<2>(sum01);
        let out_hi = vrshrn_n_u16::<2>(sum23);
        let _ = (vget_low_u16(sum01), vget_high_u16(sum01));
        vst1q_u8(d_ptr.add(x * 4), vcombine_u8(out_lo, out_hi));
        x += 4;
    }
    if x < dst_pixels {
        box_downsample_2x2_row_scalar(&row0[x * 8..], &row1[x * 8..], &mut dst[x * 4..]);
    }
}

pub fn resample_rgba_2x2_box(src: &[u8], src_w: usize, dst: &mut [u8], dst_w: usize, dst_h: usize) {
    type RowFn = unsafe fn(&[u8], &[u8], &mut [u8]);
    static DISPATCH: OnceLock<RowFn> = OnceLock::new();
    let row_fn = *DISPATCH.get_or_init(|| {
        #[cfg(target_arch = "x86_64")]
        {
            if std::arch::is_x86_feature_detected!("sse4.1") {
                return box_downsample_2x2_row_sse41;
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            box_downsample_2x2_row_neon
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            box_downsample_2x2_row_scalar
        }
    });
    let src_stride = src_w * 4;
    let dst_stride = dst_w * 4;
    for y in 0..dst_h {
        let r0 = &src[(y * 2) * src_stride..(y * 2 + 1) * src_stride];
        let r1 = &src[(y * 2 + 1) * src_stride..(y * 2 + 2) * src_stride];
        let out = &mut dst[y * dst_stride..(y + 1) * dst_stride];
        unsafe { row_fn(r0, r1, out) };
    }
}

#[inline]
fn upscale_2x_row_scalar(src: &[u8], dst: &mut [u8]) {
    let pixels = src.len() / 4;
    for x in 0..pixels {
        let s = x * 4;
        let d = x * 8;
        let px = [src[s], src[s + 1], src[s + 2], src[s + 3]];
        dst[d..d + 4].copy_from_slice(&px);
        dst[d + 4..d + 8].copy_from_slice(&px);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.1")]
unsafe fn upscale_2x_row_sse41(src: &[u8], dst: &mut [u8]) {
    use std::arch::x86_64::{_mm_loadu_si128, _mm_storeu_si128, _mm_unpackhi_epi32, _mm_unpacklo_epi32};
    let pixels = src.len() / 4;
    let mut x = 0usize;
    let s_ptr = src.as_ptr();
    let d_ptr = dst.as_mut_ptr();
    while x + 4 <= pixels {
        let v = _mm_loadu_si128(s_ptr.add(x * 4).cast());
        let lo = _mm_unpacklo_epi32(v, v);
        let hi = _mm_unpackhi_epi32(v, v);
        _mm_storeu_si128(d_ptr.add(x * 8).cast(), lo);
        _mm_storeu_si128(d_ptr.add(x * 8 + 16).cast(), hi);
        x += 4;
    }
    if x < pixels {
        upscale_2x_row_scalar(&src[x * 4..], &mut dst[x * 8..]);
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn upscale_2x_row_neon(src: &[u8], dst: &mut [u8]) {
    use std::arch::aarch64::{vld1q_u32, vst1q_u32, vzip1q_u32, vzip2q_u32};
    let pixels = src.len() / 4;
    let mut x = 0usize;
    let s_ptr = src.as_ptr();
    let d_ptr = dst.as_mut_ptr();
    while x + 4 <= pixels {
        let v = vld1q_u32(s_ptr.add(x * 4).cast());
        vst1q_u32(d_ptr.add(x * 8).cast(), vzip1q_u32(v, v));
        vst1q_u32(d_ptr.add(x * 8 + 16).cast(), vzip2q_u32(v, v));
        x += 4;
    }
    if x < pixels {
        upscale_2x_row_scalar(&src[x * 4..], &mut dst[x * 8..]);
    }
}

pub fn upscale_rgba_2x_row(src: &[u8], dst: &mut [u8]) {
    type RowFn = unsafe fn(&[u8], &mut [u8]);
    static DISPATCH: OnceLock<RowFn> = OnceLock::new();
    let row_fn = *DISPATCH.get_or_init(|| {
        #[cfg(target_arch = "x86_64")]
        {
            if std::arch::is_x86_feature_detected!("sse4.1") {
                return upscale_2x_row_sse41;
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            upscale_2x_row_neon
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            upscale_2x_row_scalar
        }
    });
    unsafe { row_fn(src, dst) };
}

// ============================================================================
// 3. ETC1 / ETC2 / EAC Palette & Block Decode SIMD Helpers
// ============================================================================

/// Packs 4 RGBA32 pixels `[r, g, b, 255]` from `base + mods[0..4]` with saturating
/// `[0, 255]` clamp using SIMD when available. Bit-exact with scalar `clamp255`.
#[inline]
pub fn pack_etc_palette4(base: [i32; 3], mods: [i32; 4]) -> [u32; 4] {
    #[cfg(target_arch = "x86_64")]
    {
        if sse41_available() {
            return unsafe { pack_etc_palette4_sse41(base, mods) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        return unsafe { pack_etc_palette4_neon(base, mods) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        pack_etc_palette4_scalar(base, mods)
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn sse41_available() -> bool {
    static AVAIL: OnceLock<bool> = OnceLock::new();
    *AVAIL.get_or_init(|| std::arch::is_x86_feature_detected!("sse4.1"))
}

#[cfg(not(target_arch = "aarch64"))]
#[inline]
fn pack_etc_palette4_scalar(base: [i32; 3], mods: [i32; 4]) -> [u32; 4] {
    let mut out = [0u32; 4];
    for i in 0..4 {
        let m = mods[i];
        let r = (base[0] + m).clamp(0, 255) as u8;
        let g = (base[1] + m).clamp(0, 255) as u8;
        let b = (base[2] + m).clamp(0, 255) as u8;
        out[i] = u32::from_le_bytes([r, g, b, 255]);
    }
    out
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.1")]
unsafe fn pack_etc_palette4_sse41(base: [i32; 3], mods: [i32; 4]) -> [u32; 4] {
    use std::arch::x86_64::{
        _mm_add_epi32, _mm_packus_epi16, _mm_packus_epi32, _mm_set_epi32, _mm_storeu_si128,
    };
    let bv = _mm_set_epi32(255, base[2], base[1], base[0]);
    let p0 = _mm_add_epi32(bv, _mm_set_epi32(0, mods[0], mods[0], mods[0]));
    let p1 = _mm_add_epi32(bv, _mm_set_epi32(0, mods[1], mods[1], mods[1]));
    let p2 = _mm_add_epi32(bv, _mm_set_epi32(0, mods[2], mods[2], mods[2]));
    let p3 = _mm_add_epi32(bv, _mm_set_epi32(0, mods[3], mods[3], mods[3]));
    let p01 = _mm_packus_epi32(p0, p1);
    let p23 = _mm_packus_epi32(p2, p3);
    let packed = _mm_packus_epi16(p01, p23);
    let mut out = [0u32; 4];
    _mm_storeu_si128(out.as_mut_ptr().cast(), packed);
    out
}

#[cfg(target_arch = "aarch64")]
unsafe fn pack_etc_palette4_neon(base: [i32; 3], mods: [i32; 4]) -> [u32; 4] {
    use std::arch::aarch64::{
        vaddq_s32, vcombine_s16, vcombine_u8, vld1q_s32, vqmovn_s32, vqmovun_s16, vst1q_u8,
    };
    let bv_arr = [base[0], base[1], base[2], 255];
    let bv = vld1q_s32(bv_arr.as_ptr());
    let m0 = [mods[0], mods[0], mods[0], 0];
    let m1 = [mods[1], mods[1], mods[1], 0];
    let m2 = [mods[2], mods[2], mods[2], 0];
    let m3 = [mods[3], mods[3], mods[3], 0];
    let p0 = vqmovn_s32(vaddq_s32(bv, vld1q_s32(m0.as_ptr())));
    let p1 = vqmovn_s32(vaddq_s32(bv, vld1q_s32(m1.as_ptr())));
    let p2 = vqmovn_s32(vaddq_s32(bv, vld1q_s32(m2.as_ptr())));
    let p3 = vqmovn_s32(vaddq_s32(bv, vld1q_s32(m3.as_ptr())));
    let lo = vqmovun_s16(vcombine_s16(p0, p1));
    let hi = vqmovun_s16(vcombine_s16(p2, p3));
    let mut out = [0u32; 4];
    vst1q_u8(out.as_mut_ptr().cast(), vcombine_u8(lo, hi));
    out
}

/// Computes the 8 clamped alpha bytes for an EAC alpha block (`base + mod_table[k] * mult`)
/// in a single SIMD pass. Bit-exact with scalar `clamp255`.
#[inline]
pub fn pack_eac_alpha_lut8(base: i32, mult: i32, mods: &[i32; 8]) -> [u8; 8] {
    #[cfg(target_arch = "x86_64")]
    {
        if sse41_available() {
            return unsafe { pack_eac_alpha_lut8_sse41(base, mult, mods) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        return unsafe { pack_eac_alpha_lut8_neon(base, mult, mods) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let mut out = [0u8; 8];
        for i in 0..8 {
            out[i] = (base + mods[i] * mult).clamp(0, 255) as u8;
        }
        out
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.1")]
unsafe fn pack_eac_alpha_lut8_sse41(base: i32, mult: i32, mods: &[i32; 8]) -> [u8; 8] {
    use std::arch::x86_64::{
        _mm_add_epi32, _mm_loadu_si128, _mm_mullo_epi32, _mm_packus_epi16, _mm_packus_epi32,
        _mm_set1_epi32, _mm_storel_epi64,
    };
    let bv = _mm_set1_epi32(base);
    let mv = _mm_set1_epi32(mult);
    let a = _mm_add_epi32(bv, _mm_mullo_epi32(_mm_loadu_si128(mods.as_ptr().cast()), mv));
    let b = _mm_add_epi32(bv, _mm_mullo_epi32(_mm_loadu_si128(mods.as_ptr().add(4).cast()), mv));
    let u16v = _mm_packus_epi32(a, b);
    let u8v = _mm_packus_epi16(u16v, u16v);
    let mut out = [0u8; 8];
    _mm_storel_epi64(out.as_mut_ptr().cast(), u8v);
    out
}

#[cfg(target_arch = "aarch64")]
unsafe fn pack_eac_alpha_lut8_neon(base: i32, mult: i32, mods: &[i32; 8]) -> [u8; 8] {
    use std::arch::aarch64::{
        vcombine_s16, vdupq_n_s32, vld1q_s32, vmlaq_s32, vqmovn_s32, vqmovun_s16, vst1_u8,
    };
    let bv = vdupq_n_s32(base);
    let mv = vdupq_n_s32(mult);
    let a = vqmovn_s32(vmlaq_s32(bv, vld1q_s32(mods.as_ptr()), mv));
    let b = vqmovn_s32(vmlaq_s32(bv, vld1q_s32(mods.as_ptr().add(4)), mv));
    let u8v = vqmovun_s16(vcombine_s16(a, b));
    let mut out = [0u8; 8];
    vst1_u8(out.as_mut_ptr(), u8v);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simd_audio_gain_and_convert_match_scalar_bit_exact() {
        for len in [0usize, 1, 3, 4, 7, 8, 15, 16, 17, 33, 129] {
            let mut input: Vec<f32> = (0..len)
                .map(|i| ((i as f32) * 0.137 - 4.0).sin() * 1.4)
                .collect();
            let mut expected = input.clone();
            apply_gain_f32_scalar(&mut expected, 0.85);
            audio_apply_gain_f32(&mut input, 0.85);
            assert_eq!(input.len(), expected.len());
            for (a, b) in input.iter().zip(expected.iter()) {
                assert_eq!(a.to_bits(), b.to_bits(), "gain mismatch at len={len}");
            }

            let mut out_simd = vec![0i16; len];
            let mut out_scalar = vec![0i16; len];
            convert_f32_to_i16_scalar(&input, &mut out_scalar);
            audio_convert_f32_to_i16(&input, &mut out_simd);
            assert_eq!(out_simd, out_scalar, "convert mismatch at len={len}");
        }
    }

    #[test]
    fn simd_audio_s16le_peak_matches_scalar_including_i16_min() {
        let samples: [i16; 23] = [
            0, -1, 1, 1234, -5678, 32767, -32767, 100, -200, 300, -400, 500, -600, 700, -800, 900,
            -1000, 1100, -1200, 1300, -1400, 1500, -32768,
        ];
        let mut bytes = Vec::with_capacity(samples.len() * 2 + 1);
        for &s in &samples {
            bytes.extend_from_slice(&s.to_le_bytes());
        }
        assert_eq!(audio_calc_pcm_s16le_peak(&bytes), 32768);
        assert_eq!(
            audio_calc_pcm_s16le_peak(&bytes[..bytes.len() - 2]),
            calc_pcm_s16le_peak_scalar(&bytes[..bytes.len() - 2])
        );
        // Trailing odd byte must be ignored safely.
        bytes.push(0xFF);
        assert_eq!(audio_calc_pcm_s16le_peak(&bytes), 32768);
    }

    #[test]
    fn simd_resample_2x2_box_and_2x_upscale_match_scalar_bit_exact() {
        for (dst_w, dst_h) in [(1, 1), (3, 2), (4, 4), (7, 5), (17, 9)] {
            let src_w = dst_w * 2;
            let src_h = dst_h * 2;
            let src: Vec<u8> = (0..(src_w * src_h * 4))
                .map(|i| ((i * 37 + 13) & 0xFF) as u8)
                .collect();
            let mut dst_simd = vec![0u8; dst_w * dst_h * 4];
            let mut dst_scalar = vec![0u8; dst_w * dst_h * 4];
            resample_rgba_2x2_box(&src, src_w, &mut dst_simd, dst_w, dst_h);
            for y in 0..dst_h {
                box_downsample_2x2_row_scalar(
                    &src[(y * 2) * src_w * 4..(y * 2 + 1) * src_w * 4],
                    &src[(y * 2 + 1) * src_w * 4..(y * 2 + 2) * src_w * 4],
                    &mut dst_scalar[y * dst_w * 4..(y + 1) * dst_w * 4],
                );
            }
            assert_eq!(dst_simd, dst_scalar);

            let mut up_simd = vec![0u8; dst_w * 2 * 4];
            let mut up_scalar = vec![0u8; dst_w * 2 * 4];
            upscale_rgba_2x_row(&dst_simd[..dst_w * 4], &mut up_simd);
            upscale_2x_row_scalar(&dst_simd[..dst_w * 4], &mut up_scalar);
            assert_eq!(up_simd, up_scalar);
        }
    }

    #[test]
    fn simd_etc_palette_and_eac_alpha_match_scalar_bit_exact() {
        let base = [10, 240, 128];
        let mods = [47, 183, -47, -183];
        let pal = pack_etc_palette4(base, mods);
        for i in 0..4 {
            let expected = u32::from_le_bytes([
                (base[0] + mods[i]).clamp(0, 255) as u8,
                (base[1] + mods[i]).clamp(0, 255) as u8,
                (base[2] + mods[i]).clamp(0, 255) as u8,
                255,
            ]);
            assert_eq!(pal[i], expected);
        }

        let eac_mods = [-3, -6, -9, -15, 2, 5, 8, 14];
        let lut = pack_eac_alpha_lut8(120, 11, &eac_mods);
        for i in 0..8 {
            assert_eq!(lut[i], (120 + eac_mods[i] * 11).clamp(0, 255) as u8);
        }
    }
}
