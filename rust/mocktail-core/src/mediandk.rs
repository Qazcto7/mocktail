//! Memory-safe Android MediaNDK (`AMediaFormat`, `AMediaCodec`, `AImageReader`,
//! `AImage`, `AHardwareBuffer`) runtime backing for `libmediandk.so`.
//!
//! `AMediaFormat` provides a real, typed key-value metadata store with valid
//! lifetime semantics for string/buffer getters and `toString()`.
//! `AMediaCodec` and `AImageReader` remain fail-closed (no fake hardware
//! decoder/encoder claiming success), returning standard Android NDK status
//! codes so callers fall back cleanly to their software paths.

use std::collections::BTreeMap;
use std::ffi::{c_char, c_void, CStr, CString};
use std::fmt::Write as _;

pub const AMEDIA_OK: i32 = 0;
pub const AMEDIA_ERROR_UNKNOWN: i32 = -10000;
pub const AMEDIA_ERROR_INVALID_PARAMETER: i32 = -10004;
pub const AMEDIA_ERROR_UNSUPPORTED: i32 = -10007;

enum FormatValue {
    Int32(i32),
    Int64(i64),
    Float(f32),
    String(CString),
    Buffer(Vec<u8>),
}

/// Opaque Rust-owned backing struct for Android `AMediaFormat`.
pub struct MocktailRustMediaFormat {
    entries: BTreeMap<String, FormatValue>,
    cached_summary: Option<CString>,
}

impl MocktailRustMediaFormat {
    fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            cached_summary: None,
        }
    }

    fn insert(&mut self, key: String, value: FormatValue) {
        self.entries.insert(key, value);
        self.cached_summary = None;
    }

    fn summary_cstr(&mut self) -> &CStr {
        if self.cached_summary.is_none() {
            let mut out = String::from("{");
            for (idx, (key, val)) in self.entries.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                match val {
                    FormatValue::Int32(v) => {
                        let _ = write!(out, "{key}: {v}");
                    }
                    FormatValue::Int64(v) => {
                        let _ = write!(out, "{key}: {v}");
                    }
                    FormatValue::Float(v) => {
                        let _ = write!(out, "{key}: {v}");
                    }
                    FormatValue::String(s) => {
                        let _ = write!(out, "{key}: {}", s.to_string_lossy());
                    }
                    FormatValue::Buffer(b) => {
                        let _ = write!(out, "{key}: <{} bytes>", b.len());
                    }
                }
            }
            out.push('}');
            let sanitized = out.replace('\0', "");
            self.cached_summary = Some(
                CString::new(sanitized)
                    .unwrap_or_else(|_| CString::new("{}").expect("static valid CString")),
            );
        }
        self.cached_summary.as_deref().unwrap()
    }
}

unsafe fn cstr_to_str<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    CStr::from_ptr(ptr).to_str().ok()
}

// ============================================================================
// AMediaFormat C ABI
// ============================================================================

#[no_mangle]
pub extern "C" fn mocktail_rust_media_format_new() -> *mut MocktailRustMediaFormat {
    Box::into_raw(Box::new(MocktailRustMediaFormat::new()))
}

#[no_mangle]
pub unsafe extern "C" fn mocktail_rust_media_format_delete(fmt: *mut MocktailRustMediaFormat) {
    if !fmt.is_null() {
        drop(Box::from_raw(fmt));
    }
}

#[no_mangle]
pub unsafe extern "C" fn mocktail_rust_media_format_set_int32(
    fmt: *mut MocktailRustMediaFormat,
    key: *const c_char,
    value: i32,
) {
    let (Some(format), Some(k)) = (fmt.as_mut(), cstr_to_str(key)) else {
        return;
    };
    if !k.is_empty() {
        format.insert(k.to_string(), FormatValue::Int32(value));
    }
}

#[no_mangle]
pub unsafe extern "C" fn mocktail_rust_media_format_get_int32(
    fmt: *const MocktailRustMediaFormat,
    key: *const c_char,
    out_value: *mut i32,
) -> bool {
    let (Some(format), Some(k), Some(out)) = (fmt.as_ref(), cstr_to_str(key), out_value.as_mut())
    else {
        if let Some(out) = out_value.as_mut() {
            *out = 0;
        }
        return false;
    };
    match format.entries.get(k) {
        Some(FormatValue::Int32(v)) => {
            *out = *v;
            true
        }
        _ => {
            *out = 0;
            false
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn mocktail_rust_media_format_set_int64(
    fmt: *mut MocktailRustMediaFormat,
    key: *const c_char,
    value: i64,
) {
    let (Some(format), Some(k)) = (fmt.as_mut(), cstr_to_str(key)) else {
        return;
    };
    if !k.is_empty() {
        format.insert(k.to_string(), FormatValue::Int64(value));
    }
}

#[no_mangle]
pub unsafe extern "C" fn mocktail_rust_media_format_get_int64(
    fmt: *const MocktailRustMediaFormat,
    key: *const c_char,
    out_value: *mut i64,
) -> bool {
    let (Some(format), Some(k), Some(out)) = (fmt.as_ref(), cstr_to_str(key), out_value.as_mut())
    else {
        if let Some(out) = out_value.as_mut() {
            *out = 0;
        }
        return false;
    };
    match format.entries.get(k) {
        Some(FormatValue::Int64(v)) => {
            *out = *v;
            true
        }
        _ => {
            *out = 0;
            false
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn mocktail_rust_media_format_set_float(
    fmt: *mut MocktailRustMediaFormat,
    key: *const c_char,
    value: f32,
) {
    let (Some(format), Some(k)) = (fmt.as_mut(), cstr_to_str(key)) else {
        return;
    };
    if !k.is_empty() {
        format.insert(k.to_string(), FormatValue::Float(value));
    }
}

#[no_mangle]
pub unsafe extern "C" fn mocktail_rust_media_format_get_float(
    fmt: *const MocktailRustMediaFormat,
    key: *const c_char,
    out_value: *mut f32,
) -> bool {
    let (Some(format), Some(k), Some(out)) = (fmt.as_ref(), cstr_to_str(key), out_value.as_mut())
    else {
        if let Some(out) = out_value.as_mut() {
            *out = 0.0;
        }
        return false;
    };
    match format.entries.get(k) {
        Some(FormatValue::Float(v)) => {
            *out = *v;
            true
        }
        _ => {
            *out = 0.0;
            false
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn mocktail_rust_media_format_set_string(
    fmt: *mut MocktailRustMediaFormat,
    key: *const c_char,
    value: *const c_char,
) {
    let (Some(format), Some(k)) = (fmt.as_mut(), cstr_to_str(key)) else {
        return;
    };
    if k.is_empty() || value.is_null() {
        return;
    }
    let val_bytes = CStr::from_ptr(value).to_bytes();
    if let Ok(owned) = CString::new(val_bytes) {
        format.insert(k.to_string(), FormatValue::String(owned));
    }
}

#[no_mangle]
pub unsafe extern "C" fn mocktail_rust_media_format_get_string(
    fmt: *const MocktailRustMediaFormat,
    key: *const c_char,
    out_value: *mut *const c_char,
) -> bool {
    let (Some(format), Some(k), Some(out)) = (fmt.as_ref(), cstr_to_str(key), out_value.as_mut())
    else {
        if let Some(out) = out_value.as_mut() {
            *out = std::ptr::null();
        }
        return false;
    };
    match format.entries.get(k) {
        Some(FormatValue::String(v)) => {
            *out = v.as_ptr();
            true
        }
        _ => {
            *out = std::ptr::null();
            false
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn mocktail_rust_media_format_set_buffer(
    fmt: *mut MocktailRustMediaFormat,
    key: *const c_char,
    data: *const c_void,
    size: usize,
) {
    let (Some(format), Some(k)) = (fmt.as_mut(), cstr_to_str(key)) else {
        return;
    };
    if k.is_empty() {
        return;
    }
    if data.is_null() && size > 0 {
        return;
    }
    let bytes = if size == 0 {
        Vec::new()
    } else {
        std::slice::from_raw_parts(data.cast::<u8>(), size).to_vec()
    };
    format.insert(k.to_string(), FormatValue::Buffer(bytes));
}

#[no_mangle]
pub unsafe extern "C" fn mocktail_rust_media_format_get_buffer(
    fmt: *const MocktailRustMediaFormat,
    key: *const c_char,
    out_data: *mut *mut c_void,
    out_size: *mut usize,
) -> bool {
    if let Some(d) = out_data.as_mut() {
        *d = std::ptr::null_mut();
    }
    if let Some(s) = out_size.as_mut() {
        *s = 0;
    }
    let (Some(format), Some(k), Some(d_out), Some(s_out)) = (
        fmt.as_ref(),
        cstr_to_str(key),
        out_data.as_mut(),
        out_size.as_mut(),
    ) else {
        return false;
    };
    match format.entries.get(k) {
        Some(FormatValue::Buffer(buf)) => {
            *d_out = buf.as_ptr().cast_mut().cast::<c_void>();
            *s_out = buf.len();
            true
        }
        _ => false,
    }
}

#[no_mangle]
pub unsafe extern "C" fn mocktail_rust_media_format_to_string(
    fmt: *mut MocktailRustMediaFormat,
) -> *const c_char {
    static EMPTY: &[u8] = b"{}\0";
    let Some(format) = fmt.as_mut() else {
        return EMPTY.as_ptr().cast::<c_char>();
    };
    format.summary_cstr().as_ptr()
}

// ============================================================================
// AMediaCodec C ABI (fail-closed: no fake hardware codec)
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn mocktail_rust_media_codec_create_by_name(
    name: *const c_char,
) -> *mut c_void {
    let _ = cstr_to_str(name);
    std::ptr::null_mut()
}

#[no_mangle]
pub unsafe extern "C" fn mocktail_rust_media_codec_create_decoder_by_type(
    mime_type: *const c_char,
) -> *mut c_void {
    let _ = cstr_to_str(mime_type);
    std::ptr::null_mut()
}

#[no_mangle]
pub unsafe extern "C" fn mocktail_rust_media_codec_create_encoder_by_type(
    mime_type: *const c_char,
) -> *mut c_void {
    let _ = cstr_to_str(mime_type);
    std::ptr::null_mut()
}

#[no_mangle]
pub extern "C" fn mocktail_rust_media_codec_delete(_codec: *mut c_void) -> i32 {
    AMEDIA_OK
}

#[no_mangle]
pub extern "C" fn mocktail_rust_media_codec_configure(
    codec: *mut c_void,
    _format: *const MocktailRustMediaFormat,
    _surface: *mut c_void,
    _crypto: *mut c_void,
    _flags: u32,
) -> i32 {
    if codec.is_null() {
        AMEDIA_ERROR_INVALID_PARAMETER
    } else {
        AMEDIA_ERROR_UNSUPPORTED
    }
}

#[no_mangle]
pub extern "C" fn mocktail_rust_media_codec_start(codec: *mut c_void) -> i32 {
    if codec.is_null() {
        AMEDIA_ERROR_INVALID_PARAMETER
    } else {
        AMEDIA_ERROR_UNSUPPORTED
    }
}

#[no_mangle]
pub extern "C" fn mocktail_rust_media_codec_stop(_codec: *mut c_void) -> i32 {
    AMEDIA_OK
}

#[no_mangle]
pub extern "C" fn mocktail_rust_media_codec_flush(_codec: *mut c_void) -> i32 {
    AMEDIA_OK
}

#[no_mangle]
pub unsafe extern "C" fn mocktail_rust_media_codec_get_input_buffer(
    _codec: *mut c_void,
    _idx: usize,
    out_size: *mut usize,
) -> *mut u8 {
    if let Some(s) = out_size.as_mut() {
        *s = 0;
    }
    std::ptr::null_mut()
}

#[no_mangle]
pub unsafe extern "C" fn mocktail_rust_media_codec_get_output_buffer(
    _codec: *mut c_void,
    _idx: usize,
    out_size: *mut usize,
) -> *mut u8 {
    if let Some(s) = out_size.as_mut() {
        *s = 0;
    }
    std::ptr::null_mut()
}

#[no_mangle]
pub extern "C" fn mocktail_rust_media_codec_dequeue_input_buffer(
    _codec: *mut c_void,
    _timeout_us: i64,
) -> isize {
    -1
}

#[no_mangle]
pub extern "C" fn mocktail_rust_media_codec_dequeue_output_buffer(
    _codec: *mut c_void,
    _info: *mut c_void,
    _timeout_us: i64,
) -> isize {
    -1
}

#[no_mangle]
pub extern "C" fn mocktail_rust_media_codec_queue_input_buffer(
    codec: *mut c_void,
    _idx: usize,
    _offset: usize,
    _size: usize,
    _time: u64,
    _flags: u32,
) -> i32 {
    if codec.is_null() {
        AMEDIA_ERROR_INVALID_PARAMETER
    } else {
        AMEDIA_ERROR_UNSUPPORTED
    }
}

#[no_mangle]
pub extern "C" fn mocktail_rust_media_codec_release_output_buffer(
    _codec: *mut c_void,
    _idx: usize,
    _render: bool,
) -> i32 {
    AMEDIA_OK
}

#[no_mangle]
pub extern "C" fn mocktail_rust_media_codec_get_output_format(
    codec: *mut c_void,
) -> *mut MocktailRustMediaFormat {
    if codec.is_null() {
        return std::ptr::null_mut();
    }
    mocktail_rust_media_format_new()
}

// ============================================================================
// AImageReader / AImage / AHardwareBuffer C ABI
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn mocktail_rust_image_reader_new_with_usage(
    width: i32,
    height: i32,
    _format: i32,
    _usage: u64,
    max_images: i32,
    out_reader: *mut *mut c_void,
) -> i32 {
    if let Some(r) = out_reader.as_mut() {
        *r = std::ptr::null_mut();
    } else {
        return AMEDIA_ERROR_INVALID_PARAMETER;
    }
    if width <= 0 || height <= 0 || max_images <= 0 {
        return AMEDIA_ERROR_INVALID_PARAMETER;
    }
    AMEDIA_ERROR_UNSUPPORTED
}

#[no_mangle]
pub extern "C" fn mocktail_rust_image_reader_delete(_reader: *mut c_void) {}

#[no_mangle]
pub unsafe extern "C" fn mocktail_rust_image_reader_get_window(
    reader: *mut c_void,
    out_window: *mut *mut c_void,
) -> i32 {
    if let Some(w) = out_window.as_mut() {
        *w = std::ptr::null_mut();
    }
    if reader.is_null() || out_window.is_null() {
        AMEDIA_ERROR_INVALID_PARAMETER
    } else {
        AMEDIA_ERROR_UNSUPPORTED
    }
}

#[no_mangle]
pub unsafe extern "C" fn mocktail_rust_image_reader_acquire_next_image(
    reader: *mut c_void,
    out_image: *mut *mut c_void,
) -> i32 {
    if let Some(img) = out_image.as_mut() {
        *img = std::ptr::null_mut();
    }
    if reader.is_null() || out_image.is_null() {
        AMEDIA_ERROR_INVALID_PARAMETER
    } else {
        AMEDIA_ERROR_UNSUPPORTED
    }
}

#[no_mangle]
pub extern "C" fn mocktail_rust_image_delete(_image: *mut c_void) {}

#[no_mangle]
pub unsafe extern "C" fn mocktail_rust_image_get_timestamp(
    image: *const c_void,
    out_timestamp: *mut i64,
) -> i32 {
    if let Some(ts) = out_timestamp.as_mut() {
        *ts = 0;
    }
    if image.is_null() || out_timestamp.is_null() {
        AMEDIA_ERROR_INVALID_PARAMETER
    } else {
        AMEDIA_ERROR_UNSUPPORTED
    }
}

#[no_mangle]
pub unsafe extern "C" fn mocktail_rust_image_get_hardware_buffer(
    image: *const c_void,
    out_buffer: *mut *mut c_void,
) -> i32 {
    if let Some(buf) = out_buffer.as_mut() {
        *buf = std::ptr::null_mut();
    }
    if image.is_null() || out_buffer.is_null() {
        AMEDIA_ERROR_INVALID_PARAMETER
    } else {
        AMEDIA_ERROR_UNSUPPORTED
    }
}

#[no_mangle]
pub extern "C" fn mocktail_rust_hardware_buffer_acquire(_buffer: *mut c_void) {}

#[no_mangle]
pub extern "C" fn mocktail_rust_hardware_buffer_release(_buffer: *mut c_void) {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn media_format_roundtrips_all_types_and_summary() {
        unsafe {
            let fmt = mocktail_rust_media_format_new();
            assert!(!fmt.is_null());

            let k_mime = CString::new("mime").unwrap();
            let v_mime = CString::new("video/avc").unwrap();
            let k_w = CString::new("width").unwrap();
            let k_dur = CString::new("durationUs").unwrap();
            let k_fps = CString::new("frame-rate").unwrap();
            let k_csd = CString::new("csd-0").unwrap();
            let payload: [u8; 4] = [0x00, 0x00, 0x00, 0x01];

            mocktail_rust_media_format_set_string(fmt, k_mime.as_ptr(), v_mime.as_ptr());
            mocktail_rust_media_format_set_int32(fmt, k_w.as_ptr(), 1280);
            mocktail_rust_media_format_set_int64(fmt, k_dur.as_ptr(), 42_000_000);
            mocktail_rust_media_format_set_float(fmt, k_fps.as_ptr(), 60.0);
            mocktail_rust_media_format_set_buffer(
                fmt,
                k_csd.as_ptr(),
                payload.as_ptr().cast(),
                payload.len(),
            );

            let mut w = 0i32;
            assert!(mocktail_rust_media_format_get_int32(fmt, k_w.as_ptr(), &mut w));
            assert_eq!(w, 1280);

            let mut dur = 0i64;
            assert!(mocktail_rust_media_format_get_int64(fmt, k_dur.as_ptr(), &mut dur));
            assert_eq!(dur, 42_000_000);

            let mut fps = 0.0f32;
            assert!(mocktail_rust_media_format_get_float(fmt, k_fps.as_ptr(), &mut fps));
            assert!((fps - 60.0).abs() < 1e-6);

            let mut out_str: *const c_char = std::ptr::null();
            assert!(mocktail_rust_media_format_get_string(
                fmt,
                k_mime.as_ptr(),
                &mut out_str
            ));
            assert_eq!(CStr::from_ptr(out_str).to_str().unwrap(), "video/avc");

            let mut out_buf: *mut c_void = std::ptr::null_mut();
            let mut out_len = 0usize;
            assert!(mocktail_rust_media_format_get_buffer(
                fmt,
                k_csd.as_ptr(),
                &mut out_buf,
                &mut out_len
            ));
            assert_eq!(out_len, 4);
            assert_eq!(
                std::slice::from_raw_parts(out_buf.cast::<u8>(), out_len),
                &payload
            );

            let summary = CStr::from_ptr(mocktail_rust_media_format_to_string(fmt))
                .to_str()
                .unwrap();
            assert!(summary.contains("mime: video/avc"));
            assert!(summary.contains("width: 1280"));
            assert!(summary.contains("csd-0: <4 bytes>"));

            // Type mismatch returns false and zeroes out parameter.
            let mut wrong = 99i32;
            assert!(!mocktail_rust_media_format_get_int32(
                fmt,
                k_mime.as_ptr(),
                &mut wrong
            ));
            assert_eq!(wrong, 0);

            mocktail_rust_media_format_delete(fmt);
            // Null delete is safe.
            mocktail_rust_media_format_delete(std::ptr::null_mut());
        }
    }

    #[test]
    fn media_codec_and_image_reader_fail_closed_safely() {
        unsafe {
            let name = CString::new("OMX.google.h264.decoder").unwrap();
            assert!(mocktail_rust_media_codec_create_by_name(name.as_ptr()).is_null());
            assert!(mocktail_rust_media_codec_create_by_name(std::ptr::null()).is_null());
            assert!(mocktail_rust_media_codec_get_output_format(std::ptr::null_mut()).is_null());
            assert_eq!(
                mocktail_rust_media_codec_configure(
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    0
                ),
                AMEDIA_ERROR_INVALID_PARAMETER
            );

            let mut out_sz = 123usize;
            assert!(mocktail_rust_media_codec_get_input_buffer(
                std::ptr::null_mut(),
                0,
                &mut out_sz
            )
            .is_null());
            assert_eq!(out_sz, 0);

            let mut reader: *mut c_void = std::ptr::dangling_mut();
            assert_eq!(
                mocktail_rust_image_reader_new_with_usage(1280, 720, 1, 0, 2, &mut reader),
                AMEDIA_ERROR_UNSUPPORTED
            );
            assert!(reader.is_null());
            assert_eq!(
                mocktail_rust_image_reader_new_with_usage(0, 720, 1, 0, 2, &mut reader),
                AMEDIA_ERROR_INVALID_PARAMETER
            );
        }
    }
}
