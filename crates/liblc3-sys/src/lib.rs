//! FFI bindings to Google's liblc3 library, compiled with LC3_PLUS=1.
//!
//! Provides raw `extern "C"` access to the LC3/LC3plus encoder functions.
//! The liblc3 C library is compiled from source during `cargo build` via build.rs.
//!
//! Safety: All functions are `unsafe` C FFI. Callers must ensure correct
//! buffer sizes, valid pointers, and proper encoder lifecycle.

#![allow(non_camel_case_types)]

use std::os::raw::c_int;

/// PCM sample format for encoder input.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum lc3_pcm_format {
    /// Signed 16 bits, in 16-bit words (int16_t)
    LC3_PCM_FORMAT_S16 = 0,
    /// Signed 24 bits, in 32-bit words (int32_t), sign-extended
    LC3_PCM_FORMAT_S24 = 1,
    /// Signed 24 bits packed in 3 bytes little endian
    LC3_PCM_FORMAT_S24_3LE = 2,
    /// Floating point 32 bits (float), range -1 to 1
    LC3_PCM_FORMAT_FLOAT = 3,
}

/// Opaque encoder handle. Points to a `struct lc3_encoder` allocated
/// in caller-owned memory.
pub type lc3_encoder_t = *mut std::ffi::c_void;

extern "C" {
    /// Return size needed for an encoder context.
    ///
    /// # Arguments
    /// * `hrmode` - Enable High-Resolution mode (LC3plus HR)
    /// * `dt_us` - Frame duration in microseconds (2500, 5000, 7500, 10000)
    /// * `sr_hz` - Sample rate in Hz (8000, 16000, 24000, 32000, 44100, 48000)
    ///
    /// # Returns
    /// Size in bytes of the encoder context, 0 on bad parameters.
    pub fn lc3_hr_encoder_size(hrmode: bool, dt_us: c_int, sr_hz: c_int) -> u32;

    /// Setup an encoder.
    ///
    /// # Arguments
    /// * `hrmode` - Enable High-Resolution mode
    /// * `dt_us` - Frame duration in microseconds
    /// * `sr_hz` - Codec sample rate in Hz
    /// * `sr_pcm_hz` - Input PCM sample rate, or 0 to match sr_hz
    /// * `mem` - Encoder memory, aligned to pointer size, of at least
    ///   `lc3_hr_encoder_size()` bytes
    ///
    /// # Returns
    /// Encoder handle (pointer into `mem`), NULL on bad parameters.
    pub fn lc3_hr_setup_encoder(
        hrmode: bool,
        dt_us: c_int,
        sr_hz: c_int,
        sr_pcm_hz: c_int,
        mem: *mut u8,
    ) -> lc3_encoder_t;

    /// Encode one frame of PCM audio.
    ///
    /// # Arguments
    /// * `encoder` - Encoder handle from `lc3_hr_setup_encoder`
    /// * `fmt` - PCM input format
    /// * `pcm` - Input PCM samples
    /// * `stride` - Stride between consecutive samples (1 for mono, 2 for stereo)
    /// * `nbytes` - Target output size in bytes (156 for B&O Mozart LC3plus HR mono)
    /// * `out` - Output buffer of at least `nbytes` size
    ///
    /// # Returns
    /// 0 on success, -1 on error.
    pub fn lc3_encode(
        encoder: lc3_encoder_t,
        fmt: lc3_pcm_format,
        pcm: *const std::ffi::c_void,
        stride: c_int,
        nbytes: c_int,
        out: *mut u8,
    ) -> c_int;

    /// Return the number of PCM samples in a frame.
    ///
    /// For 48kHz/10ms LC3plus HR: returns 480 (48000 * 0.010).
    ///
    /// # Returns
    /// Number of samples per frame, -1 on bad parameters.
    pub fn lc3_hr_frame_samples(hrmode: bool, dt_us: c_int, sr_hz: c_int) -> c_int;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test 1: lc3_hr_encoder_size returns non-zero for valid 48kHz/10ms HR mode parameters.
    #[test]
    fn test_encoder_size_nonzero() {
        let size = unsafe { lc3_hr_encoder_size(true, 10_000, 48_000) };
        assert!(
            size > 0,
            "lc3_hr_encoder_size(true, 10000, 48000) must return non-zero, got {size}"
        );
    }

    /// Test 2: lc3_hr_setup_encoder returns non-null encoder handle for valid parameters.
    #[test]
    fn test_setup_encoder_nonnull() {
        let size = unsafe { lc3_hr_encoder_size(true, 10_000, 48_000) };
        assert!(size > 0, "encoder size must be > 0");

        // Allocate aligned memory for the encoder context
        let layout = std::alloc::Layout::from_size_align(size as usize, 8).unwrap();
        let mem = unsafe { std::alloc::alloc_zeroed(layout) };
        assert!(!mem.is_null(), "memory allocation failed");

        let encoder = unsafe { lc3_hr_setup_encoder(true, 10_000, 48_000, 0, mem) };
        assert!(
            !encoder.is_null(),
            "lc3_hr_setup_encoder must return non-null for valid parameters"
        );

        unsafe { std::alloc::dealloc(mem, layout) };
    }

    /// Test 3: lc3_encode of 480 zero PCM samples (48kHz, 10ms mono) produces exactly 156 bytes.
    ///
    /// 156 bytes is the per-frame output size for LC3plus HR at 48kHz/10ms as observed
    /// in B&O Mozart Beolink Multiroom packet captures.
    #[test]
    fn test_encode_zero_samples_156_bytes() {
        let size = unsafe { lc3_hr_encoder_size(true, 10_000, 48_000) };
        assert!(size > 0, "encoder size must be > 0");

        let layout = std::alloc::Layout::from_size_align(size as usize, 8).unwrap();
        let mem = unsafe { std::alloc::alloc_zeroed(layout) };
        assert!(!mem.is_null(), "memory allocation failed");

        let encoder = unsafe { lc3_hr_setup_encoder(true, 10_000, 48_000, 0, mem) };
        assert!(!encoder.is_null(), "encoder setup failed");

        // 480 zero PCM samples = 10ms at 48kHz (mono)
        let pcm = vec![0i16; 480];
        let mut output = vec![0u8; 156];

        let ret = unsafe {
            lc3_encode(
                encoder,
                lc3_pcm_format::LC3_PCM_FORMAT_S16,
                pcm.as_ptr() as *const std::ffi::c_void,
                1,   // stride = 1 (mono)
                156, // nbytes = 156 (LC3plus HR mono frame, B&O Mozart spec)
                output.as_mut_ptr(),
            )
        };

        assert_eq!(ret, 0, "lc3_encode must return 0 on success, got {ret}");
        assert_eq!(output.len(), 156, "output buffer must be exactly 156 bytes");
        // Verify the encoder produced a valid LC3 bitstream (not all zeros)
        assert!(
            output.iter().any(|&b| b != 0),
            "encoded output must not be all zeros — LC3 bitstream should have structure"
        );

        unsafe { std::alloc::dealloc(mem, layout) };
    }

    /// Test 4: lc3_hr_frame_samples returns 480 for 48kHz/10ms HR mode.
    ///
    /// 480 = 48000 Hz * 0.010 s — the number of PCM samples per frame at B&O Mozart rates.
    #[test]
    fn test_hr_frame_samples_480() {
        let n = unsafe { lc3_hr_frame_samples(true, 10_000, 48_000) };
        assert_eq!(
            n, 480,
            "lc3_hr_frame_samples(true, 10000, 48000) must return 480, got {n}"
        );
    }
}
