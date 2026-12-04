//! LC3plus HR encoders for the Beolink Multiroom audio payload.
//!
//! This module exists only with the `codec-lc3plus` feature, which is a default
//! feature. It wraps the LC3plus High-Resolution encoder of google/liblc3 (built by
//! the `liblc3-sys` crate) with these parameters:
//!
//! | Parameter | Value | Notes |
//! |-----------|-------|-------|
//! | `hrmode`  | `true`  | LC3plus High-Resolution mode |
//! | `dt_us`   | 10 000  | 10 ms frame |
//! | `sr_hz`   | 48 000  | 48 kHz sample rate |
//! | samples   | 480     | 48 000 × 0.010 s ([`SAMPLES_PER_FRAME`]) |
//! | `nbytes`  | 156     | Output frame size observed in B&O Mozart captures ([`FRAME_BYTES`]) |
//!
//! One channel of 10 ms audio encodes to one [`FRAME_BYTES`] frame. The RTP payload
//! is two such frames, [`STEREO_FRAME_BYTES`] in total, which `Session::run_with_source`
//! and the `rtp_bede` senders send. [`Lc3PlusStereoEncoder`] produces that payload
//! from stereo PCM; [`Lc3PlusEncoder`] encodes a single channel.
//!
//! # Channel order
//!
//! [`Lc3PlusStereoEncoder`] writes the left input channel's frame first and the right
//! channel's frame second, as `beo-stream` always did. This is
//! unverified on hardware: which half a speaker plays on its left has not been
//! tested acoustically, and the reference capture does not show it
//! (docs/codecs.md, Open Questions).
//!
//! # Silence
//!
//! Measured by the tests in this module: from a fresh encoder, every frame of zero
//! input equals [`crate::rtp_bede::SILENCE_FRAME`], the first frame included, for
//! the mono encoder and for each half of the stereo payload. After non-silent input,
//! the first silent frame still differs from `SILENCE_FRAME` (the encoder carries
//! state from the previous frame), and the frames after it match.
//!
//! # Threads
//!
//! Both encoders are `Send` but not `Sync`: move an encoder into the thread or
//! closure that encodes, but do not share one between threads.

use std::os::raw::c_int;

/// Number of PCM samples per channel in one 10 ms frame at 48 kHz.
pub const SAMPLES_PER_FRAME: usize = 480;

/// Size in bytes of one encoded LC3plus HR channel frame (156).
pub const FRAME_BYTES: usize = crate::rtp_bede::SILENCE_FRAME.len();

/// Size in bytes of the dual-mono stereo payload: the left frame, then the right (312).
pub const STEREO_FRAME_BYTES: usize = 2 * FRAME_BYTES;

/// LC3plus HR frame duration in microseconds (10 ms).
const DT_US: c_int = 10_000;

/// LC3plus HR sample rate in Hz.
const SR_HZ: c_int = 48_000;

// One frame of SAMPLES_PER_FRAME samples at SR_HZ lasts exactly one RTP frame period.
const _: () = assert!(
    SAMPLES_PER_FRAME as u64 * 1_000_000_000 / SR_HZ as u64 == crate::rtp_bede::PTP_NS_PER_FRAME
);

/// Safe wrapper around the liblc3 LC3plus High-Resolution encoder.
///
/// Initialises a single-channel (mono) encoder at 48 kHz with 10 ms frames.
/// Each call to [`Lc3PlusEncoder::encode`] converts 480 PCM i16 samples into a
/// 156-byte LC3plus HR bitstream frame.
///
/// # LC3plus HR parameters
///
/// | Parameter | Value | Notes |
/// |-----------|-------|-------|
/// | `hrmode`  | `true`  | LC3plus High-Resolution mode |
/// | `dt_us`   | 10 000  | 10 ms frame |
/// | `sr_hz`   | 48 000  | 48 kHz sample rate |
/// | samples   | 480     | 48 000 × 0.010 s |
/// | `nbytes`  | 156     | Output frame size observed in B&O Mozart captures |
///
/// # Safety
///
/// The struct owns the encoder backing memory, an 8-byte-aligned block allocated
/// with [`std::alloc`]. The `encoder` pointer points into that block. Both are
/// dropped together when the struct is dropped, so the pointer remains valid for
/// the struct's lifetime.
pub struct Lc3PlusEncoder {
    /// Opaque encoder handle (pointer into `_mem`).
    encoder: liblc3_sys::lc3_encoder_t,
    /// Backing memory for the encoder context.
    _mem: AlignedEncoder,
    /// liblc3 encoder is not thread-safe — prevent shared references across threads.
    _not_sync: std::marker::PhantomData<std::cell::Cell<()>>,
}

/// Heap-allocated, 8-byte-aligned memory block for the LC3plus encoder context.
struct AlignedEncoder {
    ptr: *mut u8,
    layout: std::alloc::Layout,
}

impl AlignedEncoder {
    /// Allocate `size` bytes with 8-byte alignment, zero-initialised.
    ///
    /// # Panics
    ///
    /// Panics if allocation fails (OOM).
    fn new(size: usize) -> Self {
        // Safety: size > 0 (checked by caller), align = 8 is a power of two.
        let layout = std::alloc::Layout::from_size_align(size, 8)
            .expect("valid layout for LC3plus encoder memory");
        // Safety: layout is valid; alloc_zeroed never returns null on success.
        let ptr = unsafe { std::alloc::alloc_zeroed(layout) };
        assert!(!ptr.is_null(), "LC3plus encoder memory allocation failed");
        Self { ptr, layout }
    }
}

impl Drop for AlignedEncoder {
    fn drop(&mut self) {
        // Safety: ptr was allocated with this layout; only called once.
        unsafe { std::alloc::dealloc(self.ptr, self.layout) };
    }
}

// Safety: AlignedEncoder owns its memory exclusively; no other pointers alias it.
unsafe impl Send for AlignedEncoder {}

// Safety: Lc3PlusEncoder wraps AlignedEncoder + a pointer into it; both live together.
unsafe impl Send for Lc3PlusEncoder {}

impl Default for Lc3PlusEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for Lc3PlusEncoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lc3PlusEncoder").finish_non_exhaustive()
    }
}

impl Lc3PlusEncoder {
    /// Number of PCM samples per 10 ms frame at 48 kHz (equals [`SAMPLES_PER_FRAME`]).
    pub const SAMPLES_PER_FRAME: usize = SAMPLES_PER_FRAME;
    /// Output frame size in bytes (observed in B&O Mozart packet captures; equals
    /// [`FRAME_BYTES`]).
    pub const FRAME_BYTES: usize = FRAME_BYTES;

    /// Create a new LC3plus HR mono encoder for 48 kHz / 10 ms frames.
    ///
    /// Allocates the required encoder context memory and initialises the encoder.
    ///
    /// # Panics
    ///
    /// Panics if liblc3 returns a zero context size or a null encoder handle
    /// (indicates a bug in the parameter values passed to liblc3).
    pub fn new() -> Self {
        // Safety: these are valid LC3plus HR parameters per liblc3 documentation.
        let size = unsafe { liblc3_sys::lc3_hr_encoder_size(true, DT_US, SR_HZ) };
        assert!(
            size > 0,
            "lc3_hr_encoder_size(true, {}, {}) returned 0 — invalid parameters",
            DT_US,
            SR_HZ,
        );

        let mem = AlignedEncoder::new(size as usize);

        // Safety: mem.ptr is valid, zero-initialised, aligned to 8 bytes, and
        // at least `size` bytes long. Parameters are the same as above.
        let encoder = unsafe {
            liblc3_sys::lc3_hr_setup_encoder(
                true, // hrmode: LC3plus High-Resolution
                DT_US, SR_HZ, 0, // sr_pcm_hz = 0 → matches sr_hz
                mem.ptr,
            )
        };
        assert!(
            !encoder.is_null(),
            "lc3_hr_setup_encoder returned null — encoder setup failed"
        );

        Self {
            encoder,
            _mem: mem,
            _not_sync: std::marker::PhantomData,
        }
    }

    /// Encode 480 PCM i16 mono samples into a 156-byte LC3plus HR bitstream.
    ///
    /// # Arguments
    ///
    /// * `samples` — exactly 480 signed 16-bit PCM samples (mono, 48 kHz, 10 ms)
    ///
    /// # Returns
    ///
    /// A `Vec<u8>` of exactly [`Self::FRAME_BYTES`] (156) bytes.
    ///
    /// # Panics
    ///
    /// Panics if:
    /// - `samples.len()` != 480 (asserted before the FFI call)
    /// - `lc3_encode` returns non-zero (indicates codec error)
    pub fn encode(&mut self, samples: &[i16]) -> Vec<u8> {
        assert_eq!(
            samples.len(),
            Self::SAMPLES_PER_FRAME,
            "LC3plus encode expects exactly {} samples, got {}",
            Self::SAMPLES_PER_FRAME,
            samples.len(),
        );

        let mut out = vec![0u8; Self::FRAME_BYTES];
        self.encode_strided(samples, 1, &mut out);
        out
    }

    /// Encode one channel frame read from `pcm` at `stride` spacing into `out`.
    ///
    /// The only `lc3_encode` call site in this crate. liblc3 reads
    /// [`SAMPLES_PER_FRAME`] samples at `pcm[0]`, `pcm[stride]`, `pcm[2 * stride]`, ...,
    /// so stride 1 reads a mono or planar channel and stride 2 one channel of
    /// interleaved stereo (start at `pcm[1]` for the right channel).
    ///
    /// # Panics
    ///
    /// Panics if `stride` is 0 or larger than `c_int::MAX`, if `pcm` holds fewer than
    /// `(SAMPLES_PER_FRAME - 1) * stride + 1` samples, if `out` is not
    /// [`FRAME_BYTES`] long, or if `lc3_encode` returns non-zero.
    fn encode_strided(&mut self, pcm: &[i16], stride: usize, out: &mut [u8]) {
        assert!(stride >= 1, "LC3plus encode stride must be at least 1");
        let stride_c = c_int::try_from(stride).expect("LC3plus encode stride fits in c_int");
        let needed = (SAMPLES_PER_FRAME - 1)
            .checked_mul(stride)
            .and_then(|n| n.checked_add(1))
            .expect("LC3plus encode read span fits in usize");
        assert!(
            pcm.len() >= needed,
            "LC3plus encode with stride {} needs at least {} samples, got {}",
            stride,
            needed,
            pcm.len(),
        );
        assert_eq!(
            out.len(),
            FRAME_BYTES,
            "LC3plus encode output buffer must be {} bytes, got {}",
            FRAME_BYTES,
            out.len(),
        );

        // SAFETY:
        // - self.encoder is a valid handle initialised in new() and owned by self
        // - LC3_PCM_FORMAT_S16 matches the i16 slice passed in
        // - liblc3's load_s16 (vendor/liblc3/src/lc3.c) reads exactly
        //   SAMPLES_PER_FRAME samples at pcm[i * stride] for i in 0..SAMPLES_PER_FRAME,
        //   so the highest index read is (SAMPLES_PER_FRAME - 1) * stride, which the
        //   length assert above keeps inside `pcm`
        // - nbytes = FRAME_BYTES matches `out`, asserted above, and out.as_mut_ptr()
        //   is valid for FRAME_BYTES bytes
        let ret = unsafe {
            liblc3_sys::lc3_encode(
                self.encoder,
                liblc3_sys::lc3_pcm_format::LC3_PCM_FORMAT_S16,
                pcm.as_ptr() as *const std::ffi::c_void,
                stride_c,
                FRAME_BYTES as c_int,
                out.as_mut_ptr(),
            )
        };
        assert_eq!(
            ret, 0,
            "lc3_encode returned {} (error); expected 0 (success)",
            ret
        );
    }
}

/// Dual-mono LC3plus HR stereo encoder: two independent mono encoders, one per channel.
///
/// Each call encodes 10 ms of 48 kHz 16-bit stereo PCM into the
/// [`STEREO_FRAME_BYTES`] (312-byte) Beolink payload: the left channel's
/// [`FRAME_BYTES`] frame, then the right channel's. Input is either interleaved
/// (`L, R, L, R, ...`, 960 samples) for [`encode_interleaved`](Self::encode_interleaved)
/// or two 480-sample channel slices for [`encode_planar`](Self::encode_planar). The
/// interleaved path reads each channel straight from the input with liblc3's stride
/// parameter (stride 2), without a deinterleaving copy.
///
/// Channel order: the left input channel's frame comes first. This is
/// unverified on hardware: which half a speaker plays on its left has not been
/// tested acoustically, and the reference capture does not show it
/// (docs/codecs.md, Open Questions).
///
/// The encoder is `Send` but not `Sync`. For `Session::run_with_source` (feature
/// `tokio`), move it into the closure together with the source of the PCM, for
/// example `move || encoder.encode_interleaved(&pcm).to_vec()`, where `pcm` holds the
/// next 960 interleaved samples.
///
/// # Example
///
/// ```
/// use beo_mozart::codec::{Lc3PlusStereoEncoder, FRAME_BYTES, STEREO_FRAME_BYTES};
/// use beo_mozart::rtp_bede::SILENCE_FRAME;
///
/// let mut encoder = Lc3PlusStereoEncoder::new();
/// let payload = encoder.encode_interleaved(&[0i16; 960]);
/// assert_eq!(payload.len(), STEREO_FRAME_BYTES);
/// assert_eq!(payload[..FRAME_BYTES], SILENCE_FRAME);
/// assert_eq!(payload[FRAME_BYTES..], SILENCE_FRAME);
/// ```
pub struct Lc3PlusStereoEncoder {
    left: Lc3PlusEncoder,
    right: Lc3PlusEncoder,
}

impl Default for Lc3PlusStereoEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for Lc3PlusStereoEncoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lc3PlusStereoEncoder")
            .finish_non_exhaustive()
    }
}

impl Lc3PlusStereoEncoder {
    /// Create a stereo encoder: two LC3plus HR mono encoders for 48 kHz / 10 ms frames.
    ///
    /// # Panics
    ///
    /// Panics if either mono encoder cannot be set up (see [`Lc3PlusEncoder::new`]).
    pub fn new() -> Self {
        Self {
            left: Lc3PlusEncoder::new(),
            right: Lc3PlusEncoder::new(),
        }
    }

    /// Encode 960 interleaved samples (`L, R, L, R, ...`, 480 per channel) into the
    /// 312-byte payload: the left channel's frame, then the right channel's.
    ///
    /// # Panics
    ///
    /// Panics if `pcm.len()` is not 960 (asserted before the FFI calls), or if
    /// `lc3_encode` returns non-zero.
    pub fn encode_interleaved(&mut self, pcm: &[i16]) -> [u8; STEREO_FRAME_BYTES] {
        assert_eq!(
            pcm.len(),
            2 * SAMPLES_PER_FRAME,
            "LC3plus stereo encode expects exactly {} interleaved samples, got {}",
            2 * SAMPLES_PER_FRAME,
            pcm.len(),
        );

        let mut out = [0u8; STEREO_FRAME_BYTES];
        let (left_out, right_out) = out.split_at_mut(FRAME_BYTES);
        // Left samples sit at even indices, right samples at odd ones: stride 2 from
        // offset 0 and from offset 1.
        self.left.encode_strided(pcm, 2, left_out);
        self.right.encode_strided(&pcm[1..], 2, right_out);
        out
    }

    /// Encode two 480-sample channel slices into the 312-byte payload: the left
    /// channel's frame, then the right channel's.
    ///
    /// # Panics
    ///
    /// Panics if `left.len()` or `right.len()` is not 480 (asserted before the FFI
    /// calls), or if `lc3_encode` returns non-zero.
    pub fn encode_planar(&mut self, left: &[i16], right: &[i16]) -> [u8; STEREO_FRAME_BYTES] {
        assert!(
            left.len() == SAMPLES_PER_FRAME && right.len() == SAMPLES_PER_FRAME,
            "LC3plus stereo encode expects exactly {} samples per channel, got {} (left) and {} (right)",
            SAMPLES_PER_FRAME,
            left.len(),
            right.len(),
        );

        let mut out = [0u8; STEREO_FRAME_BYTES];
        let (left_out, right_out) = out.split_at_mut(FRAME_BYTES);
        self.left.encode_strided(left, 1, left_out);
        self.right.encode_strided(right, 1, right_out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Lc3PlusEncoder, Lc3PlusStereoEncoder, DT_US, FRAME_BYTES, SAMPLES_PER_FRAME, SR_HZ,
        STEREO_FRAME_BYTES,
    };
    use crate::rtp_bede::SILENCE_FRAME;

    /// `count` samples of a sine at `freq` Hz and `amp` of full scale, starting at
    /// absolute sample index `start` (so the phase carries across frames).
    fn sine(start: usize, count: usize, freq: f64, amp: f64) -> Vec<i16> {
        (start..start + count)
            .map(|n| {
                let v = (2.0 * std::f64::consts::PI * freq * n as f64 / 48_000.0).sin()
                    * amp
                    * i16::MAX as f64;
                v.round() as i16
            })
            .collect()
    }

    fn interleave(left: &[i16], right: &[i16]) -> Vec<i16> {
        left.iter().zip(right).flat_map(|(&l, &r)| [l, r]).collect()
    }

    #[test]
    fn test_mono_silence_matches_silence_frame_every_frame() {
        let mut encoder = Lc3PlusEncoder::new();
        let zeros = [0i16; SAMPLES_PER_FRAME];
        for frame in 0..50 {
            assert_eq!(
                encoder.encode(&zeros),
                SILENCE_FRAME.to_vec(),
                "frame {frame} of zero input is not SILENCE_FRAME"
            );
        }
    }

    #[test]
    fn test_mono_first_silent_frame_after_audio() {
        let mut encoder = Lc3PlusEncoder::new();
        for frame in 0..10 {
            let tone = sine(frame * SAMPLES_PER_FRAME, SAMPLES_PER_FRAME, 440.0, 0.3);
            encoder.encode(&tone);
        }
        let zeros = [0i16; SAMPLES_PER_FRAME];
        let silent: Vec<Vec<u8>> = (0..20).map(|_| encoder.encode(&zeros)).collect();
        assert_ne!(
            silent[0],
            SILENCE_FRAME.to_vec(),
            "first silent frame after audio unexpectedly equals SILENCE_FRAME"
        );
        for (i, frame) in silent.iter().enumerate().skip(1) {
            assert_eq!(
                *frame,
                SILENCE_FRAME.to_vec(),
                "silent frame {i} after audio is not SILENCE_FRAME"
            );
        }
    }

    #[test]
    #[should_panic(expected = "LC3plus encode expects exactly 480 samples")]
    fn test_mono_wrong_length_panics() {
        Lc3PlusEncoder::new().encode(&[0i16; 479]);
    }

    #[test]
    fn test_stereo_silence_matches_silence_frame_per_channel() {
        let mut interleaved = Lc3PlusStereoEncoder::new();
        let mut planar = Lc3PlusStereoEncoder::new();
        let zeros = [0i16; 2 * SAMPLES_PER_FRAME];
        let half = [0i16; SAMPLES_PER_FRAME];
        for frame in 0..10 {
            for out in [
                interleaved.encode_interleaved(&zeros),
                planar.encode_planar(&half, &half),
            ] {
                assert_eq!(out[..FRAME_BYTES], SILENCE_FRAME, "frame {frame}, left");
                assert_eq!(out[FRAME_BYTES..], SILENCE_FRAME, "frame {frame}, right");
            }
        }
    }

    #[test]
    fn test_stereo_interleaved_equals_two_mono_encoders() {
        let mut stereo = Lc3PlusStereoEncoder::new();
        let mut mono_l = Lc3PlusEncoder::new();
        let mut mono_r = Lc3PlusEncoder::new();
        for frame in 0..20 {
            let start = frame * SAMPLES_PER_FRAME;
            let pcm = interleave(
                &sine(start, SAMPLES_PER_FRAME, 440.0, 0.3),
                &sine(start, SAMPLES_PER_FRAME, 1000.0, 0.2),
            );
            // Reference: deinterleave, then one mono encoder per channel.
            let l: Vec<i16> = pcm.iter().step_by(2).copied().collect();
            let r: Vec<i16> = pcm.iter().skip(1).step_by(2).copied().collect();
            let expected = [mono_l.encode(&l), mono_r.encode(&r)].concat();

            let out = stereo.encode_interleaved(&pcm);
            assert_eq!(out.to_vec(), expected, "frame {frame}");
            assert_ne!(
                out[..FRAME_BYTES],
                out[FRAME_BYTES..],
                "frame {frame}: halves equal"
            );
        }
    }

    #[test]
    fn test_stereo_planar_equals_interleaved() {
        let mut interleaved = Lc3PlusStereoEncoder::new();
        let mut planar = Lc3PlusStereoEncoder::new();
        for frame in 0..20 {
            let start = frame * SAMPLES_PER_FRAME;
            let l = sine(start, SAMPLES_PER_FRAME, 440.0, 0.3);
            let r = sine(start, SAMPLES_PER_FRAME, 1000.0, 0.2);
            assert_eq!(
                planar.encode_planar(&l, &r),
                interleaved.encode_interleaved(&interleave(&l, &r)),
                "frame {frame}"
            );
        }
    }

    #[test]
    fn test_stereo_left_channel_is_first_half() {
        let zeros = vec![0i16; SAMPLES_PER_FRAME];

        // Left silent, right tone: the first half is silence.
        let mut encoder = Lc3PlusStereoEncoder::new();
        for frame in 0..10 {
            let tone = sine(frame * SAMPLES_PER_FRAME, SAMPLES_PER_FRAME, 1000.0, 0.2);
            let out = encoder.encode_interleaved(&interleave(&zeros, &tone));
            assert_eq!(out[..FRAME_BYTES], SILENCE_FRAME, "frame {frame}, left");
            assert_ne!(out[FRAME_BYTES..], SILENCE_FRAME, "frame {frame}, right");
        }

        // Mirror: left tone, right silent: the second half is silence.
        let mut encoder = Lc3PlusStereoEncoder::new();
        for frame in 0..10 {
            let tone = sine(frame * SAMPLES_PER_FRAME, SAMPLES_PER_FRAME, 1000.0, 0.2);
            let out = encoder.encode_interleaved(&interleave(&tone, &zeros));
            assert_ne!(out[..FRAME_BYTES], SILENCE_FRAME, "frame {frame}, left");
            assert_eq!(out[FRAME_BYTES..], SILENCE_FRAME, "frame {frame}, right");
        }
    }

    #[test]
    #[should_panic(expected = "expects exactly 960 interleaved samples")]
    fn test_stereo_interleaved_short_input_panics() {
        Lc3PlusStereoEncoder::new().encode_interleaved(&[0i16; 959]);
    }

    #[test]
    #[should_panic(expected = "expects exactly 960 interleaved samples")]
    fn test_stereo_interleaved_long_input_panics() {
        Lc3PlusStereoEncoder::new().encode_interleaved(&[0i16; 961]);
    }

    #[test]
    #[should_panic(expected = "samples per channel")]
    fn test_stereo_planar_short_left_panics() {
        Lc3PlusStereoEncoder::new().encode_planar(&[0i16; 479], &[0i16; 480]);
    }

    #[test]
    #[should_panic(expected = "samples per channel")]
    fn test_stereo_planar_long_right_panics() {
        Lc3PlusStereoEncoder::new().encode_planar(&[0i16; 480], &[0i16; 481]);
    }

    #[test]
    fn test_constants_match_liblc3_and_silence_frame() {
        // Safety: plain query of the frame length for valid LC3plus HR parameters.
        let samples = unsafe { liblc3_sys::lc3_hr_frame_samples(true, DT_US, SR_HZ) };
        assert_eq!(samples as usize, SAMPLES_PER_FRAME);
        assert_eq!(FRAME_BYTES, 156);
        assert_eq!(STEREO_FRAME_BYTES, 312);
        assert_eq!(Lc3PlusEncoder::FRAME_BYTES, FRAME_BYTES);
        assert_eq!(Lc3PlusEncoder::SAMPLES_PER_FRAME, SAMPLES_PER_FRAME);
    }

    #[test]
    fn test_encoders_are_send() {
        fn assert_send<T: Send>() {}
        assert_send::<Lc3PlusEncoder>();
        assert_send::<Lc3PlusStereoEncoder>();
    }
}
