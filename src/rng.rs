/// Deterministic SplitMix64 PRNG so every fuzzer run is 100% reproducible from its seed.
#[derive(Clone, Debug)]
pub struct Rng {
    state: u64,
}

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    #[inline]
    pub fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }

    #[inline]
    pub fn range(&mut self, bound: usize) -> usize {
        debug_assert!(bound > 0);
        (self.next_u64() % (bound as u64)) as usize
    }

    #[inline]
    pub fn gen_bool(&mut self, num: usize, den: usize) -> bool {
        self.range(den) < num
    }

    pub fn pick<'a, T>(&mut self, slice: &'a [T]) -> &'a T {
        &slice[self.range(slice.len())]
    }

    /// Generate interesting edge-case u32 values mixed with uniform random values.
    pub fn interesting_u32(&mut self) -> u32 {
        const EDGE: &[u32] = &[
            0,
            1,
            2,
            3,
            7,
            8,
            15,
            16,
            31,
            32,
            127,
            128,
            255,
            256,
            0x7fff,
            0x8000,
            0xffff,
            0x00ff_ffff,
            0x7fff_ffff,
            0x8000_0000,
            0xffff_fffe,
            0xffff_ffff,
            0x6001_f000,
            0xdead_beef,
            0x1234_5678,
        ];
        if self.gen_bool(2, 5) {
            *self.pick(EDGE)
        } else {
            self.next_u32()
        }
    }
}
