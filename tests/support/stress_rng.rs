// Test input generator only. Never use this seed or generator for a real vault.
pub struct Rng(u64);

impl Rng {
    pub fn new(stream: u64) -> Self {
        Self(0x436f_5356_6569_6c13 ^ stream)
    }

    fn next(&mut self) -> u64 {
        // SplitMix64: fixed-width arithmetic, identical on 32- and 64-bit hosts.
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn index(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}
