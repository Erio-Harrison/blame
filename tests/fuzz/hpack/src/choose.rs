//! Choices read from the fuzzer's bytes: every decision a generator makes
//! is one byte of input, so a mutation changes one decision. Past the end,
//! every choice is 0 (the first option, or "no").

pub struct Choose<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Choose<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, at: 0 }
    }

    pub fn byte(&mut self) -> u8 {
        let b = self.data.get(self.at).copied().unwrap_or(0);
        self.at += 1;
        b
    }

    /// 0 to n-1.
    pub fn below(&mut self, n: usize) -> usize {
        if n <= 1 {
            return 0;
        }
        if n <= 256 {
            return usize::from(self.byte()) % n;
        }
        (usize::from(self.byte()) << 8 | usize::from(self.byte())) % n
    }

    /// True in `k` of 256 cases.
    pub fn chance(&mut self, k: u8) -> bool {
        self.byte() < k
    }

    pub fn pick<'b, T>(&mut self, of: &'b [T]) -> &'b T {
        &of[self.below(of.len())]
    }

    pub fn done(&self) -> bool {
        self.at >= self.data.len()
    }
}
