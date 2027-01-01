#[derive(Debug, Clone, PartialEq, Eq)]
enum GlobToken {
    Char(char),
    AnyChar,
    AnySequence,
    AnyRecursiveSequence,
    AnyWithin(Vec<CharSpec>),
    AnyExcept(Vec<CharSpec>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CharSpec {
    Single(char),
    Range(char, char),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct GlobPattern {
    tokens: Vec<GlobToken>,
}

fn is_path_sep(c: char) -> bool {
    c == '/' || c == '\\'
}

impl GlobPattern {
    pub(super) fn new(pattern: &str) -> Result<Self, ()> {
        let chars: Vec<char> = pattern.chars().collect();
        let mut tokens = Vec::new();
        let mut i = 0;

        while i < chars.len() {
            match chars[i] {
                '?' => {
                    tokens.push(GlobToken::AnyChar);
                    i += 1;
                }
                '*' => {
                    let start = i;
                    while i < chars.len() && chars[i] == '*' {
                        i += 1;
                    }
                    let count = i - start;
                    if count > 2 {
                        return Err(());
                    } else if count == 2 {
                        if start == 0 || is_path_sep(chars[start - 1]) {
                            if i < chars.len() && is_path_sep(chars[i]) {
                                i += 1;
                                if !matches!(tokens.last(), Some(GlobToken::AnyRecursiveSequence)) {
                                    tokens.push(GlobToken::AnyRecursiveSequence);
                                }
                            } else if i == chars.len() {
                                if !matches!(tokens.last(), Some(GlobToken::AnySequence)) {
                                    tokens.push(GlobToken::AnySequence);
                                }
                            } else {
                                return Err(());
                            }
                        } else {
                            return Err(());
                        }
                    } else {
                        tokens.push(GlobToken::AnySequence);
                    }
                }
                '[' => {
                    if i + 4 <= chars.len() && chars[i + 1] == '!' {
                        if let Some(j) = chars[i + 3..].iter().position(|&c| c == ']') {
                            let specs = Self::parse_specs(&chars[i + 2..i + 3 + j]);
                            tokens.push(GlobToken::AnyExcept(specs));
                            i += j + 4;
                            continue;
                        }
                    } else if i + 3 <= chars.len()
                        && chars[i + 1] != '!'
                        && let Some(j) = chars[i + 2..].iter().position(|&c| c == ']')
                    {
                        let specs = Self::parse_specs(&chars[i + 1..i + 2 + j]);
                        tokens.push(GlobToken::AnyWithin(specs));
                        i += j + 3;
                        continue;
                    }
                    return Err(());
                }
                c => {
                    tokens.push(GlobToken::Char(c));
                    i += 1;
                }
            }
        }
        Ok(Self { tokens })
    }

    fn parse_specs(s: &[char]) -> Vec<CharSpec> {
        let mut specs = Vec::new();
        let mut i = 0;
        while i < s.len() {
            if i + 3 <= s.len() && s[i + 1] == '-' {
                specs.push(CharSpec::Range(s[i], s[i + 2]));
                i += 3;
            } else {
                specs.push(CharSpec::Single(s[i]));
                i += 1;
            }
        }
        specs
    }

    fn in_specs(specs: &[CharSpec], c: char) -> bool {
        specs.iter().any(|&spec| match spec {
            CharSpec::Single(sc) => c == sc,
            CharSpec::Range(start, end) => c >= start && c <= end,
        })
    }

    pub(super) fn matches(&self, text: &str) -> bool {
        let chars: Vec<char> = text.chars().collect();
        let n = chars.len();
        let mut dp = vec![false; n + 1];
        let mut next = vec![false; n + 1];
        dp[0] = true;

        for token in &self.tokens {
            next.fill(false);
            match token {
                GlobToken::AnySequence => {
                    let mut matched = false;
                    for ci in 0..=n {
                        if dp[ci] {
                            matched = true;
                        }
                        next[ci] = matched;
                    }
                }
                GlobToken::AnyRecursiveSequence => {
                    let mut seen_start = false;
                    for ci in 0..=n {
                        if dp[ci] {
                            next[ci] = true;
                            seen_start = true;
                        } else if seen_start && ci > 0 && is_path_sep(chars[ci - 1]) {
                            next[ci] = true;
                        }
                    }
                }
                GlobToken::AnyChar => {
                    for ci in 0..n {
                        if dp[ci] {
                            next[ci + 1] = true;
                        }
                    }
                }
                GlobToken::AnyWithin(specs) => {
                    for ci in 0..n {
                        if dp[ci] && Self::in_specs(specs, chars[ci]) {
                            next[ci + 1] = true;
                        }
                    }
                }
                GlobToken::AnyExcept(specs) => {
                    for ci in 0..n {
                        if dp[ci] && !Self::in_specs(specs, chars[ci]) {
                            next[ci + 1] = true;
                        }
                    }
                }
                GlobToken::Char(expected) => {
                    for ci in 0..n {
                        if dp[ci] && chars[ci] == *expected {
                            next[ci + 1] = true;
                        }
                    }
                }
            }
            std::mem::swap(&mut dp, &mut next);
        }

        dp[n]
    }
}
