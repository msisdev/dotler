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
                        if start == 0 || std::path::is_separator(chars[start - 1]) {
                            if i < chars.len() && std::path::is_separator(chars[i]) {
                                i += 1;
                            } else if i != chars.len() {
                                return Err(());
                            }
                        } else {
                            return Err(());
                        }
                        if !matches!(tokens.last(), Some(GlobToken::AnyRecursiveSequence)) {
                            tokens.push(GlobToken::AnyRecursiveSequence);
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
        self.matches_from(true, text.chars(), 0) == 0
    }

    // Returns: 0 = Match, 1 = SubPatternDoesntMatch, 2 = EntirePatternDoesntMatch
    fn matches_from(
        &self,
        mut follows_separator: bool,
        mut file: std::str::Chars<'_>,
        token_idx: usize,
    ) -> u8 {
        for (ti, token) in self.tokens[token_idx..].iter().enumerate() {
            match token {
                GlobToken::AnySequence | GlobToken::AnyRecursiveSequence => {
                    let res =
                        self.matches_from(follows_separator, file.clone(), token_idx + ti + 1);
                    if res != 1 {
                        return res;
                    }
                    while let Some(c) = file.next() {
                        follows_separator = std::path::is_separator(c);
                        if matches!(token, GlobToken::AnyRecursiveSequence) && !follows_separator {
                            continue;
                        }
                        let sub =
                            self.matches_from(follows_separator, file.clone(), token_idx + ti + 1);
                        if sub != 1 {
                            return sub;
                        }
                    }
                }
                _ => {
                    let Some(c) = file.next() else {
                        return 2;
                    };
                    let matched = match token {
                        GlobToken::AnyChar => true,
                        GlobToken::AnyWithin(specs) => Self::in_specs(specs, c),
                        GlobToken::AnyExcept(specs) => !Self::in_specs(specs, c),
                        GlobToken::Char(c2) => c == *c2,
                        GlobToken::AnySequence | GlobToken::AnyRecursiveSequence => unreachable!(),
                    };
                    if !matched {
                        return 1;
                    }
                    follows_separator = std::path::is_separator(c);
                }
            }
        }
        if file.next().is_none() { 0 } else { 1 }
    }
}
