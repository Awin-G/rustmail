//! 最小 glob 匹配（`*` / `?`，`\` 转义），无外部依赖、无回溯爆炸。
//!
//! 只支持 `glibc` 风格的两类通配符：`*` 匹配任意字符序列（含空），`?` 匹配单个字符。
//! `[...]` 字符组**不支持**（遇到按字面量处理），避免引入范围解析与嵌套带来的歧义。
//! 匹配采用经典双指针 + 单星回溯点算法，时间 O(n·m) 但无递归、内存 O(1)。

/// glob 模式（编译后）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobPattern {
    tokens: Vec<Token>,
    insensitive: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token {
    Literal(char),
    Any,
    Star,
}

impl GlobPattern {
    /// 编译模式。空模式非法（规则校验已保证非空，这里只做防御）。
    pub fn compile(pattern: &str, insensitive: bool) -> Result<Self, String> {
        if pattern.is_empty() {
            return Err("glob 模式不能为空".to_string());
        }
        let mut tokens = Vec::with_capacity(pattern.chars().count());
        let mut chars = pattern.chars().peekable();
        while let Some(ch) = chars.next() {
            match ch {
                '\\' => match chars.next() {
                    Some(escaped) => tokens.push(Token::Literal(fold(escaped, insensitive))),
                    None => tokens.push(Token::Literal('\\')),
                },
                '*' => tokens.push(Token::Star),
                '?' => tokens.push(Token::Any),
                other => tokens.push(Token::Literal(fold(other, insensitive))),
            }
        }
        Ok(Self {
            tokens,
            insensitive,
        })
    }

    /// 匹配整段文本（隐式锚定首尾）。
    pub fn is_match(&self, text: &str) -> bool {
        let chars: Vec<char> = text.chars().map(|ch| fold(ch, self.insensitive)).collect();
        let tokens = &self.tokens;
        let (mut p, mut t) = (0usize, 0usize);
        let mut star: Option<usize> = None;
        let mut star_text = 0usize;
        while t < chars.len() {
            if p < tokens.len() {
                match tokens[p] {
                    Token::Any => {
                        p += 1;
                        t += 1;
                        continue;
                    }
                    Token::Literal(expected) if expected == chars[t] => {
                        p += 1;
                        t += 1;
                        continue;
                    }
                    _ => {}
                }
            }
            if p < tokens.len() && tokens[p] == Token::Star {
                star = Some(p);
                p += 1;
                star_text = t;
            } else if let Some(star_pos) = star {
                p = star_pos + 1;
                star_text += 1;
                t = star_text;
            } else {
                return false;
            }
        }
        while p < tokens.len() && tokens[p] == Token::Star {
            p += 1;
        }
        p == tokens.len()
    }
}

/// 大小写折叠（不敏感时按 Unicode 单字符小写，用于 ASCII 与常见 Latin 字符）。
fn fold(ch: char, insensitive: bool) -> char {
    if insensitive {
        ch.to_lowercase().next().unwrap_or(ch)
    } else {
        ch
    }
}
