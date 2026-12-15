use std::fmt;

pub const MAX_COMMAND_BYTES: usize = 4096;
pub const MAX_ARGS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCommand {
    pub program: String,
    pub args: Vec<String>,
}

impl ParsedCommand {
    pub fn argv(&self) -> Vec<&str> {
        let mut out = Vec::with_capacity(1 + self.args.len());
        out.push(self.program.as_str());
        out.extend(self.args.iter().map(String::as_str));
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LexError {
    EmptyCommand,
    CommandTooLong { len: usize, max: usize },
    TooManyArgs { max: usize },
    ControlCharacter { byte: u8, pos: usize },
    ForbiddenUnicode { ch: char, pos: usize },
    ShellMetacharacter { ch: char, pos: usize },
    UnterminatedQuote { quote: char, pos: usize },
    ForbiddenInDoubleQuotes { ch: char, pos: usize },
    QuoteSplicing { pos: usize },
    EnvAssignmentPrefix { token: String },
    InvalidCommandName { token: String },
    EmptyArgument { pos: usize },
}

impl LexError {
    pub fn code(&self) -> &'static str {
        match self {
            LexError::EmptyCommand => "LEX_EMPTY_COMMAND",
            LexError::CommandTooLong { .. } => "LEX_COMMAND_TOO_LONG",
            LexError::TooManyArgs { .. } => "LEX_TOO_MANY_ARGS",
            LexError::ControlCharacter { .. } => "LEX_CONTROL_CHAR",
            LexError::ForbiddenUnicode { .. } => "LEX_FORBIDDEN_UNICODE",
            LexError::ShellMetacharacter { .. } => "LEX_SHELL_META",
            LexError::UnterminatedQuote { .. } => "LEX_UNTERMINATED_QUOTE",
            LexError::ForbiddenInDoubleQuotes { .. } => "LEX_FORBIDDEN_IN_DQUOTES",
            LexError::QuoteSplicing { .. } => "LEX_QUOTE_SPLICING",
            LexError::EnvAssignmentPrefix { .. } => "LEX_ENV_PREFIX",
            LexError::InvalidCommandName { .. } => "LEX_INVALID_COMMAND",
            LexError::EmptyArgument { .. } => "LEX_EMPTY_ARG",
        }
    }
}

impl fmt::Display for LexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LexError::EmptyCommand => write!(f, "empty or whitespace-only command rejected"),
            LexError::CommandTooLong { len, max } => {
                write!(f, "command length {len} exceeds maximum {max} bytes")
            }
            LexError::TooManyArgs { max } => {
                write!(f, "argument count exceeds maximum {max} tokens")
            }
            LexError::ControlCharacter { byte, pos } => {
                write!(
                    f,
                    "forbidden control byte 0x{byte:02x} at byte offset {pos}"
                )
            }
            LexError::ForbiddenUnicode { ch, pos } => {
                write!(
                    f,
                    "forbidden unicode scalar U+{:04X} at byte offset {pos}",
                    *ch as u32
                )
            }
            LexError::ShellMetacharacter { ch, pos } => {
                write!(
                    f,
                    "forbidden shell metacharacter '{ch}' at byte offset {pos}"
                )
            }
            LexError::UnterminatedQuote { quote, pos } => {
                write!(f, "unterminated {quote} quote opened at byte offset {pos}")
            }
            LexError::ForbiddenInDoubleQuotes { ch, pos } => {
                write!(
                    f,
                    "character '{ch}' forbidden inside double quotes at byte offset {pos}"
                )
            }
            LexError::QuoteSplicing { pos } => {
                write!(f, "mid-token quote splicing rejected at byte offset {pos}")
            }
            LexError::EnvAssignmentPrefix { token } => {
                write!(f, "environment assignment prefix '{token}' rejected")
            }
            LexError::InvalidCommandName { token } => {
                write!(f, "invalid command name '{token}'")
            }
            LexError::EmptyArgument { pos } => {
                write!(f, "empty quoted argument rejected at byte offset {pos}")
            }
        }
    }
}

impl std::error::Error for LexError {}

fn is_shell_metachar(ch: char) -> bool {
    matches!(
        ch,
        ';' | '|'
            | '&'
            | '<'
            | '>'
            | '`'
            | '$'
            | '('
            | ')'
            | '{'
            | '}'
            | '*'
            | '?'
            | '['
            | ']'
            | '~'
            | '!'
            | '#'
            | '\\'
    )
}

fn is_forbidden_unicode(ch: char) -> bool {
    if ch.is_ascii() {
        return false;
    }
    ch.is_control()
        || ch.is_whitespace()
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

fn is_flag_equals_prefix(s: &str) -> bool {
    let Some(flag) = s.strip_suffix('=') else {
        return false;
    };
    flag.starts_with('-')
        && flag.len() >= 2
        && flag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn validate_command_name(token: &str) -> Result<(), LexError> {
    if token.contains('=') {
        return Err(LexError::EnvAssignmentPrefix {
            token: token.to_string(),
        });
    }
    if token.is_empty()
        || token.starts_with('-')
        || token.contains("..")
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
    {
        return Err(LexError::InvalidCommandName {
            token: token.to_string(),
        });
    }
    Ok(())
}

pub fn parse_command(input: &str) -> Result<ParsedCommand, LexError> {
    if input.len() > MAX_COMMAND_BYTES {
        return Err(LexError::CommandTooLong {
            len: input.len(),
            max: MAX_COMMAND_BYTES,
        });
    }

    for (pos, ch) in input.char_indices() {
        if ch.is_ascii_control() && ch != '\t' {
            return Err(LexError::ControlCharacter {
                byte: ch as u8,
                pos,
            });
        }
        if is_forbidden_unicode(ch) {
            return Err(LexError::ForbiddenUnicode { ch, pos });
        }
    }

    let chars: Vec<(usize, char)> = input.char_indices().collect();
    let mut idx = 0;
    let mut tokens: Vec<String> = Vec::new();

    while idx < chars.len() {
        while idx < chars.len() && matches!(chars[idx].1, ' ' | '\t') {
            idx += 1;
        }
        if idx >= chars.len() {
            break;
        }

        if tokens.len() >= MAX_ARGS {
            return Err(LexError::TooManyArgs { max: MAX_ARGS });
        }

        let (token_start_pos, first_ch) = chars[idx];
        let mut buf = String::new();

        if first_ch == '\'' || first_ch == '"' {
            let quote = first_ch;
            idx += 1;
            let mut closed = false;

            while idx < chars.len() {
                let (pos, ch) = chars[idx];
                if ch == quote {
                    idx += 1;
                    closed = true;
                    break;
                }
                if ch == '\t' {
                    return Err(LexError::ControlCharacter { byte: b'\t', pos });
                }
                if quote == '"' && matches!(ch, '$' | '`' | '\\' | '!') {
                    return Err(LexError::ForbiddenInDoubleQuotes { ch, pos });
                }
                buf.push(ch);
                idx += 1;
            }

            if !closed {
                return Err(LexError::UnterminatedQuote {
                    quote,
                    pos: token_start_pos,
                });
            }
            if idx < chars.len() && !matches!(chars[idx].1, ' ' | '\t') {
                return Err(LexError::QuoteSplicing { pos: chars[idx].0 });
            }
            if buf.is_empty() {
                return Err(LexError::EmptyArgument {
                    pos: token_start_pos,
                });
            }
            if tokens.is_empty() {
                return Err(LexError::InvalidCommandName { token: buf });
            }
            tokens.push(buf);
        } else {
            while idx < chars.len() {
                let (pos, ch) = chars[idx];
                if matches!(ch, ' ' | '\t') {
                    break;
                }
                if is_shell_metachar(ch) {
                    return Err(LexError::ShellMetacharacter { ch, pos });
                }
                if ch == '\'' || ch == '"' {
                    if !tokens.is_empty() && is_flag_equals_prefix(&buf) {
                        let quote = ch;
                        let qpos = pos;
                        idx += 1;
                        let val_start_len = buf.len();
                        let mut closed = false;

                        while idx < chars.len() {
                            let (cpos, c) = chars[idx];
                            if c == quote {
                                idx += 1;
                                closed = true;
                                break;
                            }
                            if c == '\t' {
                                return Err(LexError::ControlCharacter {
                                    byte: b'\t',
                                    pos: cpos,
                                });
                            }
                            if quote == '"' && matches!(c, '$' | '`' | '\\' | '!') {
                                return Err(LexError::ForbiddenInDoubleQuotes { ch: c, pos: cpos });
                            }
                            buf.push(c);
                            idx += 1;
                        }

                        if !closed {
                            return Err(LexError::UnterminatedQuote { quote, pos: qpos });
                        }
                        if buf.len() == val_start_len {
                            return Err(LexError::EmptyArgument { pos: qpos });
                        }
                        if idx < chars.len() && !matches!(chars[idx].1, ' ' | '\t') {
                            return Err(LexError::QuoteSplicing { pos: chars[idx].0 });
                        }
                        break;
                    } else {
                        return Err(LexError::QuoteSplicing { pos });
                    }
                }
                buf.push(ch);
                idx += 1;
            }

            if tokens.is_empty() {
                validate_command_name(&buf)?;
            }
            tokens.push(buf);
        }
    }

    if tokens.is_empty() {
        return Err(LexError::EmptyCommand);
    }

    let mut iter = tokens.into_iter();
    let program = iter.next().unwrap();
    let args = iter.collect();
    Ok(ParsedCommand { program, args })
}
