use vps_gate::lexer::{parse_command, LexError, MAX_ARGS, MAX_COMMAND_BYTES};

#[test]
fn allows_clean_ops_commands() {
    let cmd = parse_command("systemctl --no-pager status nginx").unwrap();
    assert_eq!(cmd.program, "systemctl");
    assert_eq!(cmd.args, vec!["--no-pager", "status", "nginx"]);

    let cmd = parse_command("/usr/bin/journalctl -u app@1.service --since '2026-12-15 00:00:00'")
        .unwrap();
    assert_eq!(cmd.program, "/usr/bin/journalctl");
    assert_eq!(
        cmd.args,
        vec!["-u", "app@1.service", "--since", "2026-12-15 00:00:00"]
    );

    let cmd = parse_command("journalctl --since=\"10 minutes ago\" -n 50").unwrap();
    assert_eq!(cmd.program, "journalctl");
    assert_eq!(cmd.args, vec!["--since=10 minutes ago", "-n", "50"]);
}

#[test]
fn rejects_empty_and_interactive_inputs() {
    assert_eq!(parse_command(""), Err(LexError::EmptyCommand));
    assert_eq!(parse_command("   \t  "), Err(LexError::EmptyCommand));
}

#[test]
fn rejects_command_chaining_pipes_and_redirections() {
    let payloads = [
        ("systemctl status nginx; id", ';'),
        ("systemctl status nginx && id", '&'),
        ("systemctl status nginx || id", '|'),
        ("systemctl status nginx | cat /etc/shadow", '|'),
        ("systemctl status nginx > /tmp/pwn", '>'),
        ("systemctl status nginx < /etc/passwd", '<'),
        ("systemctl status nginx # comment", '#'),
        ("systemctl status nginx &", '&'),
    ];
    for (payload, expected) in payloads {
        match parse_command(payload) {
            Err(LexError::ShellMetacharacter { ch, .. }) => assert_eq!(ch, expected, "{payload}"),
            other => {
                panic!("expected ShellMetacharacter('{expected}') for {payload:?}, got {other:?}")
            }
        }
    }
}

#[test]
fn rejects_subshells_expansion_globs_and_escapes() {
    let payloads = [
        ("systemctl status $(whoami)", '$'),
        ("systemctl status `whoami`", '`'),
        ("systemctl status $HOME", '$'),
        ("tail -n 10 /var/log/app/*.log", '*'),
        ("tail -n 10 /var/log/app/?.log", '?'),
        ("tail -n 10 /var/log/app/[a-z].log", '['),
        ("tail -n 10 /var/log/{a,b}", '{'),
        ("tail -n 10 ~/.ssh/id_rsa", '~'),
        ("systemctl status !!", '!'),
        ("systemctl status nginx\\;id", '\\'),
        ("(id)", '('),
    ];
    for (payload, expected) in payloads {
        match parse_command(payload) {
            Err(LexError::ShellMetacharacter { ch, .. }) => assert_eq!(ch, expected, "{payload}"),
            other => {
                panic!("expected ShellMetacharacter('{expected}') for {payload:?}, got {other:?}")
            }
        }
    }
}

#[test]
fn rejects_control_chars_and_unicode_spoofing() {
    assert!(matches!(
        parse_command("systemctl status nginx\nid"),
        Err(LexError::ControlCharacter { byte: b'\n', .. })
    ));
    assert!(matches!(
        parse_command("systemctl status nginx\rid"),
        Err(LexError::ControlCharacter { byte: b'\r', .. })
    ));
    assert!(matches!(
        parse_command("systemctl status nginx\0id"),
        Err(LexError::ControlCharacter { byte: 0, .. })
    ));
    assert!(matches!(
        parse_command("systemctl status 'foo\tbar'"),
        Err(LexError::ControlCharacter { byte: b'\t', .. })
    ));
    assert!(matches!(
        parse_command("systemctl\u{00A0}status nginx"),
        Err(LexError::ForbiddenUnicode { ch: '\u{00A0}', .. })
    ));
    assert!(matches!(
        parse_command("systemctl status \u{202E}xnign"),
        Err(LexError::ForbiddenUnicode { ch: '\u{202E}', .. })
    ));
    assert!(matches!(
        parse_command("systemctl\u{200B} status nginx"),
        Err(LexError::ForbiddenUnicode { ch: '\u{200B}', .. })
    ));
}

#[test]
fn rejects_double_quote_expansions_and_splicing() {
    for payload in [
        "systemctl status \"$(id)\"",
        "systemctl status \"$PATH\"",
        "journalctl --since=\"$(id)\"",
    ] {
        assert!(
            matches!(
                parse_command(payload),
                Err(LexError::ForbiddenInDoubleQuotes { ch: '$', .. })
            ),
            "{payload}"
        );
    }

    assert!(matches!(
        parse_command("systemctl status \"`id`\""),
        Err(LexError::ForbiddenInDoubleQuotes { ch: '`', .. })
    ));
    assert!(matches!(
        parse_command("systemctl status \"foo\\bar\""),
        Err(LexError::ForbiddenInDoubleQuotes { ch: '\\', .. })
    ));
    assert!(matches!(
        parse_command("systemctl status \"foo!bar\""),
        Err(LexError::ForbiddenInDoubleQuotes { ch: '!', .. })
    ));

    for payload in [
        "sys'tem'ctl status nginx",
        "systemctl sta\"t\"us nginx",
        "systemctl 'status'extra",
        "journalctl --since=\"1h\"extra",
        "systemctl 'a''b'",
    ] {
        assert!(
            matches!(parse_command(payload), Err(LexError::QuoteSplicing { .. })),
            "expected QuoteSplicing for {payload:?}, got {:?}",
            parse_command(payload)
        );
    }
}

#[test]
fn rejects_env_prefixes_bad_argv0_unterminated_and_empty_args() {
    assert!(matches!(
        parse_command("LD_PRELOAD=/tmp/pwn.so systemctl status nginx"),
        Err(LexError::EnvAssignmentPrefix { .. })
    ));
    assert!(matches!(
        parse_command("PATH=/tmp ls"),
        Err(LexError::EnvAssignmentPrefix { .. })
    ));
    assert!(matches!(
        parse_command("'systemctl' status nginx"),
        Err(LexError::InvalidCommandName { .. })
    ));
    assert!(matches!(
        parse_command("../../bin/sh"),
        Err(LexError::InvalidCommandName { .. })
    ));
    assert!(matches!(
        parse_command("-systemctl status"),
        Err(LexError::InvalidCommandName { .. })
    ));
    assert!(matches!(
        parse_command("systemctl status 'unterminated"),
        Err(LexError::UnterminatedQuote { quote: '\'', .. })
    ));
    assert!(matches!(
        parse_command("journalctl --since=\"unterminated"),
        Err(LexError::UnterminatedQuote { quote: '"', .. })
    ));
    assert!(matches!(
        parse_command("tail -n '' /var/log/app.log"),
        Err(LexError::EmptyArgument { .. })
    ));
    assert!(matches!(
        parse_command("journalctl --since=\"\""),
        Err(LexError::EmptyArgument { .. })
    ));
}

#[test]
fn enforces_length_and_arg_count_budgets() {
    let huge = "a".repeat(MAX_COMMAND_BYTES + 1);
    assert!(matches!(
        parse_command(&huge),
        Err(LexError::CommandTooLong { .. })
    ));

    let too_many = std::iter::repeat_n("a", MAX_ARGS + 1)
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        parse_command(&too_many),
        Err(LexError::TooManyArgs { max: MAX_ARGS })
    );
}
