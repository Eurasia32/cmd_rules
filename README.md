# fl_pi_rules

Command permission rules for the commands an agent runs: `allow`, `ask` and `deny` lists of patterns, `*` standing in for any text. Deny is checked first, then ask, then allow; a command is matched part by part, with wrappers such as `sudo` and `timeout` taken off.

```rust
use fl_pi_rules::{CommandRules, RuleVerdict};

let rules = CommandRules { allow: vec!["systemctl restart *".into()], deny: vec!["rm -rf *".into()], ..Default::default() };
assert!(matches!(rules.verdict("sudo systemctl restart nginx"), RuleVerdict::Allow(_)));
assert!(matches!(rules.verdict("cd / && rm -rf *"), RuleVerdict::Deny(_)));
assert_eq!(fl_pi_rules::programs("set -e\nPASSWORD=x mysql -u root db"), ["set", "mysql"]);
```

Rules match the text of a command, not the program it runs: `rm *` in `deny` does not stop `sh -c 'rm …'`.

Used by [fl_pi_llm](https://github.com/lollipopkit/fl_pi_llm) and [ServerBox](https://github.com/lollipopkit/flutter_server_box).

## License

AGPL-3.0-only.
