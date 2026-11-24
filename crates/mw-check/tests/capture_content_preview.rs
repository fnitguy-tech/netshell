//! A PAN-OS running config carries `shared { content-preview { ... } }`,
//! the App-ID previews that change with every content update. The
//! parser moves that block into its own section so the config diff
//! holds only what the window changed.

use mw_check::capture::{CONTENT_PREVIEW_COMMAND, CONTENT_PREVIEW_MARKER, SECTION_RULE, parse_sections_str};

fn capture(config_body: &str) -> String {
    format!("Hostname: fw-1\n### show config running ###\n{SECTION_RULE}\n{config_body}### show system info ###\n{SECTION_RULE}\nhostname: fw-1\n")
}

const WITH_PREVIEW: &str = "config {
  shared {
    content-preview {
      application {
        ap2 {
          category business-systems;
          references {
            HomePage {
              link https://example.test/;
            }
          }
        }
      }
    }
    local-user-database {
      user {
        37-lsvpn {
          phash REDACTED;
        }
      }
    }
  }
}
";

#[test]
fn content_preview_moves_to_its_own_section() {
    let sections = parse_sections_str(&capture(WITH_PREVIEW));

    let config = &sections["show config running"];
    assert_eq!(config[0], SECTION_RULE);
    assert_eq!(config[1], "config {");
    assert_eq!(config[2], "  shared {");
    assert_eq!(config[3], format!("    {CONTENT_PREVIEW_MARKER}"));
    assert_eq!(config[4], "    local-user-database {");
    assert!(config.iter().all(|line| !line.contains("business-systems")));

    let preview = &sections[CONTENT_PREVIEW_COMMAND];
    assert_eq!(preview.first().map(String::as_str), Some("    content-preview {"));
    assert_eq!(preview.last().map(String::as_str), Some("    }"));
    // The nested `}` lines sit deeper, so the block runs to its own close.
    assert_eq!(preview.len(), 12);
    assert!(preview.iter().any(|line| line.contains("business-systems")));

    // The other sections are untouched.
    assert_eq!(sections["show system info"], vec![SECTION_RULE.to_string(), "hostname: fw-1".to_string()]);
}

#[test]
fn config_without_preview_is_left_alone() {
    let body = "config {\n  shared {\n    local-user-database {\n    }\n  }\n}\n";
    let sections = parse_sections_str(&capture(body));
    assert!(!sections.contains_key(CONTENT_PREVIEW_COMMAND));
    assert_eq!(sections["show config running"].len(), 7);
}

#[test]
fn eos_running_config_is_not_touched() {
    let text = format!(
        "Hostname: sw-1\n### show running-config ###\n{SECTION_RULE}\nhostname sw-1\n!\ncontent-preview {{\n}}\n"
    );
    let sections = parse_sections_str(&text);
    assert!(!sections.contains_key(CONTENT_PREVIEW_COMMAND));
    assert_eq!(sections["show running-config"].len(), 5);
}

#[test]
fn unterminated_block_is_left_in_place() {
    let body = "config {\n  shared {\n    content-preview {\n      application {\n";
    let sections = parse_sections_str(&capture(body));
    assert!(!sections.contains_key(CONTENT_PREVIEW_COMMAND));
    assert!(sections["show config running"].iter().any(|line| line.trim() == "content-preview {"));
}
