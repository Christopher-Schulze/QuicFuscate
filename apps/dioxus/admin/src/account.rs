//! Rules for the name and the password of the administrator.
use qf_ui_contracts::admin::MIN_PASSWORD;
pub use qf_ui_contracts::admin::{MAX_PASSWORD, MAX_USERNAME};

pub fn username_problem(name: &str) -> Option<String> {
    let name = name.trim();
    if name.chars().count() > MAX_USERNAME {
        Some(format!("Username too long [max {MAX_USERNAME} chars]"))
    } else if name.chars().any(|letter| letter.is_ascii_control()) {
        Some("Username contains invalid characters".to_owned())
    } else {
        None
    }
}

pub fn password_problem(password: &str) -> Option<String> {
    match password.len() {
        0..MIN_PASSWORD => {
            Some(format!("New password must be at least {MIN_PASSWORD} characters."))
        }
        MIN_PASSWORD..=MAX_PASSWORD => None,
        _ => Some(format!("New password too long [max {MAX_PASSWORD} chars].")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_passwords_have_limits() {
        assert_eq!([username_problem("root"), username_problem(&"a".repeat(64))], [None, None]);
        assert!(
            username_problem(&"a".repeat(65)).is_some() && username_problem("a\u{7}b").is_some()
        );
        assert!(
            password_problem("12345").is_some() && password_problem(&"a".repeat(257)).is_some()
        );
        assert_eq!([password_problem("123456"), password_problem(&"ä".repeat(128))], [None, None]);
    }
}
