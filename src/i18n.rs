//! Translations and language selection.
//!
//! The locale files are embedded in the binary. All three share the same keys,
//! which the tests enforce.

use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};

/// A supported interface language.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    #[default]
    En,
    Tr,
    De,
}

impl Lang {
    /// Every supported language, in display order.
    pub const ALL: [Lang; 3] = [Lang::En, Lang::Tr, Lang::De];

    /// The two-letter code used in files, flags and the API.
    pub const fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Tr => "tr",
            Lang::De => "de",
        }
    }
}

impl fmt::Display for Lang {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.code())
    }
}

/// The text is not a supported language code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownLang;

impl FromStr for Lang {
    type Err = UnknownLang;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        Lang::ALL
            .into_iter()
            .find(|lang| s.eq_ignore_ascii_case(lang.code()))
            .ok_or(UnknownLang)
    }
}

type Table = HashMap<String, String>;

static TABLES: LazyLock<[Table; 3]> = LazyLock::new(|| {
    // The files are compiled in and covered by tests, so a parse failure cannot
    // reach a released binary; an empty table degrades to showing key names.
    Lang::ALL.map(|lang| serde_json::from_str(raw(lang)).unwrap_or_default())
});

/// The embedded locale file of a language, as JSON text.
pub const fn raw(lang: Lang) -> &'static str {
    match lang {
        Lang::En => include_str!("../locales/en.json"),
        Lang::Tr => include_str!("../locales/tr.json"),
        Lang::De => include_str!("../locales/de.json"),
    }
}

fn lookup(lang: Lang, key: &str) -> Option<&'static str> {
    TABLES[lang as usize].get(key).map(String::as_str)
}

/// The text for a key, falling back to English.
pub fn t(lang: Lang, key: &str) -> &'static str {
    lookup(lang, key)
        .or_else(|| lookup(Lang::En, key))
        .unwrap_or("[missing text]")
}

/// The text for a key with its `{name}` placeholders filled in.
///
/// Substitution is a single pass: braces inside a value are never expanded.
/// Unknown placeholders are left as they are.
pub fn tf(lang: Lang, key: &str, params: &[(&str, &str)]) -> String {
    let template = t(lang, key);
    let mut out = String::with_capacity(template.len() + 32);
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        rest = &rest[open..];
        let Some(close) = rest.find('}') else { break };
        let name = &rest[1..close];
        match params.iter().find(|(key, _)| *key == name) {
            Some((_, value)) => out.push_str(value),
            None => out.push_str(&rest[..=close]),
        }
        rest = &rest[close + 1..];
    }
    out.push_str(rest);
    out
}

/// An error that is shown to the user in their own language.
///
/// It travels inside `anyhow::Error`; `main` downcasts and renders it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalizedError {
    key: &'static str,
    params: Vec<(&'static str, String)>,
}

impl LocalizedError {
    /// Creates an error from a locale key and its placeholder values.
    pub fn new(key: &'static str, params: &[(&'static str, &dyn fmt::Display)]) -> Self {
        Self {
            key,
            params: params
                .iter()
                .map(|(name, value)| (*name, value.to_string()))
                .collect(),
        }
    }

    /// The message in the given language.
    pub fn render(&self, lang: Lang) -> String {
        let params: Vec<_> = self.params.iter().map(|(k, v)| (*k, v.as_str())).collect();
        tf(lang, self.key, &params)
    }
}

impl fmt::Display for LocalizedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render(Lang::En))
    }
}

impl std::error::Error for LocalizedError {}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::Path;

    use super::*;

    fn table(lang: Lang) -> BTreeMap<String, String> {
        serde_json::from_str(raw(lang)).expect("locale file is a flat JSON object of strings")
    }

    fn placeholders(text: &str) -> BTreeSet<&str> {
        text.split('{')
            .skip(1)
            .filter_map(|part| part.split_once('}').map(|(name, _)| name))
            .collect()
    }

    #[test]
    fn locales_have_the_same_keys_and_placeholders() {
        let en = table(Lang::En);
        for lang in [Lang::Tr, Lang::De] {
            let other = table(lang);
            assert_eq!(
                en.keys().collect::<Vec<_>>(),
                other.keys().collect::<Vec<_>>(),
                "keys of {lang}"
            );
            for (key, text) in &en {
                assert_eq!(
                    placeholders(text),
                    placeholders(&other[key]),
                    "placeholders of {key} in {lang}"
                );
            }
        }
        for lang in Lang::ALL {
            for (key, text) in table(lang) {
                assert!(!text.trim().is_empty(), "{key} is empty in {lang}");
            }
        }
    }

    #[test]
    fn locale_files_have_no_duplicate_keys() {
        for lang in Lang::ALL {
            let lines = raw(lang)
                .lines()
                .filter(|line| line.trim_start().starts_with('"'));
            assert_eq!(lines.count(), table(lang).len(), "{lang}");
        }
    }

    /// Quoted strings in the sources that look like locale keys.
    fn referenced_keys(prefixes: &BTreeSet<String>) -> (BTreeSet<String>, String) {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut all = String::new();
        for dir in ["src", "web"] {
            for entry in fs::read_dir(root.join(dir)).expect("source directory") {
                all.push_str(&fs::read_to_string(entry.unwrap().path()).unwrap_or_default());
                all.push('\n');
            }
        }
        let is_key_char =
            |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '_';
        let keys = all
            .split(['"', '\'', '`'])
            .filter(|s| {
                s.contains('.')
                    && !s.ends_with('.')
                    && s.chars().all(is_key_char)
                    && s.split('.').next().is_some_and(|p| prefixes.contains(p))
            })
            .map(str::to_owned)
            .collect();
        (keys, all)
    }

    #[test]
    fn every_referenced_key_exists_and_none_is_unused() {
        let en = table(Lang::En);
        let prefixes: BTreeSet<String> = en
            .keys()
            .filter_map(|key| key.split('.').next().map(str::to_owned))
            .collect();
        let (referenced, sources) = referenced_keys(&prefixes);

        let missing: Vec<_> = referenced
            .iter()
            .filter(|key| !en.contains_key(*key))
            .collect();
        assert!(missing.is_empty(), "missing locale keys: {missing:?}");

        // Some keys are composed at run time ("rule." + name); accept a key
        // when its parent prefix appears as a quoted fragment.
        let unused: Vec<_> = en
            .keys()
            .filter(|key| !referenced.contains(*key))
            .filter(|key| {
                let parent = &key[..=key.rfind('.').unwrap_or(0)];
                !['"', '\'', '`'].iter().any(|quote| {
                    sources.contains(&format!("{quote}{parent}")[..]) && {
                        let fragment = format!("{quote}{parent}");
                        sources.match_indices(&fragment).any(|(at, _)| {
                            sources[at + fragment.len()..].starts_with(['"', '\'', '$', '{'])
                        })
                    }
                })
            })
            .collect();
        assert!(unused.is_empty(), "unused locale keys: {unused:?}");
    }

    #[test]
    fn substitution_is_a_single_pass() {
        let text = tf(
            Lang::En,
            "alert.watched_ports",
            &[
                ("process", "{ip}{pid}"),
                ("pid", "7"),
                ("ip", "192.0.2.1"),
                ("port", "23"),
            ],
        );
        assert_eq!(
            text,
            "{ip}{pid} (PID 7) is connected to 192.0.2.1 on watched port 23"
        );
        assert!(tf(Lang::En, "alert.watched_ports", &[]).contains("{process}"));
    }

    #[test]
    fn language_codes_parse() {
        for lang in Lang::ALL {
            assert_eq!(lang.to_string().parse(), Ok(lang));
        }
        assert_eq!(" TR ".parse(), Ok(Lang::Tr));
        assert_eq!("fr".parse::<Lang>(), Err(UnknownLang));
    }
}
