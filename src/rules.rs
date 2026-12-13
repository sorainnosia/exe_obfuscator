//! Standard obfuscation strategy rules - the declarative format for telling
//! the obfuscator HOW to treat specific libraries, types, members and strings.
//!
//! ```json
//! {
//!   "version": 1,
//!   "rules": [
//!     {
//!       "programType":  "dotnet",          // dotnet | js | ts | wasm | native | *
//!       "libraryKind":  "assembly",        // OPTIONAL: assembly | module | image
//!       "library":      "MyApp.Core",      // name glob: assembly / module / image
//!       "strings":      ["AES_KEY"],       // literals kept plaintext
//!       "classes":      ["MyApp.Dto.*"],   // classes (+members) kept from renaming
//!       "members":      ["get_*"],         // member-name globs kept from renaming
//!       "exports":      ["PluginEntry"],   // native: exported names kept (guard)
//!       "strategy": {
//!         "rename": "keep",
//!         "features": { "strings": "off", "controlFlow": "off" }
//!       }
//!     }
//!   ]
//! }
//! ```
//!
//! Standard "reader/writer" contract: every pipeline declares a PipelineInfo
//! (program, library kind, library name, supported features); rules resolve
//! uniformly against it, and the pipeline maps the standardized feature names
//! onto its own options. Feature names per program type:
//!   dotnet : rename, strings, controlFlow, constants, functions, resources,
//!            antiDebug, antiTamper
//!   js/ts  : rename, strings, controlFlow, deadCode, numbers, debugProtection
//!   native : strings, functions, resources, antiDebug, antiTamper, debugInfo
//!   wasm   : strings, functions, resources, antiDebug, antiTamper
//! Feature values: "on" | "off" ("keep" is accepted as "off" for transforms).
//! Unsupported features/features for other program types are ignored.
//!
//! Resolution: a rule applies when programType AND libraryKind (if present)
//! AND library glob all match. `strings` accumulate; for classes the LAST
//! matching rule wins (listing a class implies rename keep unless
//! strategy.rename says "rename"); `members` accumulate; `strategy.features`
//! resolve last-rule-wins per feature name.

use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Clone, Debug, Deserialize, Default)]
pub struct Strategy {
    /// "keep" = do not rename the matched classes / their members.
    #[serde(default)]
    pub rename: Option<String>,
    /// Standardized per-feature overrides: "on" | "off" ("keep" == "off").
    #[serde(default)]
    pub features: HashMap<String, String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Rule {
    #[serde(rename = "programType", default = "default_star")]
    pub program_type: String,
    /// Optional pipeline-kind filter: assembly (.NET) | module (js/ts/wasm) |
    /// image (native). Absent = match any kind.
    #[serde(rename = "libraryKind", default)]
    pub library_kind: Option<String>,
    /// Assembly / module / image name glob ("*" wildcards).
    #[serde(default = "default_star")]
    pub library: String,
    /// String literals to keep plaintext.
    #[serde(default)]
    pub strings: Vec<String>,
    /// Type/class full-name globs the rename strategy applies to.
    #[serde(default)]
    pub classes: Vec<String>,
    /// Member-name globs kept from renaming.
    #[serde(default)]
    pub members: Vec<String>,
    /// Native: exported names kept (guard for future transforms).
    #[serde(default)]
    pub exports: Vec<String>,
    #[serde(default)]
    pub strategy: Strategy,
}

fn default_star() -> String {
    "*".into()
}

#[derive(Debug, Deserialize)]
struct RulesFile {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    rules: Vec<Rule>,
}

/// Standard pipeline identity - the "reader" side every pipeline supplies.
#[derive(Clone, Debug)]
pub struct PipelineInfo {
    /// "dotnet" | "js" | "ts" | "wasm" | "native"
    pub program: &'static str,
    /// "assembly" | "module" | "image"
    pub library_kind: &'static str,
    /// Assembly name, module/file stem, or image name.
    pub library: String,
}

/// Rules applying to a pipeline, in definition order (the "resolved" view).
pub fn rules_for<'a>(rules: &'a [Rule], info: &PipelineInfo) -> Vec<&'a Rule> {
    rules
        .iter()
        .filter(|r| {
            (r.program_type == "*" || r.program_type.eq_ignore_ascii_case(info.program))
                && match &r.library_kind {
                    Some(k) => k.eq_ignore_ascii_case(info.library_kind),
                    None => true,
                }
                && glob_match(&r.library, &info.library)
        })
        .collect()
}

/// Legacy string-based form (program + library), kept for existing call sites.
pub fn rules_for_lib<'a>(rules: &'a [Rule], program: &str, library: &str) -> Vec<&'a Rule> {
    rules_for(rules, &PipelineInfo {
        program: match program {
            "dotnet" => "dotnet", "js" => "js", "ts" => "ts",
            "wasm" => "wasm", "native" => "native", "bat" => "bat", "ps" => "ps",
            "html" | "css" | "markup" => "html", _ => "*",
        },
        library_kind: match program {
            "dotnet" => "assembly", "js" | "ts" | "wasm" => "module",
            "bat" | "ps" => "script", "html" | "css" | "markup" => "page", _ => "image",
        },
        library: library.to_string(),
    })
}

/// `*` glob: exact, prefix*/ *suffix, *contains*, or multi-segment contains.
pub fn glob_match(pattern: &str, value: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    match pattern.find('*') {
        None => pattern == value,
        Some(i) if pattern.matches('*').count() == 1 => {
            let (pre, post) = (&pattern[..i], &pattern[i + 1..]);
            value.len() >= pre.len() + post.len()
                && value.starts_with(pre)
                && value.ends_with(post)
        }
        _ => {
            let segs: Vec<&str> = pattern.split('*').filter(|s| !s.is_empty()).collect();
            let mut cur = 0usize;
            for s in segs {
                match value[cur..].find(s) {
                    Some(off) => cur += off + s.len(),
                    None => return false,
                }
            }
            true
        }
    }
}

/// Class-name matching (alias of the glob, for readability at call sites).
pub fn class_matches(pattern: &str, full_name: &str) -> bool {
    glob_match(pattern, full_name)
}

/// Union of `strings` across matching rules.
pub fn keep_strings(matched: &[&Rule]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for r in matched {
        out.extend(r.strings.iter().cloned());
    }
    out.sort();
    out.dedup();
    out
}

/// Union of `members` globs across matching rules.
pub fn member_globs(matched: &[&Rule]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for r in matched {
        out.extend(r.members.iter().cloned());
    }
    out.sort();
    out.dedup();
    out
}

/// Effective rename strategy for a class: the LAST matching rule that lists
/// the class decides; a listed class defaults to "keep". A rule with NO
/// classes list and strategy.rename == "keep" keeps every class in the
/// matched library (the Blazor global-keep idiom - a bare strategy.keep
/// rule silently keeping nothing confused the Blazor rollout, where mono
/// looks component/entry types up by name).
pub fn class_rename_keep(matched: &[&Rule], full_name: &str) -> bool {
    let mut keep = false;
    let mut decided = false;
    for r in matched {
        if r.classes.iter().any(|c| class_matches(c, full_name)) {
            decided = true;
            keep = r.strategy.rename.as_deref() != Some("rename");
        } else if r.classes.is_empty() && r.strategy.rename.as_deref() == Some("keep") {
            decided = true;
            keep = true;
        }
    }
    decided && keep
}

/// Standardized feature overrides: last matching rule wins per feature name.
/// Values normalized: "keep" -> "off" for convenience.
pub fn feature_overrides(matched: &[&Rule]) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for r in matched {
        for (k, v) in &r.strategy.features {
            let val = if v == "keep" { "off" } else { v.as_str() };
            out.insert(k.to_lowercase(), val.to_string());
        }
    }
    out
}

/// Rules merged from every source that exists.
pub fn load_rules(explicit: Option<&Path>, input_folder: Option<&Path>) -> Result<Vec<Rule>> {
    let mut out: Vec<Rule> = Vec::new();
    let builtin = include_str!("../assets/obf-rules.json");
    merge(builtin, "built-in asset", &mut out)?;
    if let Some(p) = explicit {
        let txt = std::fs::read_to_string(p)
            .with_context(|| format!("read rules {}", p.display()))?;
        merge(&txt, &p.display().to_string(), &mut out)?;
    }
    if let Some(dir) = input_folder {
        let p = dir.join("exeobf.rules.json");
        if p.is_file() {
            let txt = std::fs::read_to_string(&p)
                .with_context(|| format!("read rules {}", p.display()))?;
            merge(&txt, &p.display().to_string(), &mut out)?;
        }
    }
    // Blazor-safe profile: a synthetic LOWEST-priority rule keeping every
    // type name. The Blazor JS glue and the mono runtime resolve component
    // and entry types by NAME, so renaming breaks the boot; user rules load
    // after this and last-match-wins still lets them opt back in.
    if crate::blazor_safe() {
        out.insert(0, Rule {
            program_type: "*".into(),
            library_kind: None,
            library: "*".into(),
            strings: Vec::new(),
            classes: vec!["*".into()],
            members: Vec::new(),
            exports: Vec::new(),
            strategy: Strategy { rename: Some("keep".into()), features: Default::default() },
        });
    }
    Ok(out)
}

fn merge(json: &str, src: &str, out: &mut Vec<Rule>) -> Result<()> {
    let parsed: RulesFile = serde_json::from_str(json)
        .with_context(|| format!("parse rules from {src}"))?;
    if parsed.version > 1 {
        eprintln!("  [!] rules {src}: version {} is newer than supported (1) - best-effort", parsed.version);
    }
    out.extend(parsed.rules);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_matching() {
        assert!(glob_match("*Controller", "MyApp.HomeController"));
        assert!(glob_match("MyApp.*", "MyApp.Widget"));
        assert!(glob_match("*Dto*", "MyApp.OrderDtoV2"));
        assert!(!glob_match("*Controller", "MyApp.ControllerFactory"));
        assert!(glob_match("UnityEngine*", "UnityEngine.CoreModule"));
        assert!(!glob_match("Exact.Name", "Exact.Name2"));
    }

    #[test]
    fn library_kind_filter() {
        let rules: Vec<Rule> = serde_json::from_str::<RulesFile>(r#"{"version":1,"rules":[
            {"programType":"*","libraryKind":"module","library":"*","strings":["mod-only"]},
            {"programType":"*","library":"*","strings":["all"]}
        ]}"#).unwrap().rules;
        let js = rules_for(&rules, &PipelineInfo { program: "js", library_kind: "module", library: "x".into() });
        assert_eq!(keep_strings(&js), vec!["all".to_string(), "mod-only".to_string()]);
        let dn = rules_for(&rules, &PipelineInfo { program: "dotnet", library_kind: "assembly", library: "x".into() });
        assert_eq!(keep_strings(&dn), vec!["all".to_string()]);
    }

    #[test]
    fn last_rule_wins_and_features() {
        let rules: Vec<Rule> = serde_json::from_str::<RulesFile>(r#"{"version":1,"rules":[
            {"programType":"dotnet","library":"*","classes":["*Dto"],"strategy":{"rename":"keep"}},
            {"programType":"dotnet","library":"*","classes":["OrderDto"],"strategy":{"rename":"rename"}},
            {"programType":"dotnet","library":"*","strategy":{"features":{"strings":"off","controlFlow":"on"}}},
            {"programType":"dotnet","library":"*","strategy":{"features":{"strings":"on"}}}
        ]}"#).unwrap().rules;
        let m = rules_for_lib(&rules, "dotnet", "Anything");
        assert!(class_rename_keep(&m, "CustomerDto"));
        assert!(!class_rename_keep(&m, "OrderDto"));
        let f = feature_overrides(&m);
        assert_eq!(f["strings"], "on");          // last rule wins
        assert_eq!(f["controlflow"], "on");      // keys lowercased
    }

    #[test]
    fn builtin_asset_parses() {
        let f: RulesFile = serde_json::from_str(include_str!("../assets/obf-rules.json")).unwrap();
        assert!(!f.rules.is_empty());
    }
}
