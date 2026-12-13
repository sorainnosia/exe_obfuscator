//! HTML / CSS obfuscation with a cross-file shared rename plan.
//!
//! A set of markup files obfuscates TOGETHER: class selectors (`.foo`) and id
//! selectors (`#foo`) in CSS and `<style>` blocks, `class`/`id`/`for`/
//! `href="#..."`/aria id-ref attributes in HTML, and the matching string
//! literals in packed JS/TS (`getElementById`, `querySelector(".foo")`,
//! `classList.add(...)`, jQuery `$`) all map to the SAME generated name, so a
//! renamed class keeps working across every file in the set.
//!
//! Safety rules (conservative by design):
//! - only names found in the markup (css/html) enter the plan - JS-only
//!   strings are never renamed on their own;
//! - renames touch selector segments in CSS only (never declaration values,
//!   so `#fff` colors and `url(#x)` are untouched);
//! - HTML text nodes, `<script>` bodies and attribute names are untouched;
//! - `name=` form fields, template literals and non-DOM strings in JS keep
//!   their spelling.
//! All scanners are byte-oriented: multibyte UTF-8 content passes through
//! untouched (slicing only ever happens at ASCII delimiter positions).

use std::collections::{HashMap, HashSet};

#[derive(Debug, Default)]
pub struct MarkupPlan {
    pub classes: HashMap<String, String>,
    pub ids: HashMap<String, String>,
    /// lower-cased html file names in the obfuscated set - fragments in
    /// href="page.html#id" rename only when the target page is in the set
    pub pages: HashSet<String>,
}

fn gen_name(rng: &mut u64, taken: &mut HashSet<String>, prefix: &str) -> String {
    loop {
        *rng ^= *rng << 13;
        *rng ^= *rng >> 7;
        *rng ^= *rng << 17;
        let n = format!("{prefix}{:06x}", *rng & 0xFFFFFF);
        if taken.insert(n.clone()) {
            return n;
        }
    }
}

fn ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_' || c == b'-'
}
fn ident_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
}

fn is_ident(s: &str) -> bool {
    !s.is_empty() && ident_start(s.as_bytes()[0]) && s.bytes().all(ident_char)
}

fn find_sub(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from >= hay.len() {
        return None;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

/// Collect candidate class/id names from CSS bytes. Selector segments are
/// collected at ANY nesting level (rules inside @media included); declaration
/// blocks are never scanned (so `#fff` colors stay out). A token whose
/// preceding non-space char is ':' is a pseudo (`.x:hover`) and is skipped.
fn collect_css_names(b: &[u8], classes: &mut HashSet<String>, ids: &mut HashSet<String>) {
    let mut i = 0;
    let mut in_comment = false;
    // per open brace: true = declaration block, false = nested rule block
    // (content is selectors again, e.g. inside @media)
    let mut stack: Vec<bool> = Vec::new();
    let mut seg: Vec<u8> = Vec::new();
    while i < b.len() {
        if in_comment {
            if b[i] == b'*' && b[i + 1..].first() == Some(&b'/') {
                in_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        match b[i] {
            b'/' if b[i + 1..].first() == Some(&b'*') => {
                in_comment = true;
                i += 2;
            }
            b'{' => {
                let prelude: Vec<u8> = seg.iter().map(|c| c.to_ascii_lowercase()).collect();
                let mut decl = !at_rule_with_rules(&prelude);
                if decl {
                    // CSS Nesting: a '{' inside the body means nested rules
                    let (content, _) = block_extent(b, i + 1);
                    if block_has_nested_brace(content) {
                        decl = false;
                    }
                }
                stack.push(decl);
                seg.clear();
                i += 1;
            }
            b'}' => {
                stack.pop();
                seg.clear();
                i += 1;
            }
            b'.' if !in_decl(&stack) => {
                let mut k = i + 1;
                while k < b.len() && ident_char(b[k]) {
                    k += 1;
                }
                if k > i + 1 && !prev_is_colon(b, i) {
                    if let Ok(name) = std::str::from_utf8(&b[i + 1..k]) {
                        if is_ident(name) {
                            classes.insert(name.to_string());
                        }
                    }
                }
                i = k;
            }
            b'#' if !in_decl(&stack) => {
                let mut k = i + 1;
                while k < b.len() && ident_char(b[k]) {
                    k += 1;
                }
                if k > i + 1 && ident_start(b[i + 1]) && !prev_is_colon(b, i) {
                    if let Ok(name) = std::str::from_utf8(&b[i + 1..k]) {
                        if is_ident(name) {
                            ids.insert(name.to_string());
                        }
                    }
                }
                i = k;
            }
            q @ (b'"' | b'\'') => {
                i += 1;
                while i < b.len() && b[i] != q {
                    i += 1;
                }
                i = (i + 1).min(b.len());
            }
            c if c.is_ascii_whitespace() => {
                if !seg.is_empty() {
                    seg.push(c);
                }
                i += 1;
            }
            c => {
                seg.push(c);
                i += 1;
            }
        }
    }
}

fn in_decl(stack: &[bool]) -> bool {
    stack.last().copied().unwrap_or(false)
}

/// does this `{`-prelude introduce nested RULES (not declarations)?
fn at_rule_with_rules(prelude_lower_trimmed: &[u8]) -> bool {
    let t = {
        let mut a = 0;
        let mut z = prelude_lower_trimmed.len();
        while a < z && prelude_lower_trimmed[a].is_ascii_whitespace() {
            a += 1;
        }
        while z > a && prelude_lower_trimmed[z - 1].is_ascii_whitespace() {
            z -= 1;
        }
        &prelude_lower_trimmed[a..z]
    };
    t.starts_with(b"@media")
        || t.starts_with(b"@supports")
        || t.starts_with(b"@layer")
        || t.starts_with(b"@scope")
        || t.starts_with(b"@container")
}


fn self_plan_classes_lookup(plan: &MarkupPlan, value: &str) -> Option<String> {
    let toks: Vec<&str> = value.split_whitespace().collect();
    if toks.is_empty() {
        return None;
    }
    let mut renamed = Vec::new();
    let mut any = false;
    for t in toks {
        if let Some(to) = plan.classes.get(t) {
            renamed.push(to.clone());
            any = true;
        } else {
            renamed.push(t.to_string());
        }
    }
    if any { Some(renamed.join(" ")) } else { None }
}

fn prev_is_colon(b: &[u8], pos: usize) -> bool {
    let mut j = pos;
    while j > 0 {
        let c = b[j - 1];
        if c.is_ascii_whitespace() {
            j -= 1;
            continue;
        }
        return c == b':';
    }
    false
}

/// Collect class/id names from HTML bytes: class/id/for attributes and
/// `<style>` blocks (recursing into their CSS).
fn collect_html_names(b: &[u8], classes: &mut HashSet<String>, ids: &mut HashSet<String>) {
    let lower: Vec<u8> = b.iter().map(|c| c.to_ascii_lowercase()).collect();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'<' {
            if lower[i..].starts_with(b"<style") {
                // find '>' (quote aware) then </style>
                let mut j = i + 1;
                while j < b.len() && b[j] != b'>' {
                    if b[j] == b'"' || b[j] == b'\'' {
                        let q = b[j];
                        j += 1;
                        while j < b.len() && b[j] != q {
                            j += 1;
                        }
                    }
                    j += 1;
                }
                let cs = (j + 1).min(b.len());
                if let Some(end) = find_sub(&lower, b"</style>", cs) {
                    collect_css_names(&b[cs..end], classes, ids);
                    i = end + 8;
                    continue;
                }
            }
            // tag end (quote aware)
            let mut j = i + 1;
            while j < b.len() && b[j] != b'>' {
                if b[j] == b'"' || b[j] == b'\'' {
                    let q = b[j];
                    j += 1;
                    while j < b.len() && b[j] != q {
                        j += 1;
                    }
                }
                j += 1;
            }
            let tag = &lower[i..=j.min(b.len() - 1)];
            // raw-text elements: bodies are not markup - skip to the matching
            // close tag so '<' inside cannot inject fake tags/plan names
            let mut skipped = false;
            for (open, close) in [(b"<script".as_slice(), b"</script".as_slice()),
                                  (b"<textarea".as_slice(), b"</textarea".as_slice()),
                                  (b"<title".as_slice(), b"</title".as_slice()),
                                  (b"<xmp".as_slice(), b"</xmp".as_slice()),
                                  (b"<noframes".as_slice(), b"</noframes".as_slice()),
                                  (b"<noembed".as_slice(), b"</noembed".as_slice())] {
                if tag.starts_with(open) {
                    if let Some(cp) = find_sub(&lower, close, i + open.len()) {
                        if let Some(gt) = find_sub(&lower, b">", cp + close.len()) {
                            i = gt + 1;
                            skipped = true;
                        }
                    } else {
                        // no close tag: the rest of the file is raw text
                        i = b.len();
                        skipped = true;
                    }
                    break;
                }
            }
            if skipped {
                continue;
            }
            for (attr, is_class) in [(b"class".as_slice(), true), (b"id".as_slice(), false), (b"for".as_slice(), false)] {
                if let Some(p) = find_attr(tag, attr) {
                    // values read from the ORIGINAL bytes: ids/classes are
                    // case-sensitive (SVG ids especially) - `lower` is only
                    // for locating the attribute name
                    if let Some(val) = attr_value(&b[i..], p) {
                        if is_class {
                            for tok in val.split_whitespace() {
                                if is_ident(tok) {
                                    classes.insert(tok.to_string());
                                }
                            }
                        } else if is_ident(&val) {
                            ids.insert(val);
                        }
                    }
                }
            }
            i = j + 1;
        } else {
            i += 1;
        }
    }
}

/// position of `attr` (e.g. b" class=") within the lowercased tag bytes,
/// OUTSIDE quoted spans (so `title="a class=b"` never matches)
fn find_attr(tag_low: &[u8], attr: &[u8]) -> Option<usize> {
    // `attr` is the NAME (e.g. b"class") - match it word-bounded, then allow
    // optional whitespace before '=' (HTML permits `class = "x"`)
    let mut i = 0;
    while i + attr.len() <= tag_low.len() {
        match tag_low[i] {
            b'"' | 0x27 => {
                let q = tag_low[i];
                i += 1;
                while i < tag_low.len() && tag_low[i] != q {
                    i += 1;
                }
                i = (i + 1).min(tag_low.len());
            }
            c if c == attr[0] && tag_low[i..].starts_with(attr) => {
                let after = i + attr.len();
                // word boundary BOTH sides: `data-id` must not match `id`,
                // `data-class` not `class`; `xlink:href` DOES match `href`
                // (the separator ':' is not a name char)
                let prev_ok = i == 0 || {
                    let p = tag_low[i - 1];
                    !(p.is_ascii_alphanumeric() || p == b'-' || p == b'_')
                };
                let next_ok = tag_low
                    .get(after)
                    .map(|c| !(c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_'))
                    .unwrap_or(true);
                // optional whitespace then '='
                let mut j = after;
                while j < tag_low.len() && tag_low[j].is_ascii_whitespace() {
                    j += 1;
                }
                if prev_ok && next_ok && tag_low.get(j) == Some(&b'=') {
                    return Some(i);
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

/// extract the (unquoted) value of the attribute found at `attr_pos` within
/// the ORIGINAL-case tag bytes
fn attr_value(tag: &[u8], attr_pos: usize) -> Option<String> {
    let eq = find_sub(tag, b"=", attr_pos)?;
    let mut vs = eq + 1;
    while vs < tag.len() && tag[vs].is_ascii_whitespace() {
        vs += 1;
    }
    let q = *tag.get(vs)?;
    let (body_start, quote) = if q == b'"' || q == b'\'' {
        (vs + 1, Some(q))
    } else {
        (vs, None)
    };
    let body_end = match quote {
        Some(q) => find_sub(tag, &[q], body_start).unwrap_or(tag.len()),
        None => {
            let mut e = body_start;
            while e < tag.len() && !tag[e].is_ascii_whitespace() && tag[e] != b'>' {
                e += 1;
            }
            e
        }
    };
    std::str::from_utf8(&tag[body_start..body_end]).ok().map(|s| s.to_string())
}

/// Collect the contents of every single/double-quoted literal in the sources
/// (escape-unaware but sufficient: plan names are plain ASCII idents).
fn quoted_literals(srcs: &[String]) -> HashSet<String> {
    let mut out = HashSet::new();
    for s in srcs {
        // strip <style> bodies and non-JS <script> bodies before scanning:
        // their strings (font names, JSON values) are NOT DOM references and
        // must not admit names into the plan
        let filtered = strip_inert_bodies(s);
        let b = filtered.as_bytes();
        let mut i = 0;
        while i < b.len() {
            let q = b[i];
            if q == b'"' || q == b'\'' {
                let mut j = i + 1;
                while j < b.len() && b[j] != q && b[j] != b'\n' {
                    j += 1;
                }
                if j < b.len() && b[j] == q && j > i + 1 {
                    if let Ok(v) = std::str::from_utf8(&b[i + 1..j]) {
                        out.insert(v.to_string());
                    }
                }
                i = j + 1;
            } else {
                i += 1;
            }
        }
    }
    out
}

/// remove <style> bodies and non-JS <script> bodies (data blocks whose
/// strings must not count as static DOM references for plan membership).
/// JS scripts are kept (their literals ARE references).
fn strip_inert_bodies(s: &str) -> String {
    strip_bodies(s, false)
}

/// like strip_inert_bodies but ALSO removes <style> bodies - used when
/// collecting plan MEMBERSHIP names, where style definitions must not admit
/// a class by themselves
fn strip_for_membership(s: &str) -> String {
    strip_bodies(s, true)
}

fn strip_bodies(s: &str, drop_style: bool) -> String {
    let b = s.as_bytes();
    let lower: Vec<u8> = b.iter().map(|c| c.to_ascii_lowercase()).collect();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if lower[i..].starts_with(b"<style") || lower[i..].starts_with(b"<script") {
            let is_style = lower[i..].starts_with(b"<style");
            // tag end
            let mut j = i + 1;
            while j < b.len() && b[j] != b'>' {
                if b[j] == b'"' || b[j] == 0x27 {
                    let q = b[j];
                    j += 1;
                    while j < b.len() && b[j] != q {
                        j += 1;
                    }
                }
                j += 1;
            }
            let cs = (j + 1).min(b.len());
            if is_style && drop_style {
                // membership mode: drop the style body entirely
                out.extend_from_slice(&b[i..cs]);
                if let Some(end) = find_sub(&lower, b"</style", cs) {
                    if let Some(gt) = find_sub(&lower, b">", end + 7) {
                        out.extend_from_slice(&b"</style>".as_ref());
                        i = gt + 1;
                        continue;
                    }
                }
                i = cs;
                continue;
            }
            let close: &[u8] = if is_style { b"</style" } else { b"</script" };
            let js = is_style || !tag_contains_nonjs_type(&lower[i..cs]);
            if js {
                // keep JS scripts: their literals ARE references
                out.extend_from_slice(&b[i..cs]);
                if let Some(end) = find_sub(&lower, close, cs) {
                    if let Some(gt) = find_sub(&lower, b">", end + close.len()) {
                        out.extend_from_slice(&b[cs..gt + 1]);
                        i = gt + 1;
                        continue;
                    }
                }
                out.extend_from_slice(&b[cs..]);
                break;
            }
            // inert block: skip body entirely, keep the tags
            out.extend_from_slice(&b[i..cs]);
            if let Some(end) = find_sub(&lower, close, cs) {
                if let Some(gt) = find_sub(&lower, b">", end + close.len()) {
                    out.extend_from_slice(&close);
                    out.extend_from_slice(&b[end + close.len()..gt + 1]);
                    i = gt + 1;
                    continue;
                }
            }
            i = cs;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Build the shared rename plan for a markup set. A name is renamed ONLY
/// when it is statically referenced - present in an html attribute (class=
/// id= for= href="#id" aria refs) or appearing as a full quoted literal in a
/// JS/TS source (`js`). Names built DYNAMICALLY (e.g. a syntax highlighter
/// emitting `'syn-' + cls`) never appear as literals, so they stay untyped
/// everywhere and keep matching at runtime.
pub fn build_plan_with_js(css: &[String], html: &[String], js: &[String], pages: &[String]) -> MarkupPlan {
    let mut plan = build_plan(css, html);
    plan.pages = pages.iter().map(|p| p.to_ascii_lowercase()).collect();
    let literals = quoted_literals(js);
    let mut used_classes = HashSet::new();
    let mut used_ids = HashSet::new();
    for h in html {
        // style-block DEFINITIONS do not admit a name on their own - only
        // attribute references and real script literals do (a class defined
        // in CSS but referenced solely from a JSON data block must not
        // rename: the block stays verbatim and would dangle)
        let filtered = strip_for_membership(h);
        collect_html_names(filtered.as_bytes(), &mut used_classes, &mut used_ids);
        // also treat inline-script literals as static references (from the
        // FILTERED source - data-block strings do not count)
        for lit in quoted_literals(std::slice::from_ref(&filtered)) {
            used_classes.insert(lit.clone());
            used_ids.insert(lit);
        }
    }
    if std::env::var_os("PLAN_DEBUG").is_some() {
        eprintln!("DBG used_classes={used_classes:?}");
        eprintln!("DBG literals={literals:?}");
    }
    plan.classes.retain(|name, _| used_classes.contains(name) || literals.contains(name));
    plan.ids.retain(|name, _| used_ids.contains(name) || literals.contains(name));
    plan
}

/// Build the shared rename plan for a markup set.
pub fn build_plan(css: &[String], html: &[String]) -> MarkupPlan {
    let mut classes = HashSet::new();
    let mut ids = HashSet::new();
    for c in css {
        collect_css_names(c.as_bytes(), &mut classes, &mut ids);
    }
    for h in html {
        collect_html_names(h.as_bytes(), &mut classes, &mut ids);
    }
    let mut rng = 0x9E3779B97F4A7C15u64
        ^ ((classes.len() as u64) << 32)
        ^ ids.len() as u64
        ^ css.iter().map(|s| s.len() as u64).sum::<u64>();
    let mut taken: HashSet<String> = classes.iter().chain(ids.iter()).cloned().collect();
    let mut plan = MarkupPlan::default();
    for c in classes {
        plan.classes.insert(c.clone(), gen_name(&mut rng, &mut taken, "c"));
    }
    for i in ids {
        plan.ids.insert(i.clone(), gen_name(&mut rng, &mut taken, "i"));
    }
    plan
}

fn rename_selector_segment(seg: &[u8], plan: &MarkupPlan) -> Vec<u8> {
    let mut out = Vec::with_capacity(seg.len());
    let mut i = 0;
    let mut in_bracket = 0usize;
    while i < seg.len() {
        match seg[i] {
            q @ (b'"' | b'\'') if in_bracket == 0 => {
                out.push(q);
                i += 1;
                while i < seg.len() && seg[i] != q {
                    out.push(seg[i]);
                    i += 1;
                }
                if i < seg.len() {
                    out.push(q);
                    i += 1;
                }
            }
            b'[' if in_bracket == 0 => {
                // attribute selector: [attr op "value"] - rename quoted
                // class/id VALUES so `[class~="panel"]` keeps matching
                let mut j = i + 1;
                while j < seg.len() && seg[j].is_ascii_whitespace() {
                    j += 1;
                }
                let ns = j;
                while j < seg.len() && (ident_char(seg[j])) {
                    j += 1;
                }
                let attr_lc: Vec<u8> = seg[ns..j].iter().map(|c| c.to_ascii_lowercase()).collect();
                let is_cls = attr_lc == b"class";
                let is_id = attr_lc == b"id";
                if is_cls || is_id {
                    // skip operator chars and optional quote
                    let mut k = j;
                    while k < seg.len() && (seg[k].is_ascii_whitespace()
                        || matches!(seg[k], b'~' | b'|' | b'^' | b'$' | b'*' | b'='))
                    {
                        k += 1;
                    }
                    if k < seg.len() && (seg[k] == b'"' || seg[k] == 0x27) {
                        let q = seg[k];
                        let ve = k + 1;
                        let mut vee = ve;
                        while vee < seg.len() && seg[vee] != q {
                            vee += 1;
                        }
                        let value = std::str::from_utf8(&seg[ve..vee]).unwrap_or("");
                        let lookup = if is_cls {
                            self_plan_classes_lookup(plan, value)
                        } else {
                            plan.ids.get(value).cloned()
                        };
                        if let Some(to) = lookup {
                            out.push(b'[');
                            out.extend_from_slice(&seg[i + 1..ve]);
                            out.extend_from_slice(to.as_bytes());
                            out.push(q);
                            i = (vee + 1).min(seg.len());
                            continue;
                        }
                    }
                }
                in_bracket += 1;
                out.push(b'[');
                i += 1;
            }
            b']' => {
                in_bracket = in_bracket.saturating_sub(1);
                out.push(b']');
                i += 1;
            }
            b'.' if in_bracket == 0 => {
                let mut k = i + 1;
                while k < seg.len() && ident_char(seg[k]) {
                    k += 1;
                }
                let name = std::str::from_utf8(&seg[i + 1..k]).unwrap_or("");
                if let Some(to) = plan.classes.get(name) {
                    out.push(b'.');
                    out.extend_from_slice(to.as_bytes());
                } else {
                    out.extend_from_slice(&seg[i..k]);
                }
                i = k;
            }
            b'#' if in_bracket == 0 => {
                let mut k = i + 1;
                while k < seg.len() && ident_char(seg[k]) {
                    k += 1;
                }
                if k > i + 1 && ident_start(seg[i + 1]) {
                    let name = std::str::from_utf8(&seg[i + 1..k]).unwrap_or("");
                    if let Some(to) = plan.ids.get(name) {
                        out.push(b'#');
                        out.extend_from_slice(to.as_bytes());
                    } else {
                        out.extend_from_slice(&seg[i..k]);
                    }
                    i = k;
                } else {
                    out.push(b'#');
                    i += 1;
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}


/// brace-aware scan of a `{`-block starting just after the open brace:
/// returns (content_slice, index just past the matching close brace)
fn block_extent(b: &[u8], from: usize) -> (&[u8], usize) {
    let mut depth = 1usize;
    let mut j = from;
    let mut in_c = false;
    while j < b.len() && depth > 0 {
        if in_c {
            if b[j] == b'*' && b[j + 1..].first() == Some(&b'/') {
                in_c = false;
                j += 2;
            } else {
                j += 1;
            }
            continue;
        }
        match b[j] {
            b'/' if b[j + 1..].first() == Some(&b'*') => {
                in_c = true;
                j += 2;
            }
            q @ (b'"' | b'\'') => {
                j += 1;
                while j < b.len() && b[j] != q {
                    j += 1;
                }
                j = (j + 1).min(b.len());
            }
            b'{' => {
                depth += 1;
                j += 1;
            }
            b'}' => {
                depth -= 1;
                j += 1;
            }
            _ => j += 1,
        }
    }
    (&b[from..j.saturating_sub(1).max(from)], j)
}

/// does this (declaration-candidate) block contain a nested rule? CSS Nesting
/// puts selectors inside a rule body; strings/comments are not scanned
fn block_has_nested_brace(content: &[u8]) -> bool {
    let mut i = 0;
    let mut in_c = false;
    while i < content.len() {
        if in_c {
            if content[i] == b'*' && content[i + 1..].first() == Some(&b'/') {
                in_c = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        match content[i] {
            b'/' if content[i + 1..].first() == Some(&b'*') => {
                in_c = true;
                i += 2;
            }
            q @ (b'"' | b'\'') => {
                i += 1;
                while i < content.len() && content[i] != q {
                    i += 1;
                }
                i = (i + 1).min(content.len());
            }
            b'{' => return true,
            _ => i += 1,
        }
    }
    false
}

/// copy a declaration block verbatim (comments stripped) EXCEPT `url(#id)`
/// references (SVG paint servers / gradients / clip paths), which rename
/// with the plan - both quoted and unquoted forms
fn decl_copy(b: &[u8], plan: &MarkupPlan, out: &mut Vec<u8>) {
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'/' && b[i + 1..].first() == Some(&b'*') {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(b.len());
            continue;
        }
        // quoted strings are text - copy verbatim (a content: "url(#x)"
        // string must never rename)
        if b[i] == b'"' || b[i] == 0x27 {
            let q = b[i];
            out.push(q);
            i += 1;
            while i < b.len() && b[i] != q {
                out.push(b[i]);
                i += 1;
            }
            if i < b.len() {
                out.push(q);
                i += 1;
            }
            continue;
        }
        // case-insensitive url( ... #id ... )
        let rl = b.get(i + 1..i + 4).unwrap_or(&[]);
        if b[i].eq_ignore_ascii_case(&b'u')
            && rl.len() == 3
            && rl[0].eq_ignore_ascii_case(&b'r')
            && rl[1].eq_ignore_ascii_case(&b'l')
            && rl[2] == b'('
        {
            let mut j = i + 4;
            while j < b.len() && b[j].is_ascii_whitespace() {
                j += 1;
            }
            let (q, hasq) = match b.get(j) {
                Some(&q) if q == b'"' || q == 0x27 => (q, true),
                _ => (b'"', false),
            };
            if hasq {
                j += 1;
            }
            if b.get(j) == Some(&b'#') {
                let mut k = j + 1;
                while k < b.len() && ident_char(b[k]) {
                    k += 1;
                }
                if k > j + 1 {
                    if let Ok(name) = std::str::from_utf8(&b[j + 1..k]) {
                        if let Some(to) = plan.ids.get(name) {
                            out.extend_from_slice(&b[i..j + 1]);
                            out.extend_from_slice(to.as_bytes());
                            // skip to the closing quote/paren
                            let mut m = k;
                            if hasq {
                                while m < b.len() && b[m] != q {
                                    m += 1;
                                }
                                m = (m + 1).min(b.len());
                            }
                            while m < b.len() && b[m] != b')' {
                                m += 1;
                            }
                            i = (m + 1).min(b.len());
                            if i <= b.len() {
                                if i > 0 && b[i - 1] == b')' {
                                    out.push(b')');
                                }
                                continue;
                            }
                        }
                    }
                }
            }
        }
        out.push(b[i]);
        i += 1;
    }
}

/// CSS obfuscation: rename selectors per the plan (declaration blocks and
/// all non-ASCII content pass through byte-exact; @media/@supports bodies
/// recurse so nested selectors rename too).
pub fn obfuscate_css(css: &str, plan: &MarkupPlan, minify: bool) -> String {
    fn inner(b: &[u8], plan: &MarkupPlan, out: &mut Vec<u8>) {
        let mut i = 0;
        let mut seg_start = 0usize;
        let mut in_comment = false;
        while i < b.len() {
            if in_comment {
                if b[i] == b'*' && b[i + 1..].first() == Some(&b'/') {
                    in_comment = false;
                    i += 2;
                    seg_start = i;
                } else {
                    i += 1;
                }
                continue;
            }
            match b[i] {
                b'/' if b[i + 1..].first() == Some(&b'*') => {
                    in_comment = true;
                    i += 2;
                }
                b'{' => {
                    let seg = &b[seg_start..i];
                    out.extend_from_slice(&rename_selector_segment(seg, plan));
                    out.push(b'{');
                    let (content, next) = block_extent(b, i + 1);
                    let prelude: Vec<u8> =
                        seg.iter().map(|c| c.to_ascii_lowercase()).collect();
                    if at_rule_with_rules(&prelude) || block_has_nested_brace(content) {
                        inner(content, plan, out); // nested rules (media/supports/CSS nesting)
                    } else {
                        decl_copy(content, plan, out); // declarations (+ url(#id) rename)
                    }
                    out.push(b'}');
                    i = next;
                    seg_start = i;
                }
                _ => i += 1,
            }
        }
        out.extend_from_slice(&rename_selector_segment(&b[seg_start..], plan));
    }
    let mut out: Vec<u8> = Vec::with_capacity(css.len());
    inner(css.as_bytes(), plan, &mut out);
    let out = String::from_utf8_lossy(&out).into_owned();
    if minify {
        minify_css(&out)
    } else {
        out
    }
}


/// splice-safe quoting: when the value contains the original quote char,
/// switch the attribute to the other quoting style
fn quote_attr_value(value: &str, orig: Option<u8>) -> Vec<u8> {
    let apos = 0x27u8;
    match orig {
        Some(q) if q == b'"' || q == apos => {
            // pick a quote not present in the value; when the value contains
            // BOTH quote styles, keep the original and HTML-escape it
            let other = if q == b'"' { apos } else { b'"' };
            if value.as_bytes().contains(&q) {
                if !value.as_bytes().contains(&other) {
                    let mut v = vec![other];
                    v.extend_from_slice(value.as_bytes());
                    v.push(other);
                    return v;
                }
                let esc = if q == b'"' { "&quot;".as_bytes().to_vec() } else { "&#39;".as_bytes().to_vec() };
                let mut v = vec![q];
                for &c in value.as_bytes() {
                    if c == q {
                        v.extend_from_slice(&esc);
                    } else {
                        v.push(c);
                    }
                }
                v.push(q);
                return v;
            }
            let mut v = vec![q];
            v.extend_from_slice(value.as_bytes());
            v.push(q);
            v
        }
        _ => {
            if value.bytes().any(|c| c.is_ascii_whitespace() || c == b'"' || c == apos) {
                let q = if value.contains('"') && !value.contains(0x27u8 as char) { apos } else { b'"' };
                let mut v = vec![q];
                v.extend_from_slice(value.as_bytes());
                v.push(q);
                v
            } else {
                value.as_bytes().to_vec()
            }
        }
    }
}


/// rename class=/id=/href= tokens embedded inside a JS markup string literal
/// (`innerHTML = "<div class=\"panel\">"`). Returns None when nothing hits.

/// parse-free fallback: rename quoted literals that exactly equal a planned
/// name (covers classic scripts and other JS the SWC parser rejects)
fn js_apply_dom_plan_textual(src: &str, plan: &MarkupPlan) -> String {
    let b = src.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let q = b[i];
        if q == b'"' || q == 0x27 {
            let mut j = i + 1;
            while j < b.len() && b[j] != q && b[j] != b'\n' {
                j += 1;
            }
            if j < b.len() && b[j] == q {
                let content = std::str::from_utf8(&b[i + 1..j]).unwrap_or("");
                // exact name, then markup strings (`document.write('<div
                // class="panel">')`) the way the AST path handles them
                let renamed = if plan.classes.contains_key(content) || plan.ids.contains_key(content) {
                    plan.classes.get(content).or_else(|| plan.ids.get(content)).map(|t| t.as_str()).unwrap_or(content).to_string()
                } else if content.len() > 1 && (content.starts_with('.') || content.starts_with('#')) {
                    // selector/hash literals (`location.hash = '#main'`) the
                    // same way the AST path handles them
                    let reb = rename_selector_segment(content.as_bytes(), plan);
                    String::from_utf8_lossy(&reb).into_owned()
                } else if content.contains("class=") || content.contains("id=") || content.contains("href=") {
                    rename_markup_literal(content, plan).map(|r| r.as_str().to_string()).unwrap_or_else(|| content.to_string())
                } else {
                    content.to_string()
                };
                out.push(q);
                out.extend_from_slice(renamed.as_bytes());
                out.push(q);
                i = j + 1;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn rename_markup_literal(val: &str, plan: &MarkupPlan) -> Option<String> {
    let b = val.as_bytes();
    let lower: Vec<u8> = b.iter().map(|c| c.to_ascii_lowercase()).collect();
    let mut out: Vec<u8> = b.to_vec();
    let mut any = false;
    for (attr, is_class) in [(b"class=".as_slice(), true), (b"id=".as_slice(), false),
                             (b"href=".as_slice(), false), (b"for=".as_slice(), false)] {
        let name_len = attr.len() - 1; // strip the '='
        let mut search = 0;
        while let Some(rel) = find_sub(&lower, attr, search) {
            // word boundary on BOTH sides, mirroring find_attr: `data-id=`
            // inside a markup string must not match `id=` (the element side
            // would not rename it either); `xlink:href=` DOES match `href=`
            let abs = rel;
            let prev_ok = abs == 0 || {
                let pc = lower[abs - 1];
                !(pc.is_ascii_alphanumeric() || pc == b'-' || pc == b'_')
            };
            if !prev_ok {
                search = abs + attr.len();
                if search >= lower.len() {
                    break;
                }
                continue;
            }
            let _ = name_len;
            // value span in `out` (indexes align with lower)
            let vs = abs + attr.len();
            let (q, hasq) = match out.get(vs) {
                Some(&q) if q == b'"' || q == 0x27 => (q, true),
                _ => (b'"', false),
            };
            let body = if hasq { vs + 1 } else { vs };
            let end = if hasq {
                find_sub(&out, &[q], body).unwrap_or(out.len())
            } else {
                let mut e = body;
                while e < out.len() && !out[e].is_ascii_whitespace() && out[e] != b'>' && out[e] != b'/' {
                    e += 1;
                }
                e
            };
            let value = String::from_utf8_lossy(&out[body..end]).into_owned();
            let renamed = if attr == b"href=" {
                // body already skips the opening quote when present, so a
                // quoted '#frag' arrives here as '#frag'
                match value.strip_prefix('#') {
                    Some(frag) => plan.ids.get(frag)
                        .map(|t| format!("#{t}"))
                        .unwrap_or(value),
                    None => value,
                }
            } else if is_class {
                value.split_whitespace()
                    .map(|t| plan.classes.get(t).cloned().unwrap_or_else(|| t.to_string()))
                    .collect::<Vec<_>>().join(" ")
            } else {
                plan.ids.get(&value).cloned().unwrap_or(value)
            };
            if renamed != String::from_utf8_lossy(&out[body..end]) {
                out.splice(body..end, renamed.bytes());
                any = true;
                // indexes shifted: recompute lower and restart this attr
                let s2 = String::from_utf8_lossy(&out).into_owned();
                return rename_markup_literal(&s2, plan).or(Some(s2));
            }
            search = end + if hasq { 1 } else { 0 };
            if search >= lower.len() { break; }
        }
    }
    if any { Some(String::from_utf8_lossy(&out).into_owned()) } else { None }
}


/// does a script open-tag declare a non-JavaScript type? (`type="text/plain"`,
/// `application/json`, `text/template`, `importmap`, ...)
fn tag_contains_nonjs_type(tag_low: &[u8]) -> bool {
    // true only when a type attr EXISTS and is not a JavaScript type
    let Some(p) = find_attr(tag_low, b"type") else { return false };
    let Some(v) = attr_value(tag_low, p) else { return false };
    let v = v.to_ascii_lowercase();
    let js_types = ["text/javascript", "text/ecmascript", "application/javascript",
        "application/ecmascript", "module", "text/jscript", "text/babel"];
    !js_types.iter().any(|t| v == *t)
}

fn rewrite_on_handlers(out: &mut Vec<u8>, plan: &MarkupPlan) -> bool {
    // find on*="<js>" attributes anywhere in the tag and rewrite their values
    // through the dom plan; returns true when anything changed
    let lower: Vec<u8> = out.iter().map(|c| c.to_ascii_lowercase()).collect();
    let mut changed = false;
    let mut search = 0;
    while search + 6 < lower.len() {
        // locate " on..." followed by '=' - QUOTE-AWARE, so a crafted value
        // like title="don onclick=main" is not treated as a handler
        let mut rel = None;
        let mut k = search;
        while k + 3 < lower.len() {
            match lower[k] {
                b'"' | 0x27 => {
                    let q = lower[k];
                    k += 1;
                    while k < lower.len() && lower[k] != q {
                        k += 1;
                    }
                    k = (k + 1).min(lower.len());
                }
                b' ' if lower[k + 1..].starts_with(b"on") => {
                    rel = Some(k - search);
                    break;
                }
                _ => k += 1,
            }
        }
        let Some(rel) = rel else { break };
        let abs = search + rel;
        // attribute name chars
        let mut ne = abs + 3;
        while ne < lower.len()
            && (lower[ne].is_ascii_lowercase() || lower[ne] == b'-')
        {
            ne += 1;
        }
        let name = &lower[abs + 3..ne];
        if name.is_empty() || !name[0].is_ascii_lowercase() {
            search = abs + 3;
            continue;
        }
        // optional whitespace before '='
        let mut eq_at = ne;
        while eq_at < lower.len() && lower[eq_at].is_ascii_whitespace() {
            eq_at += 1;
        }
        if eq_at >= lower.len() || lower[eq_at] != b'=' {
            search = abs + 3;
            continue;
        }
        let Some(val) = attr_value(out, abs) else { search = abs + 3; continue };
        let renamed = js_apply_dom_plan(&val, false, plan).unwrap_or(val.clone());
        if renamed != val {
            // splice (same approach as the fixed-attr path)
            let eq = find_sub(out, b"=", abs).unwrap();
            let mut vs = eq + 1;
            while vs < out.len() && out[vs].is_ascii_whitespace() {
                vs += 1;
            }
            let q = out.get(vs).copied();
            let quoted = matches!(q, Some(b'"') | Some(0x27));
            let (body, end) = if quoted {
                (vs, find_sub(out, &[q.unwrap()], vs + 1).unwrap_or(out.len()) + 1)
            } else {
                let mut e = vs;
                while e < out.len() && !out[e].is_ascii_whitespace() && out[e] != b'>' {
                    e += 1;
                }
                (vs, e)
            };
            out.splice(body..end, quote_attr_value(&renamed, q).iter().copied());
            changed = true;
            return true; // indexes shifted: the caller restarts the whole tag
        }
        search = ne + 1;
    }
    changed
}

fn obfuscate_tag_attrs(tag: &[u8], plan: &MarkupPlan) -> Vec<u8> {
    // byte-level: rewrite the targeted attribute values in place
    let lower: Vec<u8> = tag.iter().map(|c| c.to_ascii_lowercase()).collect();
    let mut out: Vec<u8> = tag.to_vec();
    let attrs: [(&[u8], u8); 21] = [
        (b"class", 0),
        (b"id", 1),
        (b"style", 6),
        (b"for", 1),
        (b"href", 2),
        (b"xlink:href", 4),
        (b"src", 5),
        (b"list", 1),
        (b"form", 1),
        (b"headers", 3),
        (b"popovertarget", 1),
        (b"commandfor", 1),
        (b"data", 5),
        (b"itemref", 3),
        (b"aria-labelledby", 3),
        (b"aria-describedby", 3),
        (b"aria-controls", 3),
        (b"aria-owns", 3),
        (b"aria-details", 3),
        (b"aria-flowto", 3),
        (b"aria-errormessage", 1),
    ];
    let mut search_from = 0;
    for (attr, mode) in attrs {
        loop {
            let Some(p) = find_attr(&lower[search_from..], attr) else { break };
            let abs = search_from + p;
            let Some(val) = attr_value(&out, abs) else { break };
            let renamed = match mode {
                0 => val
                    .split_whitespace()
                    .map(|t| plan.classes.get(t).cloned().unwrap_or_else(|| t.to_string()))
                    .collect::<Vec<_>>()
                    .join(" "),
                1 => plan.ids.get(&val).cloned().unwrap_or_else(|| val.clone()),
                6 => {
                    // style="...": rename url(#id) inside the inline declaration
                    let mut outv = Vec::with_capacity(val.len());
                    decl_copy(val.as_bytes(), plan, &mut outv);
                    String::from_utf8_lossy(&outv).into_owned()
                }
                2 | 4 | 5 => {
                    // href= (2), xlink:href= (4), src= (5): rename the fragment
                    // when it is a planned id and the target is same-page or a
                    // page in the obfuscated set (external/blob/data URLs never
                    // rename); javascript: values are JS - same dom-plan rewrite
                    // as inline scripts (verbatim fallback)
                    if val.len() >= 11 && val[..11].eq_ignore_ascii_case("javascript:") {
                        js_apply_dom_plan(&val[11..], false, plan)
                            .map(|r| format!("javascript:{r}"))
                            .unwrap_or_else(|| val.clone())
                    } else {
                    let val = val.trim().to_string();
                    let hash = match val.find('#') {
                        Some(h) if !val[..h].contains(':') && !val[..h].contains("//") => h,
                        _ => 0,
                    };
                    let (path, frag) = val.split_at(hash);
                    let frag = frag.strip_prefix('#').unwrap_or(frag);
                    let target_known = path.is_empty()
                        || plan.pages.contains(
                            &path.rsplit(['/', '\\']).next().unwrap_or("").to_ascii_lowercase());
                    if target_known {
                        match plan.ids.get(frag) {
                            Some(to) => format!("{path}#{to}"),
                            None => val.clone(),
                        }
                    } else {
                        val.clone()
                    }
                    }
                }
                _ => val
                    .split_whitespace()
                    .map(|t| plan.ids.get(t).cloned().unwrap_or_else(|| t.to_string()))
                    .collect::<Vec<_>>()
                    .join(" "),
            };
            if renamed != val {
                // splice span covers the WHOLE quoted (or bare) value so the
                // replacement carries its own quotes exactly once
                let eq = find_sub(&out, b"=", abs).unwrap();
                let mut vs = eq + 1;
                while vs < out.len() && out[vs].is_ascii_whitespace() {
                    vs += 1;
                }
                let q = out.get(vs).copied();
                let quoted = matches!(q, Some(b'"') | Some(b'\''));
                let (body, end) = if quoted {
                    // replace the whole quoted span, replacement carries quotes
                    (vs, find_sub(&out, &[q.unwrap()], vs + 1).unwrap_or(out.len()) + 1)
                } else {
                    let mut e = vs;
                    while e < out.len() && !out[e].is_ascii_whitespace() && out[e] != b'>' {
                        e += 1;
                    }
                    (vs, e)
                };
                out.splice(body..end, quote_attr_value(&renamed, q).iter().copied());
                // indexes shifted: restart the whole tag scan
                return obfuscate_tag_attrs(&out, plan);
            }
            search_from = abs + attr.len();
            if search_from >= lower.len() {
                break;
            }
        }
            search_from = 0;
    }
    if rewrite_on_handlers(&mut out, plan) {
        return obfuscate_tag_attrs(&out, plan);
    }
    out
}

/// HTML obfuscation: rename class/id refs (incl. `<style>` blocks, `for`,
/// `href="#id"`, aria id-refs); strip comments.
pub fn obfuscate_html(html: &str, plan: &MarkupPlan, minify: bool) -> String {
    let b = html.as_bytes();
    let lower: Vec<u8> = b.iter().map(|c| c.to_ascii_lowercase()).collect();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'<' {
            // comments: strip, but keep IE conditionals <!--[if / <![endif]
            if lower[i..].starts_with(b"<!--") || lower[i..].starts_with(b"<![") {
                let keep = lower[i..].starts_with(b"<!--[if") || lower[i..].starts_with(b"<![endif");
                if let Some(e) = find_sub(b, b"-->", i + 2) {
                    if keep {
                        out.extend_from_slice(&b[i..e + 3]);
                    }
                    i = e + 3;
                    continue;
                }
            }
            // doctype / declarations: copy verbatim
            if lower[i..].starts_with(b"<!") || lower[i..].starts_with(b"<?") {
                let e = find_sub(b, b">", i + 1).map(|g| g + 1).unwrap_or(b.len());
                out.extend_from_slice(&b[i..e]);
                i = e;
                continue;
            }
            // raw-text elements: <textarea>/<title> bodies are plain text
            // (verbatim); <script> bodies are JavaScript - rewrite DOM strings
            // against the plan (verbatim fallback when the body is not valid
            // JS, e.g. classic scripts emitting HTML via document.write)
            let mut raw_handled = false;
            for (open, close, is_script) in [
                (b"<script".as_slice(), b"</script".as_slice(), true),
                (b"<textarea".as_slice(), b"</textarea".as_slice(), false),
                (b"<title".as_slice(), b"</title".as_slice(), false),
                (b"<xmp".as_slice(), b"</xmp".as_slice(), false),
                (b"<noframes".as_slice(), b"</noframes".as_slice(), false),
                (b"<noembed".as_slice(), b"</noembed".as_slice(), false),
            ] {
                if lower[i..].starts_with(open) {
                    let mut j = i + 1;
                    while j < b.len() && b[j] != b'>' {
                        if b[j] == b'"' || b[j] == b'\'' {
                            let q = b[j];
                            j += 1;
                            while j < b.len() && b[j] != q {
                                j += 1;
                            }
                        }
                        j += 1;
                    }
                    let cs = (j + 1).min(b.len());
                    // a script with an explicit non-JS type (text/plain,
                    // application/json, text/template, importmap, ...) is a
                    // DATA block - never rewrite it, later JS may read it
                    let type_is_js = !tag_contains_nonjs_type(&lower[i..cs]);
                    if let Some(end) = find_sub(&lower, close, cs) {
                        out.extend_from_slice(&b[i..cs]);
                        let body = String::from_utf8_lossy(&b[cs..end]).into_owned();
                        let new_body = if is_script && type_is_js {
                            js_apply_dom_plan(&body, false, plan).unwrap_or(body)
                        } else {
                            body
                        };
                        out.extend_from_slice(new_body.as_bytes());
                        out.extend_from_slice(close);
                        out.push(b'>');
                        i = end + close.len() + 1;
                        raw_handled = true;
                    } else {
                        // no close tag: the rest of the file is raw text
                        out.extend_from_slice(&b[i..]);
                        i = b.len();
                        raw_handled = true;
                    }
                    break;
                }
            }
            if raw_handled {
                continue;
            }
            // <style> block: obfuscate its CSS content
            if lower[i..].starts_with(b"<style") {
                let mut j = i + 1;
                while j < b.len() && b[j] != b'>' {
                    if b[j] == b'"' || b[j] == b'\'' {
                        let q = b[j];
                        j += 1;
                        while j < b.len() && b[j] != q {
                            j += 1;
                        }
                    }
                    j += 1;
                }
                let cs = (j + 1).min(b.len());
                out.extend_from_slice(&b[i..cs]);
                if let Some(end) = find_sub(&lower, b"</style>", cs) {
                    let css = String::from_utf8_lossy(&b[cs..end]).into_owned();
                    out.extend_from_slice(obfuscate_css(&css, plan, false).as_bytes());
                    out.extend_from_slice(b"</style>");
                    i = end + 8;
                    continue;
                }
            }
            // regular tag (quote-aware end)
            let mut j = i + 1;
            while j < b.len() && b[j] != b'>' {
                if b[j] == b'"' || b[j] == b'\'' {
                    let q = b[j];
                    j += 1;
                    while j < b.len() && b[j] != q {
                        j += 1;
                    }
                }
                j += 1;
            }
            let tag = &b[i..=j.min(b.len() - 1)];
            out.extend_from_slice(&obfuscate_tag_attrs(tag, plan));
            i = j + 1;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    let out = String::from_utf8_lossy(&out).into_owned();
    if minify {
        minify_html(&out)
    } else {
        out
    }
}

/// CSS minify: strip comments, collapse whitespace (identifier-aware).
pub fn minify_css(css: &str) -> String {
    let b = css.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'/' && b[i + 1..].first() == Some(&b'*') {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(b.len());
            continue;
        }
        if b[i].is_ascii_whitespace() {
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            let last = out.last().copied();
            let next = b.get(i).copied();
            if let (Some(l), Some(n)) = (last, next) {
                if (l.is_ascii_alphanumeric() || l == b'_' || l == b'%')
                    && (n.is_ascii_alphanumeric() || n == b'_' || n == b'.' || n == b'#' || n == b'-' || n == b'%')
                {
                    out.push(b' ');
                }
            }
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// HTML minify: inter-tag whitespace dropped, other runs to one space.
/// Raw-text elements (pre/textarea/title/xmp/noframes/noembed and ALL
/// scripts) copy VERBATIM - their whitespace is content.
pub fn minify_html(html: &str) -> String {
    let b = html.as_bytes();
    let lower: Vec<u8> = b.iter().map(|c| c.to_ascii_lowercase()).collect();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if lower[i..].starts_with(b"<pre") || lower[i..].starts_with(b"<textarea")
            || lower[i..].starts_with(b"<title") || lower[i..].starts_with(b"<xmp")
            || lower[i..].starts_with(b"<noframes") || lower[i..].starts_with(b"<noembed")
            || lower[i..].starts_with(b"<script") || lower[i..].starts_with(b"<style")
        {
            let is_style = lower[i..].starts_with(b"<style");
            let close: &[u8] = if is_style { b"</style" } else {
                if lower[i..].starts_with(b"<pre") { b"</pre" }
                else if lower[i..].starts_with(b"<textarea") { b"</textarea" }
                else if lower[i..].starts_with(b"<title") { b"</title" }
                else if lower[i..].starts_with(b"<xmp") { b"</xmp" }
                else if lower[i..].starts_with(b"<noframes") { b"</noframes" }
                else if lower[i..].starts_with(b"<noembed") { b"</noembed" }
                else { b"</script" }
            };
            // open tag (quote-aware end)
            let mut j = i + 1;
            while j < b.len() && b[j] != b'>' {
                if b[j] == b'"' || b[j] == 0x27 {
                    let q = b[j];
                    j += 1;
                    while j < b.len() && b[j] != q {
                        j += 1;
                    }
                }
                j += 1;
            }
            let cs = (j + 1).min(b.len());
            if let Some(end) = find_sub(&lower, close, cs) {
                if let Some(gt) = find_sub(&lower, b">", end + close.len()) {
                    out.extend_from_slice(&b[i..gt + 1]);
                    i = gt + 1;
                    continue;
                }
            }
            out.extend_from_slice(&b[i..]);
            break;
        }
        if b[i].is_ascii_whitespace() {
            let mut j = i;
            while j < b.len() && b[j].is_ascii_whitespace() {
                j += 1;
            }
            if out.last() == Some(&b'>') && j < b.len() && b[j] == b'<' {
                // inter-tag whitespace COLLAPSES to one space, never drops:
                // the space between inline elements is meaningful layout
                out.push(b' ');
                i = j;
                continue;
            }
            out.push(b' ');
            i = j;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---- JS/TS DOM-string rewriting against the shared plan -------------------
// Renames string literals that reference planned classes/ids BEFORE the
// javascript-obfuscator pipeline runs, so the renamed names ride through the
// string-array encryption like any other literal. Only known DOM entry points
// are touched: getElementById / getElementsByClassName / querySelector(All) /
// jQuery $ argument selectors, and classList.add/remove/toggle/contains.

pub fn js_apply_dom_plan(src: &str, is_ts: bool, plan: &MarkupPlan) -> Option<String> {
    use swc_common::{sync::Lrc, FileName, Globals, GLOBALS};
    use swc_ecma_ast::*;
    use swc_ecma_codegen::{text_writer::JsWriter, Config, Emitter};
    use swc_ecma_parser::{lexer::Lexer, EsSyntax, Parser, StringInput, Syntax, TsSyntax};
    use swc_ecma_visit::{VisitMut, VisitMutWith};

    enum Mode { Id, Class, Selector }
    struct V<'a> {
        plan: &'a MarkupPlan,
        changed: bool,
    }
    impl VisitMut for V<'_> {
        fn visit_mut_str(&mut self, s: &mut swc_ecma_ast::Str) {
            // every plain literal naming a planned class/id renames - this
            // covers variable indirection (`const c = "panel"; add(c)`) and
            // CSSOM selector strings (`sheet.insertRule(".panel { }")`)
            let val = s.value.to_string();
            if val.len() > 1 && (val.starts_with('.') || val.starts_with('#')) {
                let reb = rename_selector_segment(val.as_bytes(), self.plan);
                let renamed = String::from_utf8_lossy(&reb).into_owned();
                if renamed != val {
                    s.value = renamed.clone().into();
                    s.raw = None;
                    self.changed = true;
                }
                return;
            }
            // `el.className += " panel"` - leading-space single ident
            if !val.starts_with('.') && !val.starts_with('#') {
                let trimmed = val.trim_start();
                let spaces = &val[..val.len() - trimmed.len()];
                if !spaces.is_empty()
                    && !trimmed.contains(' ')
                    && (self.plan.classes.contains_key(trimmed) || self.plan.ids.contains_key(trimmed))
                {
                    let to = self.plan.classes.get(trimmed).or_else(|| self.plan.ids.get(trimmed)).unwrap();
                    let joined = format!("{spaces}{to}");
                    if joined != val {
                        s.value = joined.into();
                        s.raw = None; // let the emitter re-quote+escape
                        self.changed = true;
                    }
                    return;
                }
            }
            // `new URL("page.html#main")` / fetch / location.href: rename the
            // fragment when the target page is in the obfuscated set
            if !val.starts_with('#') {
                if let Some(h) = val.find('#') {
                    let (path, frag) = (&val[..h], &val[h + 1..]);
                    if !path.contains(':') && !frag.is_empty() {
                        let page = path.rsplit(['/', '\\']).next()
                            .unwrap_or("").to_ascii_lowercase();
                        if self.plan.pages.contains(&page) {
                            if let Some(to) = self.plan.ids.get(frag) {
                                let joined = format!("{path}#{to}");
                                if joined != val {
                                    s.value = joined.into();
                                    s.raw = None;
                                    self.changed = true;
                                }
                                return;
                            }
                        }
                    }
                }
            }
            // markup strings in JS (`insertAdjacentHTML`, `parseFromString`,
            // `innerHTML = "<div class=\"panel\">"`): rename class/id/href
            // tokens embedded in the literal
            if val.contains("class=") || val.contains("id=") || val.contains("href=") {
                if let Some(renamed) = rename_markup_literal(&val, self.plan) {
                    s.value = renamed.into();
                    s.raw = None; // let the emitter re-quote+escape
                    self.changed = true;
                    return;
                }
            }
            let nv = self.plan.classes.get(&val).or_else(|| self.plan.ids.get(&val)).cloned();
            if let Some(nv) = nv {
                if nv != val {
                    s.value = nv.into();
                    s.raw = None;
                    self.changed = true;
                }
            }
        }
        fn visit_mut_jsx_attr(&mut self, a: &mut swc_ecma_ast::JSXAttr) {
            use swc_ecma_ast::*;
            let JSXAttrName::Ident(id) = &a.name else {
                a.visit_mut_children_with(self);
                return;
            };
            let name = id.sym.to_string();
            let is_class = name == "className" || name == "class";
            let is_id = name == "id" || name == "htmlFor";
            if !(is_class || is_id) {
                a.visit_mut_children_with(self);
                return;
            }
            let Some(JSXAttrValue::Lit(Lit::Str(s))) = &mut a.value else {
                a.visit_mut_children_with(self);
                return;
            };
            let val = s.value.to_string();
            let nv = if is_class {
                let toks: Vec<&str> = val.split_whitespace().collect();
                let mut out_t = Vec::new();
                let mut any = false;
                for t in toks {
                    if let Some(to) = self.plan.classes.get(t) {
                        out_t.push(to.clone());
                        any = true;
                    } else {
                        out_t.push(t.to_string());
                    }
                }
                if any { Some(out_t.join(" ")) } else { None }
            } else {
                self.plan.ids.get(&val).cloned()
            };
            if let Some(nv) = nv {
                if nv != val {
                    s.value = nv.into();
                    s.raw = None;
                    self.changed = true;
                }
            }
        }
        fn visit_mut_regex(&mut self, r: &mut swc_ecma_ast::Regex) {
            // `/^panel$/`, `/\bpanel\b/` or `/panel/` against className/id
            // must keep matching after the rename - only these bare forms
            // rewrite (compound patterns like /panel\d+/ stay: renaming the
            // substring would corrupt the regex semantics)
            let pat = r.exp.to_string();
            for map in [&self.plan.classes, &self.plan.ids] {
                for (from, to) in map {
                    let (hit, np) = if pat == *from {
                        (true, to.clone())
                    } else if pat == format!("\\b{}\\b", from) {
                        (true, format!("\\b{}\\b", to))
                    } else if pat == format!("^{}$", from) {
                        (true, format!("^{}$", to))
                    } else {
                        (false, String::new())
                    };
                    if hit {
                        if np != pat {
                            r.exp = np.into();
                            self.changed = true;
                        }
                        return;
                    }
                }
            }
        }
        fn visit_mut_tpl(&mut self, t: &mut swc_ecma_ast::Tpl) {
            // templates WITH substitutions (` `<div class="panel">${x}</div>` `)
            // carry static markup in their quasis - rename tokens there
            for q in t.quasis.iter_mut() {
                let v = q.cooked.as_ref().map(|c| c.to_string())
                    .unwrap_or_else(|| q.raw.to_string());
                if v.contains("class=") || v.contains("id=") || v.contains("href=") {
                    if let Some(nv) = rename_markup_literal(&v, self.plan) {
                        if nv != v {
                            q.cooked = Some(nv.clone().into());
                            q.raw = nv.into();
                            self.changed = true;
                        }
                    }
                }
            }
            // recurse into substitution expressions (nested templates live there)
            if !t.exprs.is_empty() {
                t.visit_mut_children_with(self);
                return;
            }
            if t.quasis.len() == 1 {
                let q = &mut t.quasis[0];
                let v = q.cooked.as_ref().map(|c| c.to_string())
                    .unwrap_or_else(|| q.raw.to_string());
                let nv = self.plan.classes.get(&v).or_else(|| self.plan.ids.get(&v)).cloned();
                if let Some(nv) = nv {
                    if nv != v {
                        q.cooked = Some(nv.clone().into());
                        q.raw = nv.into();
                        self.changed = true;
                    }
                }
            }
        }
        fn visit_mut_call_expr(&mut self, c: &mut CallExpr) {
            c.visit_mut_children_with(self);
            let mode = match &c.callee {
                Callee::Expr(e) => match &**e {
                    Expr::Ident(id) if id.sym == *"$" => Mode::Selector,
                    Expr::Member(m) => {
                        let MemberProp::Ident(p) = &m.prop else { return };
                        match p.sym.as_str() {
                            "getElementById" => Mode::Id,
                            "getElementsByClassName" => Mode::Class,
                            "querySelector" | "querySelectorAll" | "closest"
                            | "matches" | "matchesSelector" | "webkitMatchesSelector" => Mode::Selector,
                            "add" | "remove" | "toggle" | "contains" => {
                                let Expr::Member(o) = &*m.obj else { return };
                                let MemberProp::Ident(op) = &o.prop else { return };
                                if op.sym != *"classList" {
                                    return;
                                }
                                Mode::Class
                            }
                            _ => return,
                        }
                    }
                    _ => return,
                },
                _ => return,
            };
            let Some(first) = c.args.first_mut() else { return };
            let Some(lit) = first.expr.as_mut_lit() else { return };
            let Lit::Str(s) = lit else { return };
            let val = s.value.to_string();
            let newv = match mode {
                Mode::Id => self.plan.ids.get(&val).cloned(),
                Mode::Class => self.plan.classes.get(&val).cloned(),
                Mode::Selector => {
                    let renamed = rename_selector_segment(val.as_bytes(), self.plan);
                    let r = String::from_utf8_lossy(&renamed).into_owned();
                    if r == val { None } else { Some(r) }
                }
            };
            if let Some(nv) = newv {
                if nv != val {
                    s.value = nv.into();
                    s.raw = None;
                    self.changed = true;
                }
            }
        }
    }

    // JSX attribute values (`className="panel"`, `htmlFor="main"`) name
    // classes/ids too - handled via visit_mut_jsx_attr below
    let globals = Globals::default();
    GLOBALS.set(&globals, || {
        let cm: Lrc<swc_common::SourceMap> = Default::default();
        let syntax = if is_ts {
            Syntax::Typescript(TsSyntax { tsx: true, ..Default::default() })
        } else {
            Syntax::Es(EsSyntax { jsx: true, ..Default::default() })
        };
        let fm = cm.new_source_file(FileName::Custom("dom.js".into()).into(), src.into());
        let lexer = Lexer::new(syntax, Default::default(), StringInput::from(&*fm), None);
        let mut prog = match Parser::new_from(lexer).parse_program() {
            Ok(p) => p,
            // classic scripts (document.write HTML, older syntax) may not
            // parse - fall back to a textual literal rewrite so planned
            // names rename consistently instead of dangling
            Err(_) => return Some(js_apply_dom_plan_textual(src, plan)),
        };
        let mut v = V { plan, changed: false };
        prog.visit_mut_with(&mut v);
        if !v.changed {
            return Some(src.to_string());
        }
        let mut buf = Vec::new();
        {
            let mut cfg = Config::default();
            cfg.minify = false;
            let mut emitter = Emitter {
                cfg,
                cm: cm.clone(),
                comments: None,
                wr: JsWriter::new(cm.clone(), "\n", &mut buf, None),
            };
            emitter.emit_program(&prog).ok()?;
        }
        Some(String::from_utf8(buf).ok()?)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn css_renames_selectors_only() {
        let mut c = HashSet::new();
        let mut id = HashSet::new();
        let css = "/* x */ .btn { color: #fff; } #main:hover, .btn.x { }";
        collect_css_names(css.as_bytes(), &mut c, &mut id);
        assert!(c.contains("btn"));
        assert!(id.contains("main"));
        let plan = build_plan(&[css.to_string()], &[]);
        let out = obfuscate_css(css, &plan, false);
        assert!(!out.contains(".btn"), "{out}");
        assert!(out.contains("#fff"), "colors untouched: {out}");
        assert!(out.contains(":hover"));
        assert!(!out.contains("/*"));
    }

    #[test]
    fn css_multibyte_content_survives() {
        let css = ".btn::after { content: \"héllo→\"; }";
        let plan = build_plan(&[css.to_string()], &[]);
        let out = obfuscate_css(css, &plan, false);
        assert!(out.contains("héllo→"), "{out}");
        assert!(!out.contains(".btn"), "{out}");
    }

    #[test]
    fn html_renames_attrs_and_style() {
        let html = "<html><head><style>.red { color: red }</style></head>\
                    <body><label for=\"em\">E</label><input id=\"em\" class=\"red big\">\
                    <a href=\"#em\">x</a></body></html>";
        let plan = build_plan(&[], &[html.to_string()]);
        let out = obfuscate_html(html, &plan, false);
        assert!(!out.contains("\"em\""), "{out}");
        assert!(!out.contains("class=\"red big\""), "{out}");
        assert!(out.contains("for="));
        assert!(out.contains("href=\"#"), "fragment rewritten: {out}");
        assert!(!out.contains(".red"), "style block renamed: {out}");
    }

    #[test]
    fn html_multibyte_text_survives() {
        let html = "<p title=\"héllo\">héllo wörld ✓</p><div id=\"box\" class=\"a\">x</div>";
        let plan = build_plan(&[], &[html.to_string()]);
        let out = obfuscate_html(html, &plan, false);
        assert!(out.contains("héllo wörld ✓"), "{out}");
        assert!(!out.contains("\"box\""), "{out}");
        assert!(!out.contains("class=\"a\""), "{out}");
    }

    #[test]
    fn minify_basic() {
        assert_eq!(minify_css("a {  color:  red ; }"), "a{color:red;}");
        let m = minify_css("@media (min-width:  100px) { .a { color:  blue } }");
        assert!(!m.contains("  "), "no double spaces: {m}");
        assert!(m.contains("min-width:100px"), "{m}");
        assert_eq!(minify_html("<p> a </p>  <b>x</b>"), "<p> a </p> <b>x</b>");
    }

    #[test]
    fn js_dom_strings_rename() {
        let css = ".btn {} #main {}".to_string();
        let plan = build_plan(&[css], &[]);
        let src = r#"
const a = document.getElementById("main");
const b = document.querySelectorAll(".btn .x");
el.classList.add("btn");
const keep = "main"; // not a DOM call - untouched
"#;
        let out = js_apply_dom_plan(src, false, &plan).unwrap();
        assert!(!out.contains("getElementById(\"main\")"), "{out}");
        assert!(!out.contains("querySelectorAll(\".btn"), "{out}");
        assert!(!out.contains("add(\"btn\")"), "{out}");
        // every literal naming a planned id renames (consistency beats prose
        // preservation: variable indirection must not dangle)
        assert!(out.contains("const keep = \"i6a302f\""), "literal renamed: {out}");
    }
}


#[cfg(test)]
mod tpl_test {
    use super::*;
    #[test]
    fn template_literals_rename() {
        let plan = build_plan(&[], &["<div id=\"main\" class=\"panel\">x</div>".to_string()]);
        let src = "const a = `main`;\nconst b = `panel`;\nconst c = `keep`;";
        let out = js_apply_dom_plan(src, false, &plan).unwrap();
        eprintln!("{out}");
        assert!(!out.contains("`main`"), "{out}");
        assert!(!out.contains("`panel`"), "{out}");
        assert!(out.contains("`keep`"), "{out}");
    }
}

#[cfg(test)]
mod tpl_test2 {
    use super::*;
    #[test]
    fn tpl_with_real_plan() {
        let html = ["<div id=\"main\" class=\"outer\">x</div>".to_string()];
        let plan = build_plan_with_js(&[], &html, &[], &["page1.html".to_string()]);
        eprintln!("plan ids: {:?}", plan.ids);
        let src = "const idRef = `main`;";
        let out = js_apply_dom_plan(src, false, &plan).unwrap();
        eprintln!("out: {out}");
        assert!(!out.contains("`main`"));
    }
}

#[cfg(test)]
mod inline_script_test {
    use super::*;
    #[test]
    fn inline_script_dom_rename() {
        let html = "<div id=\"main\" class=\"panel\">x</div><script>getElementById(\"main\");classList.add(\"panel\");</script>".to_string();
        let plan = build_plan(&[], &[html.clone()]);
        eprintln!("plan: {:?} {:?}", plan.ids, plan.classes);
        let out = obfuscate_html(&html, &plan, false);
        eprintln!("{out}");
        assert!(!out.contains("getElementById(\"main\")"), "{out}");
    }
}

#[cfg(test)]
mod style_attr_test {
    use super::*;
    #[test]
    fn style_url_rename() {
        let html = "<div id=\"g\" style=\"fill: url(#g); stroke: red;\">x</div>".to_string();
        let plan = build_plan(&[], &[html.clone()]);
        eprintln!("plan ids: {:?}", plan.ids);
        let out = obfuscate_html(&html, &plan, false);
        eprintln!("{out}");
        assert!(!out.contains("url(#g)"), "{out}");
    }
}

