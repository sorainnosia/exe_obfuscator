//! JS minification and bundling — terser-compatible logic via swc_ecma_minifier
//! (the Rust implementation of the widely used `terser` npm package's engine,
//! https://terser.org — swc's minifier is built to terser's option semantics).
//!
//! * Single file + `-c`  -> minified (compress + mangle, terser defaults).
//! * Multiple files + `-c` -> bundled: all inputs concatenated in order into
//!   one program, then minified once; top-level mangling is enabled because a
//!   bundle is a closed whole program (terser `--mangle toplevel`).
//! * TypeScript inputs are stripped to JS before merging.

use anyhow::{Context, Result};
use swc_common::{sync::Lrc, FileName, Globals, Mark, SourceMap, DUMMY_SP, GLOBALS};
use swc_ecma_ast::*;
use swc_ecma_codegen::{text_writer::JsWriter, Config, Emitter};
use swc_ecma_minifier::{
    optimize,
    option::{CompressOptions, ExtraOptions, MangleOptions, MinifyOptions},
};
use swc_ecma_parser::{lexer::Lexer, EsSyntax, Parser, StringInput, Syntax, TsSyntax};
use swc_ecma_transforms_base::resolver;
use swc_ecma_transforms_typescript::strip;
use swc_ecma_visit::{VisitMut, VisitMutWith};
use swc_common::SyntaxContext;
use std::collections::{HashMap, HashSet};

pub struct MinifyFile {
    pub name: String,
    pub source: String,
    pub is_ts: bool,
}

pub fn minify_files(files: &[MinifyFile], bundle: bool) -> Result<String> {
    // SWC hygiene machinery, same as the obfuscator path.
    let globals = Globals::default();
    GLOBALS.set(&globals, || minify_inner(files, bundle))
}


fn local_ident(name: &str) -> Ident {
    Ident {
        span: DUMMY_SP,
        ctxt: SyntaxContext::empty(),
        sym: name.into(),
        optional: false,
    }
}

/// `var <name> = <expr>;`
fn var_decl(name: &str, value: Expr) -> Stmt {
    Stmt::Decl(Decl::Var(Box::new(VarDecl {
        span: DUMMY_SP,
        kind: VarDeclKind::Var,
        decls: vec![VarDeclarator {
            span: DUMMY_SP,
            name: Pat::Ident(BindingIdent {
                id: local_ident(name),
                type_ann: None,
            }),
            init: Some(Box::new(value)),
            definite: false,
        }],
        ..Default::default()
    })))
}

fn parse_one(cm: &Lrc<SourceMap>, name: &str, source: &str, is_ts: bool) -> Result<Program> {
    let syntax = if is_ts {
        Syntax::Typescript(TsSyntax {
            tsx: name.ends_with(".tsx"),
            ..Default::default()
        })
    } else {
        Syntax::Es(EsSyntax {
            jsx: name.ends_with(".jsx"),
            ..Default::default()
        })
    };
    let fm = cm.new_source_file(FileName::Custom(name.to_string()).into(), source.into());
    let lexer = Lexer::new(syntax, Default::default(), StringInput::from(&*fm), None);
    Parser::new_from(lexer)
        .parse_program()
        .map_err(|e| anyhow::anyhow!("parse {}: {:?}", name, e))
}

/// Rewrite intra-bundle ESM links: imports from sibling files in the bundle
/// set are resolved by name (the imported binding IS the sibling's top-level
/// declaration once everything merges into one program), export markers are
/// dropped so the output is a self-contained script. External imports are
/// kept (output stays ESM). Context-keyed renaming keeps shadowed locals safe.
fn file_stem_of(src_val: &str) -> &str {
    src_val
        .trim_start_matches("./")
        .trim_start_matches("../")
        .rsplit('/')
        .next()
        .unwrap_or("")
        .rsplit_once('.')
        .map(|(x, _)| x)
        .unwrap_or(src_val)
}

fn link_module(
    p: &mut Program,
    bundle_stems: &HashSet<String>,
    own_stem: &str,
    default_exports: &HashSet<String>,
) -> Result<()> {
    // default_exports is pre-populated by a source scan in minify_inner; the
    // export-side conversions below are still needed to EMIT the aliases.
    let body = match p {
        Program::Module(m) => &mut m.body,
        Program::Script(_) => return Ok(()),
    };
    let mut renames: HashMap<(SyntaxContext, String), String> = HashMap::new();
    let mut out: Vec<ModuleItem> = Vec::with_capacity(body.len());
    for item in body.drain(..) {
        match item {
            ModuleItem::ModuleDecl(ModuleDecl::Import(imp)) => {
                let stem = file_stem_of(&imp.src.value);
                if bundle_stems.contains(stem) {
                    for spec in &imp.specifiers {
                        match spec {
                            ImportSpecifier::Named(n) => {
                                if let Some(ModuleExportName::Ident(imported)) = &n.imported {
                                    let from = n.local.sym.to_string();
                                    let to = imported.sym.to_string();
                                    if from != to {
                                        renames.insert(
                                            (n.local.ctxt, from),
                                            to,
                                        );
                                    }
                                }
                            }
                            ImportSpecifier::Default(d) => {
                                if !default_exports.contains(stem) {
                                    anyhow::bail!(
                                        "JS bundle: '{}' has no default export (imported by this bundle)",
                                        imp.src.value
                                    );
                                }
                                renames.insert(
                                    (d.local.ctxt, d.local.sym.to_string()),
                                    format!("__default_{stem}"),
                                );
                            }
                            ImportSpecifier::Namespace(_) => {
                                anyhow::bail!(
                                    "JS bundle: namespace imports are not supported ('{}')",
                                    imp.src.value
                                );
                            }
                        }
                    }
                    continue; // drop the import
                }
                out.push(ModuleItem::ModuleDecl(ModuleDecl::Import(imp)));
            }
            ModuleItem::ModuleDecl(ModuleDecl::ExportDecl(ed)) => {
                // `export function f` -> `function f`
                out.push(ModuleItem::Stmt(Stmt::Decl(ed.decl)));
            }
            ModuleItem::ModuleDecl(ModuleDecl::ExportNamed(en)) => {
                if en.src.is_some() {
                    let stem = file_stem_of(&en.src.as_ref().unwrap().value);
                    if !bundle_stems.contains(stem) {
                        out.push(ModuleItem::ModuleDecl(ModuleDecl::ExportNamed(en)));
                    }
                    // re-export of a bundled file: its decls are already top-level
                } else {
                    // bare `export { a, b as default }` — drop, but alias any
                    // `as default` specifier to this file's default name
                    let aliases: Vec<(String, String)> = en
                        .specifiers
                        .iter()
                        .filter_map(|sp| match sp {
                            ExportSpecifier::Named(n) => {
                                let exported_default = matches!(
                                    &n.exported,
                                    Some(ModuleExportName::Ident(e)) if e.sym == *"default"
                                );
                                let orig_sym = match &n.orig {
                                    ModuleExportName::Ident(i) => i.sym.to_string(),
                                    ModuleExportName::Str(s) => s.value.to_string(),
                                };
                                if exported_default {
                                    Some((orig_sym, format!("__default_{own_stem}")))
                                } else {
                                    None
                                }
                            }
                            _ => None,
                        })
                        .collect();
                    if !aliases.is_empty() {
                            for (orig, target) in aliases {
                            out.push(ModuleItem::Stmt(var_decl(&target, Expr::Ident(local_ident(&orig)))));
                        }
                    }
                }
            }
            ModuleItem::ModuleDecl(ModuleDecl::ExportDefaultExpr(ed)) => {
                // `export default <expr>` -> `var __default_<stem> = <expr>`
                out.push(ModuleItem::Stmt(var_decl(&format!("__default_{own_stem}"), *ed.expr)));
            }
            ModuleItem::ModuleDecl(ModuleDecl::ExportDefaultDecl(ed)) => match ed.decl {
                DefaultDecl::Fn(mut f) => {
                    // f is a FnExpr; keep it as a declaration under its (real
                    // or generated) name, then alias the default name to it
                    let name = f
                        .ident
                        .as_ref()
                        .map(|i| i.sym.to_string())
                        .unwrap_or_else(|| format!("__defaultfn_{own_stem}"));
                    if f.ident.is_none() {
                        f.ident = Some(local_ident(&name));
                    }
                    out.push(ModuleItem::Stmt(Stmt::Decl(Decl::Fn(FnDecl {
                        ident: f.ident.clone().unwrap(),
                        declare: false,
                        function: f.function,
                    }))));
                    out.push(ModuleItem::Stmt(var_decl(&format!("__default_{own_stem}"), Expr::Ident(local_ident(&name)))));
                }
                DefaultDecl::Class(mut c) => {
                    let name = c
                        .ident
                        .as_ref()
                        .map(|i| i.sym.to_string())
                        .unwrap_or_else(|| format!("__defaultcls_{own_stem}"));
                    if c.ident.is_none() {
                        c.ident = Some(local_ident(&name));
                    }
                    // ClassExpr and Class share their fields; rewrap
                    let ce_ident = c.ident.clone().unwrap();
                    let ClassExpr { class, .. } = c;
                    out.push(ModuleItem::Stmt(Stmt::Decl(Decl::Class(ClassDecl {
                        ident: ce_ident,
                        declare: false,
                        class,
                    }))));
                    out.push(ModuleItem::Stmt(var_decl(&format!("__default_{own_stem}"), Expr::Ident(local_ident(&name)))));
                }
                DefaultDecl::TsInterfaceDecl(_) => {
                    // type-only, erased at runtime (variant name differs by
                    // ast feature; unreachable for JS inputs anyway)
                }
            },
            ModuleItem::ModuleDecl(ModuleDecl::ExportAll(ea)) => {
                let stem = ea.src.value.trim_start_matches("./").trim_start_matches("../")
                    .rsplit('/').next().unwrap_or("")
                    .rsplit_once('.').map(|(x, _)| x).unwrap_or(ea.src.value.as_str());
                if !bundle_stems.contains(stem) {
                    out.push(ModuleItem::ModuleDecl(ModuleDecl::ExportAll(ea)));
                }
            }
            other => out.push(other),
        }
    }
    *body = out;

    if !renames.is_empty() {
        struct R {
            map: HashMap<(SyntaxContext, String), String>,
        }
        impl VisitMut for R {
            fn visit_mut_ident(&mut self, id: &mut Ident) {
                let key = (id.ctxt, id.sym.to_string());
                if let Some(to) = self.map.get(&key) {
                    id.sym = to.clone().into();
                }
            }
        }
        let mut r = R { map: renames };
        p.visit_mut_with(&mut r);
    }
    Ok(())
}

/// Reset every syntax context so the merged program re-resolves from
/// scratch: the resolver skips idents that already carry a context, and
/// per-file marks would otherwise keep cross-file references detached from
/// the declarations they actually bind to.
struct ClearCtxt;

impl VisitMut for ClearCtxt {
    fn visit_mut_ident(&mut self, id: &mut Ident) {
        id.ctxt = SyntaxContext::empty();
    }
    fn visit_mut_var_decl(&mut self, v: &mut VarDecl) {
        v.visit_mut_children_with(self);
        v.ctxt = SyntaxContext::empty();
    }
    fn visit_mut_call_expr(&mut self, c: &mut CallExpr) {
        c.visit_mut_children_with(self);
        c.ctxt = SyntaxContext::empty();
    }
    fn visit_mut_block_stmt(&mut self, b: &mut BlockStmt) {
        b.visit_mut_children_with(self);
        b.ctxt = SyntaxContext::empty();
    }
}

/// swc_ecma_minifier 7.5.0 can drop required parentheses: assignments as
/// binop operands (`if ("x" == a = b)`), IIFE parens at statement start
/// (`function(){}()`), bare function/class expressions as callees or member
/// objects, etc. Wrap every expression in a position where its node type is
/// only legal parenthesized. Purely a correctness pass; parens are
/// semantically transparent.
struct ParenFix;

impl ParenFix {
    fn is_value_expr(e: &Expr) -> bool {
        matches!(e, Expr::Assign(_) | Expr::Seq(_) | Expr::Yield(_))
    }
    fn is_primary_expr(e: &Expr) -> bool {
        // only legal as a parenthesized expression statement / operand
        matches!(
            e,
            Expr::Fn(_) | Expr::Class(_) | Expr::Object(_) | Expr::Arrow(_)
        )
    }
    fn wrap_if(slot: &mut Expr, pred: fn(&Expr) -> bool) {
        if pred(slot) {
            let inner = std::mem::replace(slot, Expr::Invalid(Invalid { span: DUMMY_SP }));
            *slot = Expr::Paren(ParenExpr {
                span: DUMMY_SP,
                expr: Box::new(inner),
            });
        }
    }
    fn wrap_value(slot: &mut Expr) {
        Self::wrap_if(slot, Self::is_value_expr);
    }
    fn wrap_any(slot: &mut Expr) {
        Self::wrap_if(slot, |e| Self::is_value_expr(e) || Self::is_primary_expr(e));
    }
}

impl VisitMut for ParenFix {
    fn visit_mut_expr_stmt(&mut self, st: &mut ExprStmt) {
        // `(function(){})()` must keep its parens at statement start
        st.visit_mut_children_with(self);
        Self::wrap_any(&mut st.expr);
    }

    fn visit_mut_expr(&mut self, e: &mut Expr) {
        e.visit_mut_children_with(self);
        match e {
            Expr::Bin(b) => {
                Self::wrap_value(&mut b.left);
                Self::wrap_value(&mut b.right);
            }
            Expr::Unary(u) => Self::wrap_any(&mut u.arg),
            Expr::Member(m) => Self::wrap_any(&mut m.obj),
            Expr::OptChain(oc) => {
                if let OptChainBase::Member(m) = &mut *oc.base {
                    Self::wrap_any(&mut m.obj);
                }
            }
            Expr::Call(c) => {
                if let Callee::Expr(ce) = &mut c.callee {
                    Self::wrap_any(ce);
                }
            }
            Expr::New(n) => Self::wrap_value(&mut n.callee),
            Expr::TaggedTpl(t) => Self::wrap_any(&mut t.tag),
            _ => {}
        }
    }

    fn visit_mut_class(&mut self, c: &mut Class) {
        c.visit_mut_children_with(self);
        if let Some(sc) = &mut c.super_class {
            // `class A extends (a = b) {}` / bare fn exprs need parens
            Self::wrap_any(&mut **sc);
        }
    }
}

fn minify_inner(files: &[MinifyFile], bundle: bool) -> Result<String> {
    assert!(!files.is_empty(), "minify_files needs at least one file");
    let cm: Lrc<SourceMap> = Default::default();

    // JSX-bearing inputs (.tsx/.jsx) keep JSX in the output - the verify
    // step and the caller's output extension must account for it
    let has_jsx = files.iter().any(|f| {
        f.name.ends_with(".tsx") || f.name.ends_with(".jsx")
    });

    // 1) parse (+ TS strip) every input, then link intra-bundle imports
    let bundle_stems: HashSet<String> = if bundle {
        files
            .iter()
            .map(|f| {
                f.name
                    .rsplit_once('.')
                    .map(|(s, _)| s.to_string())
                    .unwrap_or_else(|| f.name.clone())
            })
            .collect()
    } else {
        HashSet::new()
    };
    let mut programs = Vec::with_capacity(files.len());
    let mut default_exports: HashSet<String> = HashSet::new();
    let own_stems: Vec<String> = files
        .iter()
        .map(|f| {
            f.name
                .rsplit_once('.')
                .map(|(s, _)| s.to_string())
                .unwrap_or_else(|| f.name.clone())
        })
        .collect();
    // Pre-scan: which files have a default export? Consumers validate against
    // this set, so it must be complete before any import is linked. Textual
    // scan for `export default` (it only occurs as a module statement).
    if bundle {
        for (idx, f) in files.iter().enumerate() {
            if f.source.contains("export default") {
                default_exports.insert(own_stems[idx].clone());
            }
        }
    }
    for (idx, f) in files.iter().enumerate() {
        let mut p = parse_one(&cm, &f.name, &f.source, f.is_ts)?;
        let unresolved_mark = Mark::new();
        let top_level_mark = Mark::new();
        p = p.apply(&mut resolver(unresolved_mark, top_level_mark, f.is_ts));
        if f.is_ts {
            p = p.apply(&mut strip(unresolved_mark, top_level_mark));
        }
        if bundle {
            // pass 1: expose this file's own default export (consumers need
            // to know it exists); pass 2 happens after all files are scanned
            link_module(&mut p, &bundle_stems, &own_stems[idx], &mut default_exports)?;
        }
        programs.push(p);
    }

    // 1b) Plain-script bundles: a top-level name declared by MORE THAN ONE
    //    file would collide in the merged program (each file was resolved
    //    against itself, so the resolver never saw the other declaration).
    //    Rename such names per file (ctxt-keyed, like link_module) so every
    //    file keeps its own binding. Names declared once stay untouched, so
    //    intentional cross-file references through them keep working.
    if bundle && programs.len() > 1 {
        fn top_names(s: &Script) -> Vec<(String, SyntaxContext)> {
            let mut out = Vec::new();
            for st in &s.body {
                match st {
                    Stmt::Decl(Decl::Var(v)) => {
                        for d in &v.decls {
                            if let Pat::Ident(bi) = &d.name {
                                out.push((bi.id.sym.to_string(), bi.id.ctxt));
                            }
                        }
                    }
                    Stmt::Decl(Decl::Fn(f)) => out.push((f.ident.sym.to_string(), f.ident.ctxt)),
                    Stmt::Decl(Decl::Class(c)) => out.push((c.ident.sym.to_string(), c.ident.ctxt)),
                    _ => {}
                }
            }
            out
        }
        let mut counts: HashMap<String, usize> = HashMap::new();
        for p in &programs {
            if let Program::Script(s) = p {
                for (n, _) in top_names(s) {
                    *counts.entry(n).or_default() += 1;
                }
            }
        }
        let mut fidx = 0usize;
        for p in &mut programs {
            if let Program::Script(s) = p {
                let renames: HashMap<(SyntaxContext, String), String> = top_names(s)
                    .into_iter()
                    .filter(|(n, _)| counts.get(n).copied().unwrap_or(0) > 1)
                    .map(|(n, c)| ((c, n.clone()), format!("{n}${fidx}")))
                    .collect();
                if !renames.is_empty() {
                    struct CRen {
                        map: HashMap<(SyntaxContext, String), String>,
                    }
                    impl VisitMut for CRen {
                        fn visit_mut_ident(&mut self, id: &mut Ident) {
                            let key = (id.ctxt, id.sym.to_string());
                            if let Some(to) = self.map.get(&key) {
                                id.sym = to.clone().into();
                            }
                        }
                    }
                    let mut r = CRen { map: renames };
                    s.visit_mut_with(&mut r);
                }
                fidx += 1;
            }
        }
    }

    // 2) merge into one program, in input order. A single file keeps its own
    //    shape; a bundle becomes a Module if ANY input used module syntax
    //    (import/export cannot live in a Script), else a Script.
    let mut program = if programs.len() == 1 {
        programs.pop().unwrap()
    } else {
        let any_module = programs.iter().any(|p| match p {
            Program::Module(m) => m
                .body
                .iter()
                .any(|i| matches!(i, ModuleItem::ModuleDecl(_))),
            Program::Script(_) => false,
        });
        if any_module {
            let mut body: Vec<ModuleItem> = Vec::new();
            for p in programs {
                match p {
                    Program::Module(m) => body.extend(m.body),
                    Program::Script(s) => {
                        body.extend(s.body.into_iter().map(ModuleItem::Stmt))
                    }
                }
            }
            Program::Module(Module {
                span: DUMMY_SP,
                body,
                shebang: None,
                ..Default::default()
            })
        } else {
            let mut body: Vec<Stmt> = Vec::new();
            for p in programs {
                match p {
                    Program::Script(s) => body.extend(s.body),
                    Program::Module(m) => body.extend(
                        m.body
                            .into_iter()
                            .filter_map(|i| match i {
                                ModuleItem::Stmt(s) => Some(s),
                                ModuleItem::ModuleDecl(_) => None,
                            }),
                    ),
                }
            }
            Program::Script(Script {
                span: DUMMY_SP,
                body,
                shebang: None,
                ..Default::default()
            })
        }
    };

    // 3) resolve the merged program from scratch and minify (terser defaults)
    program.visit_mut_with(&mut ClearCtxt);
    let unresolved_mark = Mark::new();
    let top_level_mark = Mark::new();
    program = program.apply(&mut resolver(unresolved_mark, top_level_mark, false));

    // 4) minify + emit, with self-verification: the output must re-parse.
    //    If a minifier bug produces invalid JS, fall back to safer option
    //    rungs (mangle-only, then no-op) so the tool NEVER emits broken code.
    let attempts = [
        ("compress+mangle", Some(CompressOptions::default()), true),
        ("mangle-only", None, true),
        ("no-op", None, false),
    ];
    let mut last_err = String::new();
    for (label, compress, mangle) in attempts {
        let mut attempt = program.clone();
        if compress.is_some() || mangle {
            let mangle_opts = MangleOptions {
                props: None,
                // A bundle is a closed whole program: top-level names are
                // internal, so mangle them (terser `mangle.toplevel`).
                // Single files keep terser's default (top-level preserved).
                top_level: if bundle { Some(true) } else { None },
                keep_class_names: false,
                keep_fn_names: false,
                keep_private_props: false,
                ie8: false,
                #[allow(deprecated)]
                safari10: false,
                reserved: Vec::new(),
                eval: false,
            };
            attempt = optimize(
                attempt,
                cm.clone(),
                None,
                None,
                &MinifyOptions {
                    rename: true,
                    compress,
                    mangle: mangle.then_some(mangle_opts),
                    wrap: false,
                    enclose: false,
                },
                &ExtraOptions {
                    unresolved_mark,
                    top_level_mark,
                    mangle_name_cache: None,
                },
            );
            attempt.visit_mut_with(&mut ParenFix);
        }
        match emit_and_verify(&attempt, &cm, label, has_jsx) {
            Ok(out) => return Ok(out),
            Err(e) => last_err = e.to_string(),
        }
    }
    anyhow::bail!("minify could not produce valid JS: {}", last_err)
}

/// Codegen (always compact) followed by a re-parse of the result — the
/// guarantee that we never hand back syntax-broken JavaScript.
fn emit_and_verify(program: &Program, cm: &Lrc<SourceMap>, label: &str, jsx: bool) -> Result<String> {
    let mut buf = Vec::new();
    {
        let mut cfg = Config::default();
        cfg.minify = true;
        let writer = JsWriter::new(cm.clone(), "\n", &mut buf, None);
        let mut emitter = Emitter {
            cfg,
            cm: cm.clone(),
            comments: None,
            wr: writer,
        };
        emitter
            .emit_program(program)
            .map_err(|e| anyhow::anyhow!("codegen: {}", e))?;
    }
    let out = String::from_utf8(buf).context("codegen utf8")?;
    let probe_cm: Lrc<SourceMap> = Default::default();
    // JSX-bearing inputs keep JSX syntax in the output - verify accordingly
    if let Err(e) = parse_one(&probe_cm, if jsx { "verify.tsx" } else { "verify.js" }, &out, jsx) {
        anyhow::bail!("{} rung produced invalid JS: {}", label, e);
    }
    Ok(out)
}
