// Dump operators around a module byte offset inside a function body.
// usage: wasm_offdump <file.wasm> <func_index> <module_offset_hex>
fn main() -> anyhow::Result<()> {
    let a: Vec<String> = std::env::args().collect();
    let bytes = std::fs::read(&a[1])?;
    let want_func: u32 = a[2].parse()?;
    let want_off = usize::from_str_radix(a[3].trim_start_matches("0x"), 16)?;
    let mut n_imports = 0u32;
    let mut cur = 0u32;
    for payload in wasmparser::Parser::new(0).parse_all(&bytes) {
        let payload = payload?;
        match payload {
            wasmparser::Payload::ImportSection(r) => {
                for i in r {
                    if matches!(i?.ty, wasmparser::TypeRef::Func(_)) { n_imports += 1; }
                }
            }
            wasmparser::Payload::CodeSectionEntry(body) => {
                let fidx = n_imports + cur;
                cur += 1;
                if fidx != want_func { continue }
                let base = body.range().start;
                println!("func {} body at {:#x}, target {:#x} (body+{:#x})",
                         fidx, base, want_off, want_off.saturating_sub(base));
                let ops: Vec<_> = body.get_operators_reader()?.into_iter_with_offsets().collect::<Result<_, _>>()?;
                let pos_of = |i: usize| ops[i].1; // offsets are absolute module offsets
                let hit = ops.iter().position(|(_, o)| *o >= want_off).unwrap_or(ops.len().saturating_sub(1));
                let lo = hit.saturating_sub(10);
                for i in lo..(hit + 3).min(ops.len()) {
                    let d = format!("{:?}", ops[i].0);
                    println!("  {:#x}: {}{}", pos_of(i), &d[..d.len().min(110)],
                             if i == hit { "   <== trap" } else { "" });
                }
                return Ok(());
            }
            _ => {}
        }
    }
    anyhow::bail!("function {} not found", want_func)
}
