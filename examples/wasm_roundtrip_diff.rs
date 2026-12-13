// Round-trip every function body of a wasm module through the same
// parse -> clone -> RoundtripReencoder path the obfuscator uses, then
// re-parse the emitted body and diff the operator streams. Any mismatch
// is a re-encode infidelity that validates but changes runtime behavior.
//
// usage: wasm_roundtrip_diff <module.wasm>
use wasm_encoder::reencode::Reencode;

fn main() -> anyhow::Result<()> {
    let path = std::env::args().nth(1).expect("usage: wasm_roundtrip_diff <file.wasm> [print]");
    let bytes = std::fs::read(&path)?;
    if std::env::args().nth(2).as_deref() == Some("print") {
        print!("{}", wasmprinter::print_bytes(&bytes)?);
        return Ok(());
    }
    let mut nfunc = 0usize;
    let mut nbad = 0usize;
    for payload in wasmparser::Parser::new(0).parse_all(&bytes) {
        let payload = payload?;
        if let wasmparser::Payload::CodeSectionEntry(body) = payload {
            nfunc += 1;
            let ops_reader = body.get_operators_reader()?;
            let orig: Vec<_> = ops_reader.into_iter().collect::<Result<_, _>>()?;
            // re-emit
            let locals_reader = body.get_locals_reader()?;
            let mut locals: Vec<(u32, wasm_encoder::ValType)> = Vec::new();
            for l in locals_reader {
                let (c, t) = l?;
                let t = match t {
                    wasmparser::ValType::I32 => wasm_encoder::ValType::I32,
                    wasmparser::ValType::I64 => wasm_encoder::ValType::I64,
                    wasmparser::ValType::F32 => wasm_encoder::ValType::F32,
                    wasmparser::ValType::F64 => wasm_encoder::ValType::F64,
                    wasmparser::ValType::V128 => wasm_encoder::ValType::V128,
                    wasmparser::ValType::Ref(rt) => wasm_encoder::ValType::Ref(
                        wasm_encoder::RefType {
                            nullable: rt.is_nullable(),
                            heap_type: match rt.heap_type() {
                                wasmparser::HeapType::Concrete(i) => {
                                    wasm_encoder::HeapType::Concrete(i.as_module_index().unwrap_or(0))
                                }
                                wasmparser::HeapType::Abstract { ty, .. } => {
                                    use wasmparser::AbstractHeapType as A;
                                    use wasm_encoder::AbstractHeapType as EA;
                                    let a = match ty {
                                        A::Func => EA::Func,
                                        A::Extern => EA::Extern,
                                        A::Any => EA::Any,
                                        A::None => EA::None,
                                        A::NoExtern => EA::NoExtern,
                                        A::NoFunc => EA::NoFunc,
                                        A::Eq => EA::Eq,
                                        A::Struct => EA::Struct,
                                        A::Array => EA::Array,
                                        A::I31 => EA::I31,
                                        A::Exn => EA::Exn,
                                        A::NoExn => EA::NoExn,
                                        _ => EA::Func,
                                    };
                                    wasm_encoder::HeapType::Abstract { shared: false, ty: a }
                                }
                            },
                        },
                    ),
                };
                locals.push((c, t));
            }
            let mut func = wasm_encoder::Function::new(locals);
            let mut reenc = wasm_encoder::reencode::RoundtripReencoder;
            for op in &orig {
                let instr = reenc
                    .instruction(op.clone())
                    .map_err(|e| anyhow::anyhow!("reencode fn#{} {:?}: {:?}", nfunc - 1, op, e))?;
                func.instruction(&instr);
            }
            // re-parse emitted body and compare debug renderings
            let mut emitted = Vec::new();
            wasm_encoder::Encode::encode(&func, &mut emitted);
            // Encode for Function includes the LEB body-size prefix; strip it
            let mut p = 0usize;
            loop {
                let b = emitted[p];
                p += 1;
                if b & 0x80 == 0 { break }
            }
            let emitted = &emitted[p..];
            let reader = wasmparser::FunctionBody::new(
                wasmparser::BinaryReader::new(&emitted, 0),
            );
            let rt: Vec<_> = reader.get_operators_reader()?.into_iter().collect::<Result<_, _>>()?;
            // locals must round-trip identically too
            let orig_locals: Vec<String> = {
                let mut v = Vec::new();
                for l in body.get_locals_reader()? {
                    let (c, t) = l?;
                    v.push(format!("{:?}:{}", t, c));
                }
                v
            };
            let rt_locals: Vec<String> = {
                let mut v = Vec::new();
                for l in wasmparser::FunctionBody::new(wasmparser::BinaryReader::new(emitted, 0)).get_locals_reader()? {
                    let (c, t) = l?;
                    v.push(format!("{:?}:{}", t, c));
                }
                v
            };
            if orig_locals != rt_locals {
                println!("fn#{} LOCALS MISMATCH {:?} vs {:?}", nfunc - 1, orig_locals, rt_locals);
                nbad += 1;
            }
            let a: Vec<String> = orig.iter().map(|o| format!("{:?}", o)).collect();
            let b: Vec<String> = rt.iter().map(|o| format!("{:?}", o)).collect();
            if a != b {
                nbad += 1;
                println!("fn#{} MISMATCH ({} vs {} ops)", nfunc - 1, a.len(), b.len());
                for (i, (x, y)) in a.iter().zip(b.iter()).enumerate() {
                    if x != y {
                        println!("  op[{}]:\n    orig: {}\n    reem: {}", i, x, y);
                        if nbad > 3 { return Ok(()); }
                        break;
                    }
                }
            }
        }
    }
    println!("checked {} functions, {} mismatched", nfunc, nbad);
    Ok(())
}
