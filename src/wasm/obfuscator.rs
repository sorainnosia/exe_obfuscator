use anyhow::{Result, Context};
use rand::{Rng, SeedableRng};
use rand::rngs::StdRng;
use wasmparser::{Parser, Payload, Operator};
use wasm_encoder::{
    CodeSection, DataSection, ExportSection, FunctionSection,
    GlobalSection, ImportSection, MemorySection, Module, TableSection, TypeSection,
    StartSection, CustomSection, MemoryType, TableType, GlobalType, ConstExpr,
    EntityType, ExportKind, Function, Instruction, ValType, RefType, HeapType, BlockType, MemArg,
    ElementSection, Elements, DataCountSection, TagSection,
};

use super::string_obfuscator::multi_layer_encrypt;
use super::code_obfuscator::{CodeObfuscator, CodeObfuscationConfig};
use super::advanced_protection::{
    create_anti_debug_function, create_bogus_function, create_integrity_check_for_segments,
    rolling_checksum,
};


pub struct WasmObfuscator {
    rng: StdRng,
}

struct DataSegmentInfo {
    memory_index: u32,
    offset: u32,
    length: u32,
}

impl WasmObfuscator {
    pub fn new(seed: Option<u64>) -> Self {
        let rng = match seed {
            Some(s) => StdRng::seed_from_u64(s),
            None => StdRng::from_entropy(),
        };
        Self { rng }
    }

    /// Legacy obfuscation method for backward compatibility
    pub fn obfuscate(
        self,
        wasm_bytes: &[u8],
        obfuscate_strings: bool,
        obfuscate_code: bool,
    ) -> Result<Vec<u8>> {
        self.obfuscate_advanced(
            wasm_bytes,
            obfuscate_strings,
            obfuscate_code,
            false, // multi_layer
            false, // anti_debug
            false, // integrity_check
            false, // advanced_code
            0,     // bogus_functions
            5,     // intensity
            false, // var_encrypt
            false, // vm_virtualize
            &std::collections::HashSet::new(), // keep_literals
            false, // hide_calls
            0,     // decoy_count
        ).map(|(bytes, _)| bytes)
    }

    /// Advanced obfuscation with all protection features
    pub fn obfuscate_advanced(
        mut self,
        wasm_bytes: &[u8],
        obfuscate_strings: bool,
        obfuscate_code: bool,
        multi_layer: bool,
        anti_debug: bool,
        integrity_check: bool,
        advanced_code: bool,
        bogus_functions: usize,
        intensity: u8,
        var_encrypt: bool,
        vm_virtualize: bool,
        keep_literals: &std::collections::HashSet<String>,
        hide_calls: bool,
        decoy_count: usize,
    ) -> Result<(Vec<u8>, u32)> {
        let parser = Parser::new(0);
        let mut module = Module::new();

        // Generate encryption keys
        let xor_key: u8 = if obfuscate_strings {
            self.rng.gen()
        } else {
            0
        };

        let roll_increment: u8 = if multi_layer {
            self.rng.gen_range(0x10..0x50)
        } else {
            0
        };

        // ---- variable-encryption planning (pre-pass) -------------------
        // Defined, mutable, non-exported i32/i64 globals with a plain const
        // initializer get a per-global XOR key: the init expr stores
        // value^key and every global.get/set in code is adjusted, so the
        // plaintext never sits in the global at rest. Exported globals are
        // skipped (the JS host reads them raw); imported globals are skipped
        // (their init lives in the host).
        // per-layer kill switches for field debugging of runtime regressions
        // (must be resolved BEFORE the planning pre-pass below: planning and
        // application must agree or globals end up encrypted with no code
        // wrapping to decrypt them)
        let dbg_no_varenc = std::env::var_os("EXEOBF_WASM_NO_VARENC").is_some();
        let dbg_no_constenc = std::env::var_os("EXEOBF_WASM_NO_CONSTENC").is_some();
        let dbg_no_pad = std::env::var_os("EXEOBF_WASM_NO_PAD").is_some();
        let dbg_no_adv = std::env::var_os("EXEOBF_WASM_NO_ADVOBF").is_some();
        let var_encrypt = var_encrypt && !dbg_no_varenc;
        let advanced_code = advanced_code && !dbg_no_adv;
        let mut global_keys: std::collections::HashMap<u32, (i64, bool)> = std::collections::HashMap::new();
        if var_encrypt {
            let mut imported_globals = 0u32;
            let mut exported_globals: std::collections::HashSet<u32> = std::collections::HashSet::new();
            let mut defined: Vec<(wasmparser::ValType, bool, Option<i64>)> = Vec::new();
            for payload in Parser::new(0).parse_all(wasm_bytes) {
                match payload? {
                    Payload::ImportSection(r) => {
                        for imp in r {
                            let imp = imp?;
                            if matches!(imp.ty, wasmparser::TypeRef::Global(_)) {
                                imported_globals += 1;
                            }
                        }
                    }
                    Payload::GlobalSection(r) => {
                        for g in r {
                            let g = g?;
                            let mut init = None;
                            let mut ops = g.init_expr.get_operators_reader();
                            while !ops.eof() {
                                match ops.read()? {
                                    Operator::I32Const { value } => { init = Some(value as i64); break; }
                                    Operator::I64Const { value } => { init = Some(value); break; }
                                    _ => break,
                                }
                            }
                            defined.push((g.ty.content_type, g.ty.mutable, init));
                        }
                    }
                    Payload::ExportSection(r) => {
                        for e in r {
                            let e = e?;
                            if e.kind == wasmparser::ExternalKind::Global {
                                exported_globals.insert(e.index);
                            }
                        }
                    }
                    _ => {}
                }
            }
            for (i, (ty, mutable, init)) in defined.iter().enumerate() {
                let idx = imported_globals + i as u32;
                if !*mutable || exported_globals.contains(&idx) || init.is_none() {
                    continue;
                }
                let entry = match ty {
                    wasmparser::ValType::I32 => Some((((self.rng.gen::<i32>() | 1) as i64), false)),
                    wasmparser::ValType::I64 => Some((self.rng.gen::<i64>() | 1, true)),
                    _ => None,
                };
                if let Some(e) = entry {
                    global_keys.insert(idx, e);
                }
            }
        }

        // ---- VM virtualization state ------------------------------------
        // Straight-line i32 arithmetic leaf functions are rewritten into
        // bytecode for an embedded stack interpreter. Tables live in one
        // extra memory page past the original memory end; any memory import
        // (host-sized) or a shared/64-bit memory disables the layer.
        let mut vm_enabled = vm_virtualize;
        let mut vm_table: Vec<u8> = Vec::new();
        let mut vm_woven: u32 = 0;
        let mut vm_table_base: Option<u32> = None;
        // --hide-calls: direct call -> call_indirect through appended table
        // slots. Requires table 0 to be DEFINED (imported tables cannot be
        // grown) or absent (one is created); the functions layer must be on
        // because raw-copied bodies cannot be rewritten.
        let mut import_func_types: Vec<u32> = Vec::new();
        let mut table0_imported = false;
        let mut table0: Option<(bool, u64, Option<u64>)> = None; // (funcref32, min, max) of FIRST defined table
        let mut call_slots: std::collections::HashMap<u32, u32> = std::collections::HashMap::new();
        let mut call_slot_types: Vec<u32> = Vec::new(); // slot order -> type idx
        let mut table_defs: Vec<TableType> = Vec::new();
        let hide_calls = hide_calls && obfuscate_code;
        let mut type_sigs: Vec<Option<(Vec<ValType>, Vec<ValType>)>> = Vec::new();
        let mut func_type_indices: Vec<u32> = Vec::new();
        let mut num_imported_globals: u32 = 0;
        let mut code_func_counter: u32 = 0;

        // Store sections temporarily
        let mut type_section = TypeSection::new();
        let mut import_section = ImportSection::new();
        let mut function_section = FunctionSection::new();
        let mut table_section = TableSection::new();
        let mut memory_section = MemorySection::new();
        let mut global_section = GlobalSection::new();
        let mut export_section = ExportSection::new();
        let mut start_section_idx: Option<u32> = None;
        let mut tag_section = TagSection::new();
        let mut has_tags = false;
        let mut element_section = ElementSection::new();
        let mut code_section = CodeSection::new();
        let mut data_count: Option<u32> = None;
        let mut data_section = DataSection::new();
        let mut custom_sections = Vec::new();

        // Track data segments for deobfuscation
        let mut data_segments: Vec<DataSegmentInfo> = Vec::new();

        // Anti-tamper: (start, length, expected checksum) per active data
        // segment in memory 0, hashed over the PLAINTEXT content. At runtime
        // the check functions re-hash the same memory ranges (after the
        // deobfuscator has restored plaintext) and trap on any mismatch.
        let mut integrity_segments: Vec<(u32, u32, u32)> = Vec::new();
        let mut has_memory = false;

        // Track counts for injection
        let mut num_imports = 0;
        let mut num_functions = 0;
        let mut num_types = 0;

        // Create code obfuscation config based on intensity
        let code_config = CodeObfuscationConfig {
            dead_code_probability: 0.05 + (intensity as f64 * 0.02),
            opaque_predicates: advanced_code,
            arithmetic_transforms: advanced_code,
            stack_confusion: advanced_code,
            intensity,
        };

        for payload in parser.parse_all(wasm_bytes) {
            let payload = payload?;

            match payload {
                Payload::Version { .. } => {}
                Payload::TypeSection(reader) => {
                    for ty_group in reader {
                        let ty_group = ty_group?;
                        for ty in ty_group.types() {
                            match &ty.composite_type.inner {
                                wasmparser::CompositeInnerType::Func(func_type) => {
                                    type_section.ty().function(
                                        func_type.params().iter().map(|p| convert_val_type(*p)),
                                        func_type.results().iter().map(|r| convert_val_type(*r)),
                                    );
                                    type_sigs.push(Some((
                                        func_type.params().iter().map(|p| convert_val_type(*p)).collect(),
                                        func_type.results().iter().map(|r| convert_val_type(*r)).collect(),
                                    )));
                                    num_types += 1;
                                }
                                _ => { type_sigs.push(None); }
                            }
                        }
                    }
                }
                Payload::ImportSection(reader) => {
                    for import in reader {
                        let import = import?;
                        match &import.ty {
                            wasmparser::TypeRef::Func(ty) => {
                                import_func_types.push(*ty);
                                num_imports += 1;
                            }
                            wasmparser::TypeRef::Table(_) => {
                                table0_imported = true;
                            }
                            wasmparser::TypeRef::Global(_) => {
                                num_imported_globals += 1;
                            }
                            wasmparser::TypeRef::Memory(_) => {
                                // memory 0 is host-supplied: its size is
                                // unknown at build time, so the VM bytecode
                                // table cannot be placed safely
                                vm_enabled = false;
                            }
                            _ => {}
                        }
                        match import.ty {
                            wasmparser::TypeRef::Func(idx) => {
                                import_section.import(
                                    import.module,
                                    import.name,
                                    EntityType::Function(idx),
                                );
                            }
                            wasmparser::TypeRef::Table(table_ty) => {
                                import_section.import(
                                    import.module,
                                    import.name,
                                    EntityType::Table(convert_table_type(&table_ty)),
                                );
                            }
                            wasmparser::TypeRef::Memory(mem_ty) => {
                                has_memory = true;
                                import_section.import(
                                    import.module,
                                    import.name,
                                    EntityType::Memory(convert_memory_type(&mem_ty)),
                                );
                            }
                            wasmparser::TypeRef::Global(global_ty) => {
                                import_section.import(
                                    import.module,
                                    import.name,
                                    EntityType::Global(convert_global_type(&global_ty)),
                                );
                            }
                            _ => {}
                        }
                    }
                }
                Payload::FunctionSection(reader) => {
                    for func in reader {
                        let func = func?;
                        function_section.function(func);
                        func_type_indices.push(func);
                        num_functions += 1;
                    }
                }
                Payload::TableSection(reader) => {
                    for table in reader {
                        let table = table?;
                        let tt = convert_table_type(&table.ty);
                        if table0.is_none() {
                            let is32_funcref = !tt.table64
                                && matches!(tt.element_type.heap_type,
                                    wasm_encoder::HeapType::Abstract { ty: wasm_encoder::AbstractHeapType::Func, .. });
                            table0 = Some((is32_funcref, tt.minimum, tt.maximum));
                        }
                        table_defs.push(tt);
                    }
                }
                Payload::MemorySection(reader) => {
                    for memory in reader {
                        let memory = memory?;
                        has_memory = true; // memory-section memories are index 0..
                        let mut mt = convert_memory_type(&memory);
                        if vm_enabled && vm_table_base.is_none() {
                            // first defined memory is index 0 (any memory
                            // import already disabled the layer)
                            if mt.shared || mt.memory64 || mt.minimum == 0 || mt.minimum >= 65536 {
                                vm_enabled = false;
                            } else {
                                vm_table_base = Some((mt.minimum * 65536) as u32);
                                // reserve one page past the original end for
                                // the bytecode tables + VM value stack
                                mt.minimum += 1;
                                if let Some(mx) = mt.maximum {
                                    mt.maximum = Some(if mx + 1 > mt.minimum { mx + 1 } else { mx });
                                }
                            }
                        }
                        memory_section.memory(mt);
                    }
                }
                Payload::GlobalSection(reader) => {
                    let mut gidx = num_imported_globals;
                    for global in reader {
                        let global = global?;
                        let init_expr = if let Some(&(key, _is64)) = global_keys.get(&gidx) {
                            let mut enc = None;
                            let mut ops = global.init_expr.get_operators_reader();
                            while !ops.eof() {
                                match ops.read()? {
                                    Operator::I32Const { value } => {
                                        enc = Some(ConstExpr::i32_const(value ^ (key as i32)));
                                        break;
                                    }
                                    Operator::I64Const { value } => {
                                        enc = Some(ConstExpr::i64_const(value ^ key));
                                        break;
                                    }
                                    _ => break,
                                }
                            }
                            match enc {
                                Some(e) => e,
                                None => convert_const_expr(&global.init_expr)?,
                            }
                        } else {
                            convert_const_expr(&global.init_expr)?
                        };
                        global_section.global(
                            convert_global_type(&global.ty),
                            &init_expr,
                        );
                        gidx += 1;
                    }
                }
                Payload::ExportSection(reader) => {
                    for export in reader {
                        let export = export?;
                        let kind = match export.kind {
                            wasmparser::ExternalKind::Func => ExportKind::Func,
                            wasmparser::ExternalKind::Table => ExportKind::Table,
                            wasmparser::ExternalKind::Memory => ExportKind::Memory,
                            wasmparser::ExternalKind::Global => ExportKind::Global,
                            wasmparser::ExternalKind::Tag => ExportKind::Tag,
                        };
                        export_section.export(export.name, kind, export.index);
                    }
                }
                Payload::StartSection { func, .. } => {
                    start_section_idx = Some(func);
                }
                Payload::ElementSection(reader) => {
                    for element in reader {
                        let element = element?;

                        match &element.kind {
                            wasmparser::ElementKind::Active { table_index, offset_expr } => {
                                let offset = convert_const_expr(offset_expr)?;
                                match &element.items {
                                    wasmparser::ElementItems::Functions(funcs) => {
                                        let func_indices: Result<Vec<u32>, _> = funcs.clone().into_iter().collect();
                                        let func_indices = func_indices.context("Failed to read function indices")?;
                                        element_section.active(
                                            *table_index,
                                            &offset,
                                            Elements::Functions(std::borrow::Cow::Borrowed(&func_indices)),
                                        );
                                    }
                                    wasmparser::ElementItems::Expressions(ref_type, exprs) => {
                                        let element_type = convert_ref_type(*ref_type);
                                        let const_exprs: Result<Vec<_>, _> = exprs.clone()
                                            .into_iter()
                                            .map(|expr| convert_const_expr(&expr.unwrap()))
                                            .collect();
                                        let const_exprs = const_exprs.context("Failed to read element expressions")?;
                                        element_section.active(
                                            *table_index,
                                            &offset,
                                            Elements::Expressions(
                                                element_type,
                                                std::borrow::Cow::Borrowed(&const_exprs)
                                            ),
                                        );
                                    }
                                }
                            }
                            wasmparser::ElementKind::Passive => {
                                match &element.items {
                                    wasmparser::ElementItems::Functions(funcs) => {
                                        let func_indices: Result<Vec<u32>, _> = funcs.clone().into_iter().collect();
                                        let func_indices = func_indices.context("Failed to read function indices")?;
                                        element_section.passive(
                                            Elements::Functions(std::borrow::Cow::Borrowed(&func_indices))
                                        );
                                    }
                                    wasmparser::ElementItems::Expressions(ref_type, exprs) => {
                                        let element_type = convert_ref_type(*ref_type);
                                        let const_exprs: Result<Vec<_>, _> = exprs.clone()
                                            .into_iter()
                                            .map(|expr| convert_const_expr(&expr.unwrap()))
                                            .collect();
                                        let const_exprs = const_exprs.context("Failed to read element expressions")?;
                                        element_section.passive(
                                            Elements::Expressions(
                                                element_type,
                                                std::borrow::Cow::Borrowed(&const_exprs)
                                            )
                                        );
                                    }
                                }
                            }
                            wasmparser::ElementKind::Declared => {
                                match &element.items {
                                    wasmparser::ElementItems::Functions(funcs) => {
                                        let func_indices: Result<Vec<u32>, _> = funcs.clone().into_iter().collect();
                                        let func_indices = func_indices.context("Failed to read function indices")?;
                                        element_section.declared(
                                            Elements::Functions(std::borrow::Cow::Borrowed(&func_indices))
                                        );
                                    }
                                    wasmparser::ElementItems::Expressions(ref_type, exprs) => {
                                        let element_type = convert_ref_type(*ref_type);
                                        let const_exprs: Result<Vec<_>, _> = exprs.clone()
                                            .into_iter()
                                            .map(|expr| convert_const_expr(&expr.unwrap()))
                                            .collect();
                                        let const_exprs = const_exprs.context("Failed to read element expressions")?;
                                        element_section.declared(
                                            Elements::Expressions(
                                                element_type,
                                                std::borrow::Cow::Borrowed(&const_exprs)
                                            )
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                Payload::DataCountSection { count, .. } => {
                    data_count = Some(count);
                }
                Payload::CodeSectionEntry(body) => {
                    let body_range = body.range();
                    let function_bytes = &wasm_bytes[body_range.start..body_range.end];
                    let cur_func = code_func_counter;
                    code_func_counter += 1;

                    // The loop also runs when ONLY the weave/VM layer is on
                    // (--weave without --encrypt-functions): bodies pass
                    // through untouched unless the VM rewrites them.
                    if obfuscate_code || vm_enabled {
                        let locals_reader = body.get_locals_reader()?;
                        let mut locals = Vec::new();
                        for local in locals_reader {
                            let (count, val_type) = local?;
                            locals.push((count, convert_val_type(val_type)));
                        }

                        let ops_reader = body.get_operators_reader()?;
                        let original_ops: Result<Vec<_>, _> = ops_reader.into_iter().collect();
                        let original_ops = original_ops.context("Failed to read operators")?;

                        let sig = func_type_indices.get(cur_func as usize)
                            .and_then(|t| type_sigs.get(*t as usize))
                            .and_then(|s| s.as_ref());

                        // --- execution weaving (vm_virtualize / --weave):
                        // straight-line all-i32 leaf functions become
                        // XOR-keyed bytecode for the embedded interpreter
                        // (emitted post-loop as the first injected function).
                        // Locals are supported: the caller stores the params
                        // into scratch slots and the interpreter zeroes the
                        // remaining slots (wasm locals are zero-init) ---
                        if vm_enabled {
                            if let (Some(base), Some((params, results))) = (vm_table_base, sig) {
                                let all_i32_locals = locals.iter().all(|(_, vt)| *vt == ValType::I32);
                                if all_i32_locals
                                    && params.len() <= 16
                                    && params.iter().all(|p| *p == ValType::I32)
                                    && results.len() == 1
                                    && results[0] == ValType::I32
                                {
                                    if let Some((cells, n_local_slots)) = encode_vm_bytecode(&original_ops, params.len()) {
                                        let entry_size = 16 + cells.len() * 4;
                                        if vm_table.len() + entry_size <= 32768 {
                                            let key: u32 = self.rng.gen::<u32>() | 1;
                                            let entry_off = base + vm_table.len() as u32;
                                            vm_table.extend_from_slice(&(cells.len() as u32).to_le_bytes());
                                            vm_table.extend_from_slice(&key.to_le_bytes());
                                            vm_table.extend_from_slice(&(params.len() as u32).to_le_bytes());
                                            vm_table.extend_from_slice(&n_local_slots.to_le_bytes());
                                            for c in &cells {
                                                vm_table.extend_from_slice(&(c ^ key).to_le_bytes());
                                            }
                                            let vm_idx = num_imports + num_functions;
                                            let scratch = base + 32768;
                                            let m0 = MemArg { offset: 0, align: 2, memory_index: 0 };
                                            let mut function = Function::new(vec![]);
                                            // params -> scratch slots (locals
                                            // beyond params are zeroed by the VM)
                                            for i in 0..params.len() as u32 {
                                                function.instruction(&Instruction::I32Const((scratch + i * 4) as i32));
                                                function.instruction(&Instruction::LocalGet(i));
                                                function.instruction(&Instruction::I32Store(m0));
                                            }
                                            function.instruction(&Instruction::I32Const(entry_off as i32));
                                            function.instruction(&Instruction::Call(vm_idx));
                                            function.instruction(&Instruction::End);
                                            code_section.function(&function);
                                            vm_woven += 1;
                                            continue;
                                        }
                                    }
                                }
                            }
                        }

                        // Use advanced obfuscation if enabled
                        let obfuscated_ops = if !obfuscate_code {
                            // weave-only pass: bodies unchanged unless the VM
                            // above replaced the whole function
                            original_ops.clone()
                        } else if advanced_code {
                            let mut code_obfuscator = CodeObfuscator::with_config(&mut self.rng, code_config.clone());
                            code_obfuscator.obfuscate_advanced(&original_ops)?
                        } else {
                            self.obfuscate_code_logic(&original_ops)?
                        };

                        // --- variable encryption: selected locals (and all
                        // keyed globals) stay XOR-encrypted at rest; every
                        // get/set/tee is wrapped so plaintext only exists
                        // transiently on the value stack ---
                        let obfuscated_ops = if var_encrypt {
                            let mut enc_locals: Vec<(u32, bool)> = Vec::new();
                            if let Some((params, _)) = sig {
                                if self.rng.gen_bool(0.3) {
                                    let mut idx = params.len() as u32;
                                    for (count, vt) in &locals {
                                        for _ in 0..*count {
                                            match vt {
                                                ValType::I32 => enc_locals.push((idx, false)),
                                                ValType::I64 => enc_locals.push((idx, true)),
                                                _ => {}
                                            }
                                            idx += 1;
                                        }
                                    }
                                }
                            }
                            let local_key: i64 = if enc_locals.is_empty() { 0 } else { self.rng.gen() };
                            var_encrypt_ops(&obfuscated_ops, &global_keys, &enc_locals, local_key)
                        } else {
                            obfuscated_ops
                        };
                        let obfuscated_ops = self.const_encode_ops(&obfuscated_ops);

                        // --hide-calls: route direct calls through fresh
                        // funcref-table slots (call f  ->  i32.const slot;
                        // call_indirect type). Slots are assigned lazily in
                        // first-seen order; the elem segment and table growth
                        // are emitted after the loop.
                        // active only when table 0 (if any) is a defined
                        // 32-bit funcref table - an externref/64-bit table 0
                        // cannot hold our entries.
                        let hide_active = hide_calls && !table0_imported
                            && table0.map(|(ok, _, _)| ok).unwrap_or(true);
                        let hide_base: u32 = table0.map(|(_, mn, _)| mn as u32).unwrap_or(0);
                        let obfuscated_ops = if hide_active {
                            let n_imports = num_imports;
                            let fti = &func_type_indices;
                            let ift = &import_func_types;
                            let mut out: Vec<Operator> = Vec::with_capacity(obfuscated_ops.len());
                            for op in &obfuscated_ops {
                                if let Operator::Call { function_index } = op {
                                    let fidx = *function_index;
                                    let tidx = if fidx < n_imports {
                                        ift.get(fidx as usize).copied()
                                    } else {
                                        fti.get((fidx - n_imports) as usize).copied()
                                    };
                                    if let Some(t) = tidx {
                                        let slot = *call_slots.entry(fidx).or_insert_with(|| {
                                            let s = call_slot_types.len() as u32;
                                            call_slot_types.push(t);
                                            s
                                        });
                                        // the elem segment places target i at
                                        // table index base+i - the pushed
                                        // operand must be the ABSOLUTE index
                                        out.push(Operator::I32Const { value: (hide_base + slot) as i32 });
                                        out.push(Operator::CallIndirect { type_index: t, table_index: 0 });
                                        continue;
                                    }
                                }
                                out.push(op.clone());
                            }
                            out
                        } else {
                            obfuscated_ops
                        };

                        // local padding: a few unused i32 locals hide the real
                        // local count (zero-initialized, never referenced)
                        let mut locals = locals;
                        if !dbg_no_pad {
                            for _ in 0..self.rng.gen_range(1..=3) {
                                locals.push((1, ValType::I32));
                            }
                        }
                        let mut function = Function::new(locals);
                        for op in &obfuscated_ops {
                            encode_instruction(&mut function, op)?;
                        }

                        code_section.function(&function);
                    } else {
                        code_section.raw(function_bytes);
                    }
                }
                Payload::DataSection(reader) => {
                    for data in reader {
                        let data = data?;
                        match data.kind {
                            wasmparser::DataKind::Active { memory_index, offset_expr } => {
                                let offset_const = convert_const_expr(&offset_expr)?;
                                let offset_value = extract_offset_value_from_expr(&offset_expr)?;

                                // Standard strategy rules: data segments that
                                // hold a kept literal stay plaintext (the
                                // runtime host reads them directly).
                                let keep_seg = !keep_literals.is_empty() && !data.data.is_empty()
                                    && keep_literals.iter().any(|lit| {
                                        !lit.is_empty() && data.data.windows(lit.len().min(data.data.len().max(1))).any(|w| w == lit.as_bytes())
                                    });

                                let obfuscated_data = if obfuscate_strings && !keep_seg {
                                    if multi_layer {
                                        multi_layer_encrypt(data.data, xor_key, roll_increment)
                                    } else {
                                        obfuscate_with_key(data.data, xor_key)
                                    }
                                } else {
                                    data.data.to_vec()
                                };

                                if obfuscate_strings && !data.data.is_empty() && !keep_seg {
                                    data_segments.push(DataSegmentInfo {
                                        memory_index,
                                        offset: offset_value,
                                        length: data.data.len() as u32,
                                    });
                                }

                                // Anti-tamper: hash the PLAINTEXT of every
                                // active segment in memory 0. Runtime check
                                // re-hashes after decryption, so it validates
                                // the final in-memory content either way.
                                if memory_index == 0 && !data.data.is_empty() {
                                    integrity_segments.push((
                                        offset_value,
                                        data.data.len() as u32,
                                        rolling_checksum(data.data),
                                    ));
                                }

                                data_section.active(memory_index, &offset_const, obfuscated_data);
                            }
                            wasmparser::DataKind::Passive => {
                                let obfuscated_data = if obfuscate_strings {
                                    if multi_layer {
                                        multi_layer_encrypt(data.data, xor_key, roll_increment)
                                    } else {
                                        obfuscate_with_key(data.data, xor_key)
                                    }
                                } else {
                                    data.data.to_vec()
                                };
                                data_section.passive(obfuscated_data);
                            }
                        }
                    }
                }
                Payload::TagSection(reader) => {
                    for tag in reader {
                        let tag = tag?;
                        tag_section.tag(wasm_encoder::TagType {
                            kind: match tag.kind {
                                wasmparser::TagKind::Exception => wasm_encoder::TagKind::Exception,
                            },
                            func_type_idx: tag.func_type_idx,
                        });
                        has_tags = true;
                    }
                }
                Payload::CustomSection(reader) => {
                    // Skip "name" (function-name debug info), "producers"
                    // (toolchain fingerprint) and .debug_* sections
                    if reader.name() != "name"
                        && reader.name() != "producers"
                        && !reader.name().starts_with(".debug")
                    {
                        custom_sections.push((reader.name().to_string(), reader.data().to_vec()));
                    }
                }
                _ => {
                    // Silently ignore unhandled sections in production
                }
            }
        }

        // Add function type for void->void functions (used by protection functions)
        type_section.ty().function(vec![], vec![]);
        let void_func_type_idx = num_types;
        num_types += 1;

        // Track injected function count
        let mut injected_functions = 0;

        // --- VM interpreter: MUST be the first injected function so its
        // index equals num_imports + num_functions, which is what the
        // virtualized bodies emitted above call ---
        if !vm_table.is_empty() {
            if let Some(base) = vm_table_base {
                type_section.ty().function(
                    vec![ValType::I32],
                    vec![ValType::I32],
                );
                let vm_type_idx = num_types;
                num_types += 1;
                function_section.function(vm_type_idx);
                code_section.function(&create_vm_interpreter(base + 32768));
                injected_functions += 1;
                data_section.active(
                    0,
                    &ConstExpr::i32_const(base as i32),
                    std::mem::take(&mut vm_table),
                );
                if let Some(c) = data_count {
                    data_count = Some(c + 1);
                }
            }
        }

        // --decoy-checks: anti-debug/integrity-SHAPED functions that are
        // never wired to the start sequence - static analysis sees many more
        // "checks" than actually run.
        for _ in 0..decoy_count {
            let func_idx = num_imports + num_functions + injected_functions as u32;
            let _ = func_idx;
            function_section.function(void_func_type_idx);
            code_section.function(&create_anti_debug_function(&mut self.rng, true));
            injected_functions += 1;
        }

        // Inject bogus functions
        for i in 0..bogus_functions {
            let complexity = (intensity as usize) + self.rng.gen_range(5..15);
            let bogus_func = create_bogus_function(&mut self.rng, complexity);
            function_section.function(void_func_type_idx);
            code_section.function(&bogus_func);
            injected_functions += 1;
        }

        // Inject anti-debug function if enabled
        let anti_debug_func_idx = if anti_debug {
            let func_idx = num_imports + num_functions + injected_functions as u32;
            let anti_debug_func = create_anti_debug_function(&mut self.rng, true);
            function_section.function(void_func_type_idx);
            code_section.function(&anti_debug_func);
            injected_functions += 1;
            Some(func_idx)
        } else {
            None
        };

        // Inject anti-tamper (integrity) check functions if enabled.
        // The checks read linear memory, so they require a memory to exist;
        // without one there is nothing runtime-verifiable and we skip.
        let integrity_func_indices: Vec<u32> = if integrity_check && !integrity_segments.is_empty() {
            if !has_memory {
                eprintln!("  [!] anti-tamper: module has no memory to verify - integrity checks skipped");
                Vec::new()
            } else {
                const SEGS_PER_CHECK: usize = 100;
                let mut indices = Vec::new();
                for chunk in integrity_segments.chunks(SEGS_PER_CHECK) {
                    let func_idx = num_imports + num_functions + injected_functions as u32;
                    function_section.function(void_func_type_idx);
                    let check_func = create_integrity_check_for_segments(chunk);
                    code_section.function(&check_func);
                    injected_functions += 1;
                    indices.push(func_idx);
                }
                indices
            }
        } else {
            if integrity_check && integrity_segments.is_empty() {
                eprintln!("  [!] anti-tamper: no active data segments to verify - integrity checks skipped");
            }
            Vec::new()
        };

        // Inject deobfuscation if string obfuscation is enabled
        if obfuscate_strings && !data_segments.is_empty() {
            const SEGMENTS_PER_FUNCTION: usize = 100;
            let num_chunks = (data_segments.len() + SEGMENTS_PER_FUNCTION - 1) / SEGMENTS_PER_FUNCTION;

            // Add global for XOR key
            global_section.global(
                GlobalType {
                    val_type: ValType::I32,
                    mutable: false,
                    shared: false,
                },
                &ConstExpr::i32_const(xor_key as i32),
            );

            // Create deobfuscator functions
            let mut deobfuscator_func_indices = Vec::new();

            for (chunk_idx, chunk) in data_segments.chunks(SEGMENTS_PER_FUNCTION).enumerate() {
                let func_idx = num_imports + num_functions + injected_functions as u32;
                deobfuscator_func_indices.push(func_idx);

                function_section.function(void_func_type_idx);

                let func_code = if multi_layer {
                    // Use multi-layer decryption for each segment
                    create_multilayer_decrypt_function_for_segments(chunk, xor_key, roll_increment)
                } else {
                    create_deobfuscator_for_segments(chunk, xor_key, chunk_idx)
                };

                code_section.function(&func_code);
                injected_functions += 1;
            }

            // Create main deobfuscator that calls all chunk functions
            let main_deobfuscator_idx = num_imports + num_functions + injected_functions as u32;
            function_section.function(void_func_type_idx);

            let mut main_deobfuscator = Function::new(vec![]);

            // Call anti-debug first if enabled
            if let Some(ad_idx) = anti_debug_func_idx {
                main_deobfuscator.instruction(&Instruction::Call(ad_idx));
            }

            // Call all deobfuscator chunks
            for &func_idx in &deobfuscator_func_indices {
                main_deobfuscator.instruction(&Instruction::Call(func_idx));
            }

            // Integrity checks run LAST in the prologue so they validate the
            // decrypted plaintext before any original code executes.
            for &func_idx in &integrity_func_indices {
                main_deobfuscator.instruction(&Instruction::Call(func_idx));
            }
            main_deobfuscator.instruction(&Instruction::End);
            code_section.function(&main_deobfuscator);
            injected_functions += 1;

            // Update start section
            if let Some(original_start) = start_section_idx {
                let wrapper_func_idx = num_imports + num_functions + injected_functions as u32;
                function_section.function(void_func_type_idx);

                let mut wrapper = Function::new(vec![]);
                wrapper.instruction(&Instruction::Call(main_deobfuscator_idx));
                wrapper.instruction(&Instruction::Call(original_start));
                wrapper.instruction(&Instruction::End);
                code_section.function(&wrapper);
                injected_functions += 1;

                start_section_idx = Some(wrapper_func_idx);
            } else {
                start_section_idx = Some(main_deobfuscator_idx);
            }
        } else if anti_debug_func_idx.is_some() || !integrity_func_indices.is_empty() {
            // No string encryption, but anti-debug and/or anti-tamper are
            // enabled: build a prologue that runs them before the original
            // start function (or becomes the start if there is none).
            let prologue_idx = num_imports + num_functions + injected_functions as u32;
            function_section.function(void_func_type_idx);

            let mut prologue = Function::new(vec![]);
            if let Some(ad_idx) = anti_debug_func_idx {
                prologue.instruction(&Instruction::Call(ad_idx));
            }
            for &func_idx in &integrity_func_indices {
                prologue.instruction(&Instruction::Call(func_idx));
            }
            prologue.instruction(&Instruction::End);
            code_section.function(&prologue);
            injected_functions += 1;

            if let Some(original_start) = start_section_idx {
                let wrapper_func_idx = num_imports + num_functions + injected_functions as u32;
                function_section.function(void_func_type_idx);

                let mut wrapper = Function::new(vec![]);
                wrapper.instruction(&Instruction::Call(prologue_idx));
                wrapper.instruction(&Instruction::Call(original_start));
                wrapper.instruction(&Instruction::End);
                code_section.function(&wrapper);

                start_section_idx = Some(wrapper_func_idx);
            } else {
                start_section_idx = Some(prologue_idx);
            }
        }

        // --hide-calls: grow table 0 by the number of proxied targets and
        // append the elem segment that fills the new slots. A module with no
        // table gets a fresh one sized exactly to the slot count.
        let mut hide_calls_targets: Option<(u32, Vec<u32>)> = None; // (base, funcs by slot)
        if hide_calls && !call_slot_types.is_empty() {
            let k = call_slot_types.len() as u64;
            let funcs: Vec<u32> = {
                let mut v: Vec<(u32, u32)> = call_slots.iter().map(|(&f, &sl)| (sl, f)).collect();
                v.sort_by_key(|(sl, _)| *sl);
                v.into_iter().map(|(_, f)| f).collect()
            };
            if table0_imported {
                // unreachable (layer disabled above) - defensive
            } else if let Some((ok, mn, mx)) = table0 {
                if ok {
                    let base = mn as u32;
                    table_section.table(TableType { minimum: mn + k,
                        maximum: Some(mx.unwrap_or(mn) + k), ..table_defs[0] });
                    for tt in table_defs.iter().skip(1) { table_section.table(*tt); }
                    hide_calls_targets = Some((base, funcs));
                } else {
                    for tt in &table_defs { table_section.table(*tt); }
                }
            } else {
                // no table in the original module: create one
                table_section.table(TableType {
                    element_type: wasm_encoder::RefType { nullable: true,
                        heap_type: wasm_encoder::HeapType::Abstract { shared: false,
                            ty: wasm_encoder::AbstractHeapType::Func } },
                    minimum: k, maximum: Some(k), table64: false, shared: false,
                });
                hide_calls_targets = Some((0, funcs));
            }
        } else {
            for tt in &table_defs { table_section.table(*tt); }
        }
        if let Some((base, funcs)) = hide_calls_targets {
            element_section.active(
                None, // table 0
                &ConstExpr::i32_const(base as i32),
                Elements::Functions(std::borrow::Cow::Owned(funcs)),
            );
        }

        // Build the final module
        module.section(&type_section);
        if import_section.len() > 0 {
            module.section(&import_section);
        }
        if function_section.len() > 0 {
            module.section(&function_section);
        }
        if table_section.len() > 0 {
            module.section(&table_section);
        }
        if memory_section.len() > 0 {
            module.section(&memory_section);
        }
        // Canonical order: ... memory, TAG, global, export ... (wasmparser
        // Order::Tag sits between Memory and Global).
        if has_tags {
            module.section(&tag_section);
        }
        if global_section.len() > 0 {
            module.section(&global_section);
        }
        if export_section.len() > 0 {
            module.section(&export_section);
        }
        if let Some(start_idx) = start_section_idx {
            module.section(&StartSection { function_index: start_idx });
        }
        if element_section.len() > 0 {
            module.section(&element_section);
        }
        if let Some(count) = data_count {
            module.section(&DataCountSection { count });
        }
        if code_section.len() > 0 {
            module.section(&code_section);
        }
        if data_section.len() > 0 {
            module.section(&data_section);
        }

        for (name, data) in custom_sections {
            module.section(&CustomSection {
                name: std::borrow::Cow::Borrowed(&name),
                data: std::borrow::Cow::Borrowed(&data),
            });
        }

        Ok((module.finish(), vm_woven))
    }

    fn obfuscate_data_bytes(&mut self, data: &[u8]) -> Vec<u8> {
        if data.is_empty() {
            return Vec::new();
        }

        let key: u8 = self.rng.gen();
        data.iter().map(|&byte| byte ^ key).collect()
    }

    /// Constant encoding + instruction substitution (parity with the .NET
    /// consts layer): i32/i64 constants split into xor pairs, const add/sub
    /// negation swaps, mul-by-power-of-two -> shl, eqz -> eq 0. Every rewrite
    /// is locally stack-equivalent, so validation is unaffected.
    fn const_encode_ops<'b>(&mut self, ops: &[Operator<'b>]) -> Vec<Operator<'b>> {
        use rand::Rng;
        if std::env::var_os("EXEOBF_WASM_NO_CONSTENC").is_some() {
            return ops.to_vec();
        }
        let mut out: Vec<Operator<'b>> = Vec::with_capacity(ops.len());
        let mut i = 0usize;
        while i < ops.len() {
            match &ops[i] {
                Operator::I32Const { value } => {
                    let v = *value;
                    // const + add/sub pair swap
                    if i + 1 < ops.len() && self.rng.gen_bool(0.3) {
                        match ops[i + 1] {
                            Operator::I32Add => {
                                out.push(Operator::I32Const { value: v.wrapping_neg() });
                                out.push(Operator::I32Sub);
                                i += 2;
                                continue;
                            }
                            Operator::I32Sub => {
                                out.push(Operator::I32Const { value: v.wrapping_neg() });
                                out.push(Operator::I32Add);
                                i += 2;
                                continue;
                            }
                            Operator::I32Mul if v > 1 && (v as u32).is_power_of_two() && v < (1 << 30) => {
                                out.push(Operator::I32Const { value: (v as u32).trailing_zeros() as i32 });
                                out.push(Operator::I32Shl);
                                i += 2;
                                continue;
                            }
                            _ => {}
                        }
                    }
                    // xor-split the constant itself
                    if v != 0 && self.rng.gen_bool(0.25) {
                        let a: i32 = self.rng.gen();
                        out.push(Operator::I32Const { value: a });
                        out.push(Operator::I32Const { value: a ^ v });
                        out.push(Operator::I32Xor);
                    } else {
                        out.push(Operator::I32Const { value: v });
                    }
                }
                Operator::I64Const { value } => {
                    let v = *value;
                    if v != 0 && self.rng.gen_bool(0.25) {
                        let a: i64 = self.rng.gen();
                        out.push(Operator::I64Const { value: a });
                        out.push(Operator::I64Const { value: a ^ v });
                        out.push(Operator::I64Xor);
                    } else {
                        out.push(Operator::I64Const { value: v });
                    }
                }
                Operator::I32Eqz if self.rng.gen_bool(0.3) => {
                    out.push(Operator::I32Const { value: 0 });
                    out.push(Operator::I32Eq);
                }
                other => out.push(other.clone()),
            }
            i += 1;
        }
        out
    }

    fn obfuscate_code_logic<'b>(&mut self, ops: &[Operator<'b>]) -> Result<Vec<Operator<'b>>> {
        use rand::Rng;

        if std::env::var("EXEOBF_WASM_NO_DEADCODE").is_ok() {
            return Ok(ops.to_vec());
        }

        let mut obfuscated = Vec::new();

        for op in ops {
            // Insert stack-neutral dead code (push values then immediately drop them)
            if self.rng.gen_bool(0.1) {
                self.insert_dead_code(&mut obfuscated);
            }

            obfuscated.push(op.clone());
        }

        Ok(obfuscated)
    }

    fn insert_dead_code<'b>(&mut self, ops: &mut Vec<Operator<'b>>) {
        use rand::Rng;
        let pattern = self.rng.gen_range(0..6);

        match pattern {
            0 => {
                // i32.const 0; drop
                ops.push(Operator::I32Const { value: 0 });
                ops.push(Operator::Drop);
            }
            1 => {
                // i32.const X; i32.const Y; i32.add; drop
                let x = self.rng.gen::<i32>();
                let y = self.rng.gen::<i32>();
                ops.push(Operator::I32Const { value: x });
                ops.push(Operator::I32Const { value: y });
                ops.push(Operator::I32Add);
                ops.push(Operator::Drop);
            }
            2 => {
                // nop
                ops.push(Operator::Nop);
            }
            3 => {
                // i64.const 0; drop
                ops.push(Operator::I64Const { value: 0 });
                ops.push(Operator::Drop);
            }
            4 => {
                // i32.const X; i32.eqz; drop
                let x = self.rng.gen::<i32>();
                ops.push(Operator::I32Const { value: x });
                ops.push(Operator::I32Eqz);
                ops.push(Operator::Drop);
            }
            _ => {
                // Multiple nops
                let count = self.rng.gen_range(1..3);
                for _ in 0..count {
                    ops.push(Operator::Nop);
                }
            }
        }
    }
}

/// Encode a straight-line i32 function body into VM bytecode cells.
/// Weave (--weave / vm_virtualize) bytecode whitelist, v2. Any i32-typed
/// straight-line leaf body qualifies: parameters AND locals (all must be
/// i32; up to 64 local slots), i32.const, local.get/set/tee, drop, and the
/// full i32 numeric/compare set. Anything else (calls, memory, globals,
/// tables, control flow, non-i32 types) -> None (the function stays native).
/// Cell layout (all cells XOR-keyed in the table):
///   0=HALT, 1=CONST (next cell = value), 2=LGET (next cell = slot),
///   3=LSET (next cell = slot), 4=DROP, 5..13=add sub mul and or xor
///   shl shr_s shr_u, 14=eqz, 15=clz, 16=ctz, 17=popcnt, 18=extend8_s,
///   19=extend16_s, 20..29=eq ne lt_s lt_u le_s le_u gt_s gt_u ge_s ge_u,
///   30..35=div_s div_u rem_s rem_u rotl rotr
/// Returns the cells plus the local-slot count the interpreter must manage
/// (max referenced local index + 1; params occupy slots 0..n_params).
fn encode_vm_bytecode(ops: &[Operator], n_params: usize) -> Option<(Vec<u32>, u32)> {
    let mut cells: Vec<u32> = Vec::new();
    let mut max_local: u32 = n_params as u32;
    let last = ops.len().saturating_sub(1);
    let mut saw_end = false;
    let mut bin = |cells: &mut Vec<u32>, op: u32| cells.push(op);
    for (i, op) in ops.iter().enumerate() {
        match op {
            Operator::LocalGet { local_index } => {
                if *local_index >= 64 { return None }
                max_local = max_local.max(*local_index + 1);
                cells.push(2);
                cells.push(*local_index);
            }
            Operator::LocalSet { local_index } => {
                if *local_index >= 64 { return None }
                max_local = max_local.max(*local_index + 1);
                cells.push(3);
                cells.push(*local_index);
            }
            // tee = set + get (value stays on the stack)
            Operator::LocalTee { local_index } => {
                if *local_index >= 64 { return None }
                max_local = max_local.max(*local_index + 1);
                cells.push(3);
                cells.push(*local_index);
                cells.push(2);
                cells.push(*local_index);
            }
            Operator::Drop => cells.push(4),
            Operator::I32Const { value } => {
                cells.push(1);
                cells.push(*value as u32);
            }
            Operator::I32Add => bin(&mut cells, 5),
            Operator::I32Sub => bin(&mut cells, 6),
            Operator::I32Mul => bin(&mut cells, 7),
            Operator::I32And => bin(&mut cells, 8),
            Operator::I32Or  => bin(&mut cells, 9),
            Operator::I32Xor => bin(&mut cells, 10),
            Operator::I32Shl => bin(&mut cells, 11),
            Operator::I32ShrS => bin(&mut cells, 12),
            Operator::I32ShrU => bin(&mut cells, 13),
            Operator::I32Eqz => cells.push(14),
            Operator::I32Clz => cells.push(15),
            Operator::I32Ctz => cells.push(16),
            Operator::I32Popcnt => cells.push(17),
            Operator::I32Extend8S => cells.push(18),
            Operator::I32Extend16S => cells.push(19),
            Operator::I32Eq => bin(&mut cells, 20),
            Operator::I32Ne => bin(&mut cells, 21),
            Operator::I32LtS => bin(&mut cells, 22),
            Operator::I32LtU => bin(&mut cells, 23),
            Operator::I32LeS => bin(&mut cells, 24),
            Operator::I32LeU => bin(&mut cells, 25),
            Operator::I32GtS => bin(&mut cells, 26),
            Operator::I32GtU => bin(&mut cells, 27),
            Operator::I32GeS => bin(&mut cells, 28),
            Operator::I32GeU => bin(&mut cells, 29),
            Operator::I32DivS => bin(&mut cells, 30),
            Operator::I32DivU => bin(&mut cells, 31),
            Operator::I32RemS => bin(&mut cells, 32),
            Operator::I32RemU => bin(&mut cells, 33),
            Operator::I32Rotl => bin(&mut cells, 34),
            Operator::I32Rotr => bin(&mut cells, 35),
            Operator::End if i == last => {
                cells.push(0);
                saw_end = true;
            }
            _ => return None,
        }
    }
    if saw_end && cells.len() >= 2 {
        Some((cells, max_local))
    } else {
        None
    }
}

/// Build the VM interpreter function: (tp, a0, a1, a2) -> i32.
/// `tp` points at a table entry [n_cells][key][cell0^key ...] in linear
/// memory; the value stack lives at `stack_base` (single-threaded modules
/// only - the layer is disabled for shared memories, and bytecode has no
/// call op, so invocations can never nest).
fn create_vm_interpreter(stack_base: u32) -> Function {
    const TP: u32 = 0;
    const PC: u32 = 1;
    const KEY: u32 = 2;
    const SP: u32 = 3;
    const C: u32 = 4;
    const ZI: u32 = 5;
    const NOP: u32 = 36; // opcode count incl. HALT
    let vstack: u32 = stack_base + 256;
    let m = |offset: u64| MemArg { offset, align: 2, memory_index: 0 };
    let mut f = Function::new(vec![(5, ValType::I32)]); // pc, key, sp, c, zi

    // key = load(tp+4)
    f.instruction(&Instruction::LocalGet(TP));
    f.instruction(&Instruction::I32Load(m(4)));
    f.instruction(&Instruction::LocalSet(KEY));
    // pc = tp + 16 (header: n_cells, key, n_params, n_local_slots)
    f.instruction(&Instruction::LocalGet(TP));
    f.instruction(&Instruction::I32Const(16));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalSet(PC));
    // zero the non-param local slots: zi = n_params .. n_local_slots
    f.instruction(&Instruction::LocalGet(TP));
    f.instruction(&Instruction::I32Load(m(8)));
    f.instruction(&Instruction::LocalSet(ZI));
    f.instruction(&Instruction::Block(BlockType::Empty));
    f.instruction(&Instruction::Loop(BlockType::Empty));
    f.instruction(&Instruction::LocalGet(ZI));
    f.instruction(&Instruction::LocalGet(TP));
    f.instruction(&Instruction::I32Load(m(12)));
    f.instruction(&Instruction::I32GeU);
    f.instruction(&Instruction::BrIf(1));
    f.instruction(&Instruction::I32Const(stack_base as i32));
    f.instruction(&Instruction::LocalGet(ZI));
    f.instruction(&Instruction::I32Const(4));
    f.instruction(&Instruction::I32Mul);
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::I32Const(0));
    f.instruction(&Instruction::I32Store(m(0)));
    f.instruction(&Instruction::LocalGet(ZI));
    f.instruction(&Instruction::I32Const(1));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalSet(ZI));
    f.instruction(&Instruction::Br(0));
    f.instruction(&Instruction::End); // loop
    f.instruction(&Instruction::End); // block
    // sp = VSTACK
    f.instruction(&Instruction::I32Const(vstack as i32));
    f.instruction(&Instruction::LocalSet(SP));

    f.instruction(&Instruction::Loop(BlockType::Empty));
    // c = load(pc) ^ key
    f.instruction(&Instruction::LocalGet(PC));
    f.instruction(&Instruction::I32Load(m(0)));
    f.instruction(&Instruction::LocalGet(KEY));
    f.instruction(&Instruction::I32Xor);
    f.instruction(&Instruction::LocalSet(C));
    // NOP-way br_table dispatch; case k branches to depth k
    let table: Vec<u32> = (0..NOP - 1).collect();
    for _ in 0..NOP {
        f.instruction(&Instruction::Block(BlockType::Empty));
    }
    f.instruction(&Instruction::LocalGet(C));
    f.instruction(&Instruction::BrTable(
        std::borrow::Cow::Owned(table),
        0,
    ));

    // handler 0: HALT -> return pop()
    f.instruction(&Instruction::End);
    f.instruction(&Instruction::LocalGet(SP));
    f.instruction(&Instruction::I32Const(4));
    f.instruction(&Instruction::I32Sub);
    f.instruction(&Instruction::LocalTee(SP));
    f.instruction(&Instruction::I32Load(m(0)));
    f.instruction(&Instruction::Return);

    // handler 1: CONST -> push(load(pc+4) ^ key); pc += 8
    f.instruction(&Instruction::End);
    f.instruction(&Instruction::LocalGet(SP));
    f.instruction(&Instruction::LocalGet(PC));
    f.instruction(&Instruction::I32Load(m(4)));
    f.instruction(&Instruction::LocalGet(KEY));
    f.instruction(&Instruction::I32Xor);
    f.instruction(&Instruction::I32Store(m(0)));
    f.instruction(&Instruction::LocalGet(SP));
    f.instruction(&Instruction::I32Const(4));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalSet(SP));
    f.instruction(&Instruction::LocalGet(PC));
    f.instruction(&Instruction::I32Const(8));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalSet(PC));
    f.instruction(&Instruction::Br(NOP - 2)); // back to loop

    // handler 2: LGET -> push(scratch[load(pc+4)^key]); pc += 8
    f.instruction(&Instruction::End);
    f.instruction(&Instruction::LocalGet(SP));
    f.instruction(&Instruction::I32Const(stack_base as i32));
    f.instruction(&Instruction::LocalGet(PC));
    f.instruction(&Instruction::I32Load(m(4)));
    f.instruction(&Instruction::LocalGet(KEY));
    f.instruction(&Instruction::I32Xor);
    f.instruction(&Instruction::I32Const(4));
    f.instruction(&Instruction::I32Mul);
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::I32Load(m(0)));
    f.instruction(&Instruction::I32Store(m(0)));
    f.instruction(&Instruction::LocalGet(SP));
    f.instruction(&Instruction::I32Const(4));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalSet(SP));
    f.instruction(&Instruction::LocalGet(PC));
    f.instruction(&Instruction::I32Const(8));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalSet(PC));
    f.instruction(&Instruction::Br(NOP - 3));

    // handler 3: LSET -> scratch[load(pc+4)^key] = pop(); pc += 8
    f.instruction(&Instruction::End);
    f.instruction(&Instruction::LocalGet(SP));
    f.instruction(&Instruction::I32Const(4));
    f.instruction(&Instruction::I32Sub);
    f.instruction(&Instruction::LocalSet(SP));
    f.instruction(&Instruction::I32Const(stack_base as i32));
    f.instruction(&Instruction::LocalGet(PC));
    f.instruction(&Instruction::I32Load(m(4)));
    f.instruction(&Instruction::LocalGet(KEY));
    f.instruction(&Instruction::I32Xor);
    f.instruction(&Instruction::I32Const(4));
    f.instruction(&Instruction::I32Mul);
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalGet(SP));
    f.instruction(&Instruction::I32Load(m(0)));
    f.instruction(&Instruction::I32Store(m(0)));
    f.instruction(&Instruction::LocalGet(PC));
    f.instruction(&Instruction::I32Const(8));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalSet(PC));
    f.instruction(&Instruction::Br(NOP - 4));

    // handler 4: DROP -> sp -= 4; pc += 4
    f.instruction(&Instruction::End);
    f.instruction(&Instruction::LocalGet(SP));
    f.instruction(&Instruction::I32Const(4));
    f.instruction(&Instruction::I32Sub);
    f.instruction(&Instruction::LocalSet(SP));
    f.instruction(&Instruction::LocalGet(PC));
    f.instruction(&Instruction::I32Const(4));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalSet(PC));
    f.instruction(&Instruction::Br(NOP - 5));

    // binary-op handler emitter: pop b, pop a, push(a OP b); pc += 4
    let mut bin_code = |f: &mut Function, k: u32, binop: Instruction| {
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(SP));
        f.instruction(&Instruction::I32Const(8));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(SP));
        f.instruction(&Instruction::LocalGet(SP));
        f.instruction(&Instruction::LocalGet(SP));
        f.instruction(&Instruction::I32Load(m(0)));
        f.instruction(&Instruction::LocalGet(SP));
        f.instruction(&Instruction::I32Load(m(4)));
        f.instruction(&binop);
        f.instruction(&Instruction::I32Store(m(0)));
        f.instruction(&Instruction::LocalGet(SP));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(SP));
        f.instruction(&Instruction::LocalGet(PC));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(PC));
        f.instruction(&Instruction::Br(NOP - 1 - k));
    };
    bin_code(&mut f, 5, Instruction::I32Add);
    bin_code(&mut f, 6, Instruction::I32Sub);
    bin_code(&mut f, 7, Instruction::I32Mul);
    bin_code(&mut f, 8, Instruction::I32And);
    bin_code(&mut f, 9, Instruction::I32Or);
    bin_code(&mut f, 10, Instruction::I32Xor);
    bin_code(&mut f, 11, Instruction::I32Shl);
    bin_code(&mut f, 12, Instruction::I32ShrS);
    bin_code(&mut f, 13, Instruction::I32ShrU);

    // unary-op handler emitter: pop a, push(OP a); pc += 4
    let mut un_code = |f: &mut Function, k: u32, unop: Instruction| {
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(SP));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(SP));
        f.instruction(&Instruction::LocalGet(SP));
        f.instruction(&Instruction::LocalGet(SP));
        f.instruction(&Instruction::I32Load(m(0)));
        f.instruction(&unop);
        f.instruction(&Instruction::I32Store(m(0)));
        f.instruction(&Instruction::LocalGet(SP));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(SP));
        f.instruction(&Instruction::LocalGet(PC));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(PC));
        f.instruction(&Instruction::Br(NOP - 1 - k));
    };
    un_code(&mut f, 14, Instruction::I32Eqz);
    un_code(&mut f, 15, Instruction::I32Clz);
    un_code(&mut f, 16, Instruction::I32Ctz);
    un_code(&mut f, 17, Instruction::I32Popcnt);
    un_code(&mut f, 18, Instruction::I32Extend8S);
    un_code(&mut f, 19, Instruction::I32Extend16S);

    bin_code(&mut f, 20, Instruction::I32Eq);
    bin_code(&mut f, 21, Instruction::I32Ne);
    bin_code(&mut f, 22, Instruction::I32LtS);
    bin_code(&mut f, 23, Instruction::I32LtU);
    bin_code(&mut f, 24, Instruction::I32LeS);
    bin_code(&mut f, 25, Instruction::I32LeU);
    bin_code(&mut f, 26, Instruction::I32GtS);
    bin_code(&mut f, 27, Instruction::I32GtU);
    bin_code(&mut f, 28, Instruction::I32GeS);
    bin_code(&mut f, 29, Instruction::I32GeU);
    bin_code(&mut f, 30, Instruction::I32DivS);
    bin_code(&mut f, 31, Instruction::I32DivU);
    bin_code(&mut f, 32, Instruction::I32RemS);
    bin_code(&mut f, 33, Instruction::I32RemU);
    bin_code(&mut f, 34, Instruction::I32Rotl);
    bin_code(&mut f, 35, Instruction::I32Rotr);

    f.instruction(&Instruction::End); // close dispatch loop
    // every dispatch path leaves via return/br, so the fallthrough past the
    // loop is unreachable; mark it so the i32 result check passes
    f.instruction(&Instruction::Unreachable);
    f.instruction(&Instruction::End); // close function
    f
}

/// XOR-wrap accesses to selected locals and keyed globals so their at-rest
/// values stay encrypted: set encrypts on the way in, get decrypts on the
/// way out, tee does both (the stored copy is keyed, the stack copy plain).
fn var_encrypt_ops<'b>(
    ops: &[Operator<'b>],
    global_keys: &std::collections::HashMap<u32, (i64, bool)>,
    enc_locals: &[(u32, bool)],
    local_key: i64,
) -> Vec<Operator<'b>> {
    if global_keys.is_empty() && enc_locals.is_empty() {
        return ops.to_vec();
    }
    fn push_xor<'b>(out: &mut Vec<Operator<'b>>, is64: bool, key: i64) {
        if is64 {
            out.push(Operator::I64Const { value: key });
            out.push(Operator::I64Xor);
        } else {
            out.push(Operator::I32Const { value: key as i32 });
            out.push(Operator::I32Xor);
        }
    }
    let mut out: Vec<Operator<'b>> = Vec::with_capacity(ops.len());
    // Zero-init fix: wasm locals start at 0, but an encrypted local's stored
    // form of 0 is 0^K. Without this prologue a read-before-write local.get
    // would decrypt the raw 0 into K, corrupting the program (this is what
    // broke strongdb_wasm: rustc emits locals it expects to read as 0).
    for &(idx, is64) in enc_locals {
        if is64 {
            out.push(Operator::I64Const { value: local_key });
        } else {
            out.push(Operator::I32Const { value: local_key as i32 });
        }
        out.push(Operator::LocalSet { local_index: idx });
    }
    for op in ops {
        match op {
            Operator::LocalGet { local_index } => {
                out.push(op.clone());
                if let Some(&(_, is64)) = enc_locals.iter().find(|(i, _)| i == local_index) {
                    push_xor(&mut out, is64, local_key);
                }
            }
            Operator::LocalSet { local_index } => {
                if let Some(&(_, is64)) = enc_locals.iter().find(|(i, _)| i == local_index) {
                    push_xor(&mut out, is64, local_key);
                }
                out.push(op.clone());
            }
            Operator::LocalTee { local_index } => {
                if let Some(&(_, is64)) = enc_locals.iter().find(|(i, _)| i == local_index) {
                    push_xor(&mut out, is64, local_key);
                    out.push(op.clone());
                    push_xor(&mut out, is64, local_key);
                } else {
                    out.push(op.clone());
                }
            }
            Operator::GlobalGet { global_index } => {
                out.push(op.clone());
                if let Some(&(key, is64)) = global_keys.get(global_index) {
                    push_xor(&mut out, is64, key);
                }
            }
            Operator::GlobalSet { global_index } => {
                if let Some(&(key, is64)) = global_keys.get(global_index) {
                    push_xor(&mut out, is64, key);
                }
                out.push(op.clone());
            }
            _ => out.push(op.clone()),
        }
    }
    out
}

fn convert_const_expr(expr: &wasmparser::ConstExpr) -> Result<ConstExpr> {
    let mut ops = expr.get_operators_reader();
    while !ops.eof() {
        let op = ops.read()?;
        match op {
            Operator::I32Const { value } => return Ok(ConstExpr::i32_const(value)),
            Operator::I64Const { value } => return Ok(ConstExpr::i64_const(value)),
            Operator::F32Const { value } => return Ok(ConstExpr::f32_const(f32::from_bits(value.bits()))),
            Operator::F64Const { value } => return Ok(ConstExpr::f64_const(f64::from_bits(value.bits()))),
            Operator::GlobalGet { global_index } => return Ok(ConstExpr::global_get(global_index)),
            Operator::RefNull { hty } => return Ok(ConstExpr::ref_null(convert_heap_type(hty))),
            Operator::RefFunc { function_index } => return Ok(ConstExpr::ref_func(function_index)),
            Operator::End => break,
            _ => {}
        }
    }
    Ok(ConstExpr::i32_const(0))
}

fn extract_offset_value_from_expr(expr: &wasmparser::ConstExpr) -> Result<u32> {
    let mut ops = expr.get_operators_reader();
    while !ops.eof() {
        let op = ops.read()?;
        match op {
            Operator::I32Const { value } => return Ok(value as u32),
            Operator::End => break,
            _ => {}
        }
    }
    Ok(0)
}

fn obfuscate_with_key(data: &[u8], key: u8) -> Vec<u8> {
    data.iter().map(|&byte| byte ^ key).collect()
}

// Create a deobfuscator function for a chunk of segments (single-layer XOR)
fn create_deobfuscator_for_segments(segments: &[DataSegmentInfo], xor_key: u8, _chunk_id: usize) -> Function {
    let mut func = Function::new(vec![(1, ValType::I32)]); // local 0: address counter

    if segments.is_empty() {
        func.instruction(&Instruction::End);
        return func;
    }

    for segment in segments {
        if segment.length == 0 {
            continue;
        }

        let start = segment.offset;
        let end = segment.offset + segment.length;

        func.instruction(&Instruction::I32Const(start as i32));
        func.instruction(&Instruction::LocalSet(0));

        func.instruction(&Instruction::Block(BlockType::Empty));
        func.instruction(&Instruction::Loop(BlockType::Empty));

        func.instruction(&Instruction::LocalGet(0));
        func.instruction(&Instruction::I32Const(end as i32));
        func.instruction(&Instruction::I32GeU);
        func.instruction(&Instruction::BrIf(1));

        func.instruction(&Instruction::LocalGet(0));
        func.instruction(&Instruction::LocalGet(0));
        func.instruction(&Instruction::I32Load8U(MemArg { offset: 0, align: 0, memory_index: 0 }));
        func.instruction(&Instruction::I32Const(xor_key as i32));
        func.instruction(&Instruction::I32Xor);
        func.instruction(&Instruction::I32Store8(MemArg { offset: 0, align: 0, memory_index: 0 }));

        func.instruction(&Instruction::LocalGet(0));
        func.instruction(&Instruction::I32Const(1));
        func.instruction(&Instruction::I32Add);
        func.instruction(&Instruction::LocalSet(0));

        func.instruction(&Instruction::Br(0));
        func.instruction(&Instruction::End);
        func.instruction(&Instruction::End);
    }

    func.instruction(&Instruction::End);
    func
}

// Create multi-layer decryption function for segments
fn create_multilayer_decrypt_function_for_segments(
    segments: &[DataSegmentInfo],
    xor_key: u8,
    roll_increment: u8,
) -> Function {
    let mut func = Function::new(vec![
        (1, ValType::I32), // local 0: current address
        (1, ValType::I32), // local 1: position counter
        (1, ValType::I32), // local 2: rolling key
        (1, ValType::I32), // local 3: temp byte
        (1, ValType::I32), // local 4: segment end
    ]);

    if segments.is_empty() {
        func.instruction(&Instruction::End);
        return func;
    }

    for segment in segments {
        if segment.length == 0 {
            continue;
        }

        let start = segment.offset;
        let end = segment.offset + segment.length;

        // Initialize address
        func.instruction(&Instruction::I32Const(start as i32));
        func.instruction(&Instruction::LocalSet(0));

        // Initialize position
        func.instruction(&Instruction::I32Const(0));
        func.instruction(&Instruction::LocalSet(1));

        // Initialize rolling key
        func.instruction(&Instruction::I32Const(xor_key as i32));
        func.instruction(&Instruction::LocalSet(2));

        // Store end address
        func.instruction(&Instruction::I32Const(end as i32));
        func.instruction(&Instruction::LocalSet(4));

        // Decryption loop
        func.instruction(&Instruction::Block(BlockType::Empty));
        func.instruction(&Instruction::Loop(BlockType::Empty));

        // Check if done
        func.instruction(&Instruction::LocalGet(0));
        func.instruction(&Instruction::LocalGet(4));
        func.instruction(&Instruction::I32GeU);
        func.instruction(&Instruction::BrIf(1));

        // Read byte
        func.instruction(&Instruction::LocalGet(0));
        func.instruction(&Instruction::I32Load8U(MemArg {
            offset: 0,
            align: 0,
            memory_index: 0,
        }));
        func.instruction(&Instruction::LocalSet(3));

        // Layer 3 decrypt: XOR with position
        func.instruction(&Instruction::LocalGet(3));
        func.instruction(&Instruction::LocalGet(1));
        func.instruction(&Instruction::I32Const(0xFF));
        func.instruction(&Instruction::I32And);
        func.instruction(&Instruction::I32Xor);
        func.instruction(&Instruction::LocalSet(3));

        // Layer 2 decrypt: Rolling XOR
        func.instruction(&Instruction::LocalGet(3));
        func.instruction(&Instruction::LocalGet(2));
        func.instruction(&Instruction::I32Xor);
        func.instruction(&Instruction::LocalSet(3));

        // Layer 1 decrypt: Fixed XOR
        func.instruction(&Instruction::LocalGet(3));
        func.instruction(&Instruction::I32Const(xor_key as i32));
        func.instruction(&Instruction::I32Xor);
        func.instruction(&Instruction::LocalSet(3));

        // Store decrypted byte
        func.instruction(&Instruction::LocalGet(0));
        func.instruction(&Instruction::LocalGet(3));
        func.instruction(&Instruction::I32Store8(MemArg {
            offset: 0,
            align: 0,
            memory_index: 0,
        }));

        // Update rolling key
        func.instruction(&Instruction::LocalGet(2));
        func.instruction(&Instruction::I32Const(roll_increment as i32));
        func.instruction(&Instruction::I32Add);
        func.instruction(&Instruction::I32Const(0xFF));
        func.instruction(&Instruction::I32And);
        func.instruction(&Instruction::LocalSet(2));

        // Increment address
        func.instruction(&Instruction::LocalGet(0));
        func.instruction(&Instruction::I32Const(1));
        func.instruction(&Instruction::I32Add);
        func.instruction(&Instruction::LocalSet(0));

        // Increment position
        func.instruction(&Instruction::LocalGet(1));
        func.instruction(&Instruction::I32Const(1));
        func.instruction(&Instruction::I32Add);
        func.instruction(&Instruction::LocalSet(1));

        // Continue loop
        func.instruction(&Instruction::Br(0));
        func.instruction(&Instruction::End); // End loop
        func.instruction(&Instruction::End); // End block
    }

    func.instruction(&Instruction::End);
    func
}

fn convert_val_type(val_type: wasmparser::ValType) -> ValType {
    match val_type {
        wasmparser::ValType::I32 => ValType::I32,
        wasmparser::ValType::I64 => ValType::I64,
        wasmparser::ValType::F32 => ValType::F32,
        wasmparser::ValType::F64 => ValType::F64,
        wasmparser::ValType::V128 => ValType::V128,
        wasmparser::ValType::Ref(ref_type) => ValType::Ref(convert_ref_type(ref_type)),
    }
}

fn convert_ref_type(ref_type: wasmparser::RefType) -> RefType {
    RefType {
        nullable: ref_type.is_nullable(),
        heap_type: convert_heap_type(ref_type.heap_type()),
    }
}

fn convert_heap_type(heap_type: wasmparser::HeapType) -> HeapType {
    use wasmparser::HeapType as WasmHeapType;
    use wasm_encoder::AbstractHeapType as EncoderAbstractHeapType;

    match heap_type {
        WasmHeapType::Concrete(idx) => {
            HeapType::Concrete(idx.as_module_index().unwrap_or(0))
        }
        WasmHeapType::Abstract { shared: _, ty } => {
            use wasmparser::AbstractHeapType;
            let abstract_ty = match ty {
                AbstractHeapType::Func => EncoderAbstractHeapType::Func,
                AbstractHeapType::Extern => EncoderAbstractHeapType::Extern,
                AbstractHeapType::Any => EncoderAbstractHeapType::Any,
                AbstractHeapType::None => EncoderAbstractHeapType::None,
                AbstractHeapType::NoExtern => EncoderAbstractHeapType::NoExtern,
                AbstractHeapType::NoFunc => EncoderAbstractHeapType::NoFunc,
                AbstractHeapType::Eq => EncoderAbstractHeapType::Eq,
                AbstractHeapType::Struct => EncoderAbstractHeapType::Struct,
                AbstractHeapType::Array => EncoderAbstractHeapType::Array,
                AbstractHeapType::I31 => EncoderAbstractHeapType::I31,
                AbstractHeapType::Exn => EncoderAbstractHeapType::Exn,
                AbstractHeapType::NoExn => EncoderAbstractHeapType::NoExn,
                _ => EncoderAbstractHeapType::Func,
            };
            HeapType::Abstract { shared: false, ty: abstract_ty }
        }
    }
}

fn convert_table_type(table_ty: &wasmparser::TableType) -> TableType {
    TableType {
        element_type: convert_ref_type(table_ty.element_type),
        minimum: table_ty.initial,
        maximum: table_ty.maximum,
        shared: false,
        table64: false,
    }
}

fn convert_memory_type(mem_ty: &wasmparser::MemoryType) -> MemoryType {
    MemoryType {
        minimum: mem_ty.initial,
        maximum: mem_ty.maximum,
        memory64: mem_ty.memory64,
        shared: mem_ty.shared,
        page_size_log2: None,
    }
}

fn convert_global_type(global_ty: &wasmparser::GlobalType) -> GlobalType {
    GlobalType {
        val_type: convert_val_type(global_ty.content_type),
        mutable: global_ty.mutable,
        shared: false,
    }
}

fn encode_instruction(function: &mut Function, op: &Operator) -> Result<()> {
    // Delegate to wasm-encoder's full operator mapping. The previous manual
    // match replaced every unlisted operator (SIMD, atomics, tail calls,
    // exception handling, saturating truncations, ...) with Nop, which both
    // changed behavior and broke validation (type-stack mismatch).
    use wasm_encoder::reencode::Reencode;
    let mut reenc = wasm_encoder::reencode::RoundtripReencoder;
    let owned = op.clone();
    let instr = reenc
        .instruction(owned)
        .map_err(|e| anyhow::anyhow!("re-encode operator {:?}: {:?}", op, e))?;
    function.instruction(&instr);
    Ok(())
}

fn convert_block_type(block_ty: wasmparser::BlockType) -> BlockType {
    match block_ty {
        wasmparser::BlockType::Empty => BlockType::Empty,
        wasmparser::BlockType::Type(val_type) => BlockType::Result(convert_val_type(val_type)),
        wasmparser::BlockType::FuncType(idx) => BlockType::FunctionType(idx),
    }
}

fn convert_memarg(memarg: &wasmparser::MemArg) -> MemArg {
    MemArg {
        offset: memarg.offset,
        align: memarg.align.into(),
        memory_index: memarg.memory,
    }
}

// ---------------------------------------------------------------- tests ----
#[cfg(test)]
mod roundtrip_tests {
    use super::*;

    /// wat with an exception tag, a throwing function, SIMD ops, a tail call
    /// and a passive data segment - everything the old hand-written opcode
    /// table dropped (Nop) or lost (tags).
    const EDGE_WAT: &str = r#"
        (module
          (tag $e (param i32))
          (memory 1)
          (data $p "passive")
          (func $thrower (param i32) (result i32)
            (if (i32.gt_s (local.get 0) (i32.const 10))
              (then (throw $e (i32.const 1))))
            (i32.mul (local.get 0) (i32.const 2)))
          (func (export "catching") (param i32) (result i32)
            (block $h (result i32)
              (try_table (result i32) (catch $e $h) (call $thrower (local.get 0)))
              (return)))
          (func $one (result i32) (i32.const 1))
          (func (export "tail") (result i32) (return_call $one))
          (func (export "simd_step") (result i32)
            (i32x4.extract_lane 0
              (i32x4.add (v128.const i32x4 1 2 3 4) (v128.const i32x4 10 20 30 40))))
          (func (export "sat") (param f64) (result i32) (i32.trunc_sat_f64_s (local.get 0)))
          (func (export "use_passive") (result i32)
            (memory.init $p (i32.const 0) (i32.const 0) (i32.const 7))
            (data.drop $p)
            (i32.load8_u (i32.const 0))))
    "#;

    fn wat_to_wasm(wat: &str) -> Vec<u8> {
        wat::parse_str(wat).expect("wat parse")
    }

    fn validate(bytes: &[u8]) {
        wasmparser::Validator::new_with_features(wasmparser::WasmFeatures::all())
            .validate_all(bytes)
            .expect("obfuscated output must validate");
    }

    #[test]
    fn edge_features_roundtrip() {
        let wasm = wat_to_wasm(EDGE_WAT);
        let out = WasmObfuscator::new(Some(42))
            .obfuscate_advanced(&wasm, true, true, true, true, true, true, 3, 8, true, true,
                &std::collections::HashSet::new(), false, 0)
            .expect("obfuscation");
        let (out, _woven) = out;
        validate(&out);
    }

    #[test]
    fn edge_features_no_layers_roundtrip() {
        // no transforms beyond passthrough: output must be near-identical
        let wasm = wat_to_wasm(EDGE_WAT);
        let out = WasmObfuscator::new(Some(7))
            .obfuscate_advanced(&wasm, false, false, false, false, false, false, 0, 5, false, false,
                &std::collections::HashSet::new(), false, 0)
            .expect("obfuscation");
        let (out, _woven) = out;
        validate(&out);
    }

    #[test]
    fn simd_ops_not_nopped() {
        // regression: unlisted operators used to become Nop (invalid stack)
        let wasm = wat_to_wasm(r#"(module (func (export "f") (result i32)
            (i32x4.extract_lane 0 (i32x4.add (v128.const i32x4 1 1 1 1) (v128.const i32x4 2 2 2 2)))))"#);
        let out = WasmObfuscator::new(Some(1))
            .obfuscate_advanced(&wasm, false, true, false, false, false, false, 0, 9, false, false,
                &std::collections::HashSet::new(), false, 0)
            .expect("obfuscation");
        let (out, _woven) = out;
        validate(&out);
        // count: the extract+add must still be there (2 SIMD ops minimum)
        let txt = wasmprinter::print_bytes(&out).unwrap();
        assert!(txt.contains("i32x4.add"), "SIMD op lost: {}", txt);
        assert!(txt.contains("extract_lane"), "SIMD op lost: {}", txt);
    }

    #[test]
    fn tag_section_passthrough() {
        let wasm = wat_to_wasm(r#"(module (tag $e (param i32))
            (func (export "f") (result i32) (i32.const 1)))"#);
        let out = WasmObfuscator::new(Some(3))
            .obfuscate_advanced(&wasm, false, false, false, false, false, false, 0, 5, false, false,
                &std::collections::HashSet::new(), false, 0)
            .expect("obfuscation");
        let (out, _woven) = out;
        validate(&out);
        let txt = wasmprinter::print_bytes(&out).unwrap();
        assert!(txt.contains("(tag"), "tag section dropped: {}", txt);
    }

    #[test]
    fn weave_v2_locals_and_compare_subset() {
        // all-i32 leaf with locals, tee, compares, div/rem, rotates: must be
        // virtualized (woven > 0) and stay valid; the woven body calls the
        // injected interpreter instead of containing i32.add directly.
        let wasm = wat_to_wasm(r#"(module
            (memory (export "memory") 1)
            (func (export "mix") (param i32 i32) (result i32)
                (local i32 i32)
                (local.set 2 (i32.mul (local.get 0) (i32.const 2654435761)))
                (local.set 3 (i32.xor (local.get 2) (local.get 1)))
                (i32.add
                    (i32.rem_u (local.tee 3 (i32.rotl (local.get 3) (i32.const 5))) (i32.const 97))
                    (i32.mul (i32.lt_s (local.get 2) (local.get 3)) (i32.div_s (local.get 0) (i32.const 3)))))
            (func (export "plain") (result i32) (i32.const 7)))"#);
        let (out, woven) = WasmObfuscator::new(Some(7))
            .obfuscate_advanced(&wasm, false, false, false, false, false, false, 0, 5, false, true,
                &std::collections::HashSet::new(), false, 0)
            .expect("obfuscation");
        validate(&out);
        assert!(woven >= 1, "mix() should weave: locals+compare subset");
        if std::env::var_os("EXEOBF_WASM_TEST_DUMP").is_some() {
            std::fs::write(r"C:\temp_obf\ww_woven.wasm", &out).unwrap();
            std::fs::write(r"C:\temp_obf\ww_orig.wasm", &wasm).unwrap();
        }
    }
}
