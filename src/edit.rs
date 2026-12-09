//! AIC/0.2 canonical text and preservation of a caller-declared edit scope.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use crate::diagnostic::Diagnostic;
use crate::ir::{Block, Incoming, Instruction, InstructionKind, Module, TerminatorKind};
use crate::limits::{MAX_IDENTIFIER_BYTES, MAX_SOURCE_BYTES, check_module_budget};
use crate::validate::validate;
use crate::wire::{
    DiagnosticClass, EditContract, EditField, InsertionLocation, InstructionInsertion, Operation,
};

const UNREPRESENTABLE: &str = "E_SERIALIZATION_UNREPRESENTABLE";
const UNSUPPORTED: &str = "E_CAPABILITY_UNSUPPORTED";
const CONFLICT: &str = "E_REQUEST_CONFLICT";
const MISMATCH: &str = "E_PRESERVATION_MISMATCH";

fn aic_identifier(id: &str) -> bool {
    let mut bytes = id.bytes();
    id.len() <= MAX_IDENTIFIER_BYTES
        && bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

fn representable_id(id: &str) -> crate::diagnostic::Result<()> {
    if aic_identifier(id) {
        Ok(())
    } else {
        Err(Diagnostic::global(
            UNREPRESENTABLE,
            "AIC/0.2 identifier must match [a-z][a-z0-9_]{0,62}",
        ))
    }
}

fn instruction_ids(kind: &InstructionKind) -> crate::diagnostic::Result<()> {
    match kind {
        InstructionKind::Const(_) => {}
        InstructionKind::Add { lhs, rhs }
        | InstructionKind::Sub { lhs, rhs }
        | InstructionKind::Eq { lhs, rhs } => {
            representable_id(lhs)?;
            representable_id(rhs)?;
        }
        InstructionKind::Phi { incomings } => {
            for incoming in incomings {
                representable_id(&incoming.block)?;
                representable_id(&incoming.value)?;
            }
        }
    }
    Ok(())
}

fn terminator_ids(kind: &TerminatorKind) -> crate::diagnostic::Result<()> {
    match kind {
        TerminatorKind::Branch { target } => representable_id(target),
        TerminatorKind::BranchIf {
            condition,
            if_true,
            if_false,
        } => {
            representable_id(condition)?;
            representable_id(if_true)?;
            representable_id(if_false)
        }
        TerminatorKind::Return { value } => representable_id(value),
    }
}

fn check_representability(module: &Module) -> crate::diagnostic::Result<()> {
    check_module_budget(module)?;
    representable_id(&module.parameter)?;
    for block in &module.blocks {
        representable_id(&block.id)?;
        for instruction in &block.instructions {
            representable_id(&instruction.id)?;
            instruction_ids(&instruction.kind)?;
        }
        terminator_ids(&block.terminator.kind)?;
    }
    Ok(())
}

/// Canonicalized text is a new artifact. The caller retains the untouched raw
/// bytes and their provenance separately. Validated order is preserved.
pub fn canonical_source(module: &Module) -> crate::diagnostic::Result<String> {
    check_representability(module)?;
    validate(module)?;

    let mut source = String::from("AIC 0.2\n");
    writeln!(source, "fn aic_main(%{}: u64) -> u64 {{", module.parameter)
        .expect("in-memory string write");
    for block in &module.blocks {
        writeln!(source, "^{}:", block.id).expect("in-memory string write");
        for instruction in &block.instructions {
            write!(source, "  %{} = ", instruction.id).expect("in-memory string write");
            match &instruction.kind {
                InstructionKind::Const(value) => {
                    write!(source, "const.u64 {value}").expect("in-memory string write");
                }
                InstructionKind::Add { lhs, rhs }
                | InstructionKind::Sub { lhs, rhs }
                | InstructionKind::Eq { lhs, rhs } => {
                    write!(source, "{} %{lhs}, %{rhs}", opcode(&instruction.kind))
                        .expect("in-memory string write");
                }
                InstructionKind::Phi { incomings } => {
                    source.push_str("phi.u64");
                    for incoming in incomings {
                        write!(source, " [^{}, %{}]", incoming.block, incoming.value)
                            .expect("in-memory string write");
                    }
                }
            }
            source.push('\n');
            check_output_size(&source)?;
        }
        match &block.terminator.kind {
            TerminatorKind::Branch { target } => {
                writeln!(source, "  br ^{target}").expect("in-memory string write");
            }
            TerminatorKind::BranchIf {
                condition,
                if_true,
                if_false,
            } => {
                writeln!(source, "  br.if %{condition}, ^{if_true}, ^{if_false}")
                    .expect("in-memory string write");
            }
            TerminatorKind::Return { value } => {
                writeln!(source, "  ret.u64 %{value}").expect("in-memory string write");
            }
        }
    }
    source.push_str("}\n");
    check_output_size(&source)?;
    Ok(source)
}

fn check_output_size(source: &str) -> crate::diagnostic::Result<()> {
    if source.len() > MAX_SOURCE_BYTES {
        Err(Diagnostic::global(
            UNREPRESENTABLE,
            "canonical AIC/0.2 source exceeds the parser byte capacity",
        ))
    } else {
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct EditError {
    pub code: &'static str,
    pub class: DiagnosticClass,
    pub message: String,
    pub native: Option<Diagnostic>,
    pub subject_id: Option<String>,
    pub field: Option<String>,
}

impl EditError {
    fn new(code: &'static str, class: DiagnosticClass, message: impl Into<String>) -> Self {
        Self {
            code,
            class,
            message: message.into(),
            native: None,
            subject_id: None,
            field: None,
        }
    }

    fn subject(mut self, id: &str, field: &str) -> Self {
        self.subject_id = Some(id.to_owned());
        self.field = Some(field.to_owned());
        self
    }

    fn mismatch(id: &str, field: &str, message: &str) -> Self {
        Self::new(MISMATCH, DiagnosticClass::Conflict, message).subject(id, field)
    }

    fn unsupported(id: &str, field: &str, message: &str) -> Self {
        Self::new(UNSUPPORTED, DiagnosticClass::Unsupported, message).subject(id, field)
    }

    fn conflict(id: &str, field: &str, message: &str) -> Self {
        Self::new(CONFLICT, DiagnosticClass::Conflict, message).subject(id, field)
    }

    fn native(error: Diagnostic) -> Self {
        let class = match error.code {
            "E_LIMIT" => DiagnosticClass::Limit,
            UNREPRESENTABLE | "E_UNSUPPORTED_VERSION" | "E_UNSUPPORTED_OP" => {
                DiagnosticClass::Unsupported
            }
            _ => DiagnosticClass::Invalid,
        };
        let mut failure = Self::new(error.code, class, error.detail.clone());
        failure.native = Some(error);
        failure
    }
}

struct Definitions<'a> {
    blocks: BTreeMap<&'a str, &'a Block>,
    instructions: BTreeMap<&'a str, &'a Instruction>,
    parameter: &'a str,
}

impl<'a> Definitions<'a> {
    fn new(module: &'a Module) -> Result<Self, EditError> {
        let mut blocks = BTreeMap::new();
        let mut instructions = BTreeMap::new();
        for block in &module.blocks {
            if blocks.insert(block.id.as_str(), block).is_some() {
                return Err(EditError::unsupported(
                    &block.id,
                    "id",
                    "duplicate base block identity",
                ));
            }
            for inst in &block.instructions {
                if inst.id == module.parameter
                    || instructions.insert(inst.id.as_str(), inst).is_some()
                {
                    return Err(EditError::unsupported(
                        &inst.id,
                        "id",
                        "duplicate base value identity",
                    ));
                }
                if let InstructionKind::Phi { incomings } = &inst.kind {
                    let mut predecessors = BTreeSet::new();
                    if incomings
                        .iter()
                        .any(|incoming| !predecessors.insert(&incoming.block))
                    {
                        return Err(EditError::unsupported(
                            &inst.id,
                            "incoming",
                            "duplicate Phi predecessor has no stable field identity",
                        ));
                    }
                }
            }
        }
        Ok(Self {
            blocks,
            instructions,
            parameter: &module.parameter,
        })
    }

    fn has_value(&self, id: &str) -> bool {
        id == self.parameter || self.instructions.contains_key(id)
    }
}

#[derive(Default)]
struct Renames {
    values: BTreeMap<String, String>,
    blocks: BTreeMap<String, String>,
}

fn rename_use(map: &BTreeMap<String, String>, id: &mut String) {
    if let Some(new) = map.get(id.as_str()) {
        *id = new.clone();
    }
}

impl Renames {
    fn apply(&self, base: &Module) -> Module {
        let mut expected = base.clone();
        rename_use(&self.values, &mut expected.parameter);
        for block in &mut expected.blocks {
            rename_use(&self.blocks, &mut block.id);
            for inst in &mut block.instructions {
                rename_use(&self.values, &mut inst.id);
                match &mut inst.kind {
                    InstructionKind::Const(_) => {}
                    InstructionKind::Add { lhs, rhs }
                    | InstructionKind::Sub { lhs, rhs }
                    | InstructionKind::Eq { lhs, rhs } => {
                        rename_use(&self.values, lhs);
                        rename_use(&self.values, rhs);
                    }
                    InstructionKind::Phi { incomings } => {
                        for incoming in incomings {
                            rename_use(&self.blocks, &mut incoming.block);
                            rename_use(&self.values, &mut incoming.value);
                        }
                    }
                }
            }
            match &mut block.terminator.kind {
                TerminatorKind::Branch { target } => rename_use(&self.blocks, target),
                TerminatorKind::BranchIf {
                    condition,
                    if_true,
                    if_false,
                } => {
                    rename_use(&self.values, condition);
                    rename_use(&self.blocks, if_true);
                    rename_use(&self.blocks, if_false);
                }
                TerminatorKind::Return { value } => rename_use(&self.values, value),
            }
        }
        expected
    }
}

struct EditScope {
    allowed: BTreeSet<EditField>,
    preserved: BTreeSet<EditField>,
    renames: Renames,
    insertions: BTreeMap<String, InstructionInsertion>,
}

impl EditScope {
    fn read(base: &Definitions<'_>, contract: &EditContract) -> Result<Self, EditError> {
        let mut scope = Self {
            allowed: BTreeSet::new(),
            preserved: BTreeSet::new(),
            renames: Renames::default(),
            insertions: BTreeMap::new(),
        };
        for field in &contract.allowed_changes {
            if field.field == "insert" {
                let (id, insertion) = read_insertion(base, field)?;
                if scope.insertions.insert(id.to_owned(), insertion).is_some() {
                    return Err(EditError::conflict(
                        &field.subject_id,
                        "insert",
                        "duplicate insertion permission for one value id",
                    ));
                }
                continue;
            }
            let field = scope_field(base, field, true)?;
            if !scope.allowed.insert(field.clone()) {
                return Err(EditError::conflict(
                    &field.subject_id,
                    &field.field,
                    "duplicate edit permission",
                ));
            }
        }
        for field in &contract.preserved_conditions {
            let field = scope_field(base, field, false)?;
            if overlaps_preservation(&scope.allowed, &field)
                || (!scope.insertions.is_empty()
                    && field.subject_id == "aic_main"
                    && matches!(field.field.as_str(), "op" | "literal" | "operands" | "id"))
            {
                return Err(EditError::conflict(
                    &field.subject_id,
                    &field.field,
                    "permitted change conflicts with a preserved field",
                ));
            }
            if !scope.preserved.insert(field.clone()) {
                return Err(EditError::conflict(
                    &field.subject_id,
                    &field.field,
                    "duplicate preservation condition",
                ));
            }
        }

        let mut destinations = BTreeSet::new();
        for (old, new) in &contract.rename {
            let (old_ns, from) = rename_identity(old)?;
            let (new_ns, to) = rename_identity(new)?;
            if old_ns != new_ns
                || from == to
                || (old_ns == b'^' && (from == "entry" || to == "entry"))
            {
                return Err(EditError::conflict(
                    old,
                    "id",
                    "rename crosses a namespace, repeats a name, or changes fixed entry",
                ));
            }
            let (exists, occupied, dictionary) = if old_ns == b'%' {
                (
                    base.has_value(from),
                    base.has_value(to),
                    &mut scope.renames.values,
                )
            } else {
                (
                    base.blocks.contains_key(from),
                    base.blocks.contains_key(to),
                    &mut scope.renames.blocks,
                )
            };
            if !exists
                || occupied
                || !destinations.insert((old_ns, to))
                || (old_ns == b'%' && scope.insertions.contains_key(to))
            {
                return Err(EditError::conflict(
                    old,
                    "id",
                    "rename source is missing or destination collides",
                ));
            }
            if scope.preserved.contains(&edit_field(old, "id"))
                || scope.preserved.contains(&edit_field("aic_main", "id"))
                || scope.allowed.contains(&edit_field(old, "delete"))
            {
                return Err(EditError::conflict(
                    old,
                    "id",
                    "rename conflicts with an explicit preservation or deletion",
                ));
            }
            dictionary.insert(from.to_owned(), to.to_owned());
        }
        Ok(scope)
    }

    fn allows(&self, id: &str, field: &str) -> bool {
        self.allowed.contains(&edit_field(id, field))
    }

    fn changed(&self, subject: &str, field: &str, message: &str) -> Result<(), EditError> {
        if self.allows(subject, field) {
            Ok(())
        } else {
            Err(EditError::mismatch(subject, field, message))
        }
    }
}

fn edit_field(id: &str, field: &str) -> EditField {
    EditField {
        subject_id: id.to_owned(),
        field: field.to_owned(),
        insertion: None,
    }
}

fn read_insertion<'a>(
    base: &Definitions<'_>,
    field: &'a EditField,
) -> Result<(&'a str, InstructionInsertion), EditError> {
    let id = field
        .subject_id
        .strip_prefix('%')
        .unwrap_or(&field.subject_id);
    let Some(placement) = &field.insertion else {
        return Err(EditError::unsupported(
            &field.subject_id,
            "insert",
            "insertion requires a block and an explicit location",
        ));
    };
    if !aic_identifier(id) || base.has_value(id) {
        return Err(EditError::conflict(
            &field.subject_id,
            "insert",
            "insertion requires a new AIC value id",
        ));
    }
    let block_id = placement
        .block_id
        .strip_prefix('^')
        .unwrap_or(&placement.block_id);
    let Some(block) = base.blocks.get(block_id) else {
        return Err(EditError::unsupported(
            &field.subject_id,
            "insert",
            "insertion block is absent from the base",
        ));
    };
    let location = match &placement.location {
        InsertionLocation::BeforeInstruction { instruction_id } => {
            let anchor = instruction_id.strip_prefix('%').unwrap_or(instruction_id);
            if !block.instructions.iter().any(|inst| inst.id == anchor) {
                return Err(EditError::unsupported(
                    &field.subject_id,
                    "insert",
                    "insertion anchor is absent from the specified base block",
                ));
            }
            InsertionLocation::BeforeInstruction {
                instruction_id: anchor.to_owned(),
            }
        }
        InsertionLocation::BeforeTerminator {} => InsertionLocation::BeforeTerminator {},
    };
    Ok((
        id,
        InstructionInsertion {
            block_id: block_id.to_owned(),
            location,
        },
    ))
}

fn rename_identity(value: &str) -> Result<(u8, &str), EditError> {
    let contents = value.as_bytes();
    if let [prefix @ (b'%' | b'^'), ..] = contents {
        let name = &value[1..];
        if aic_identifier(name) {
            return Ok((*prefix, name));
        }
    }
    Err(EditError::unsupported(
        value,
        "id",
        "rename requires an explicit %value or ^block identity",
    ))
}

fn scope_field(
    base: &Definitions<'_>,
    field: &EditField,
    allow: bool,
) -> Result<EditField, EditError> {
    let subject = &field.subject_id;
    let name = &field.field;
    if field.insertion.is_some() || name == "insert" {
        return Err(EditError::unsupported(
            subject,
            name,
            "insertion coordinates are only permitted on an allowed insert field",
        ));
    }
    if subject == "aic_main" && name == "block_order" {
        return Ok(field.clone());
    }
    if !allow
        && subject == "aic_main"
        && matches!(
            name.as_str(),
            "op" | "literal" | "operands" | "id" | "cfg" | "target"
        )
    {
        return Ok(field.clone());
    }
    if name == "id" && !allow {
        let (namespace, id) = rename_identity(subject)?;
        if (namespace == b'%' && base.has_value(id))
            || (namespace == b'^' && base.blocks.contains_key(id))
        {
            return Ok(field.clone());
        }
    }
    if name == "return_value" {
        let id = subject.strip_prefix('^').unwrap_or(subject);
        if base
            .blocks
            .get(id)
            .is_some_and(|block| matches!(block.terminator.kind, TerminatorKind::Return { .. }))
        {
            return Ok(edit_field(&format!("^{id}"), name));
        }
    } else {
        let id = subject.strip_prefix('%').unwrap_or(subject);
        if let Some(instruction) = base.instructions.get(id) {
            let supported = match name.as_str() {
                "op" => !allow || binary_operands(&instruction.kind).is_some(),
                "delete" => true,
                "literal" => matches!(instruction.kind, InstructionKind::Const(_)),
                "lhs" | "rhs" => binary_operands(&instruction.kind).is_some(),
                "incoming_order" => matches!(instruction.kind, InstructionKind::Phi { .. }),
                field => match (&instruction.kind, field.rsplit_once('.')) {
                    (InstructionKind::Phi { incomings }, Some((pred, "value"))) => {
                        incomings.iter().any(|entry| entry.block == pred)
                    }
                    (InstructionKind::Phi { .. }, Some((pred, "incoming"))) => {
                        base.blocks.contains_key(pred)
                    }
                    _ => false,
                },
            };
            if supported {
                return Ok(edit_field(&format!("%{id}"), name));
            }
        }
    }
    Err(EditError::unsupported(
        subject,
        name,
        "edit field or structural location is not supported for this base",
    ))
}

fn overlaps_preservation(allowed: &BTreeSet<EditField>, preserved: &EditField) -> bool {
    let subject = &preserved.subject_id;
    if allowed.contains(preserved) || allowed.contains(&edit_field(subject, "delete")) {
        return true;
    }
    if let Some(pred) = preserved.field.strip_suffix(".value") {
        return allowed.contains(&edit_field(subject, &format!("{pred}.incoming")));
    }
    if preserved.field == "incoming_order" && subject.starts_with('%') {
        return allowed
            .range(edit_field(subject, "")..)
            .take_while(|change| &change.subject_id == subject)
            .any(|change| change.field.ends_with(".incoming"));
    }
    if subject != "aic_main" {
        return false;
    }
    allowed.iter().any(|change| match preserved.field.as_str() {
        "op" => matches!(change.field.as_str(), "op" | "delete"),
        "literal" => matches!(change.field.as_str(), "literal" | "delete"),
        "operands" => {
            matches!(
                change.field.as_str(),
                "lhs" | "rhs" | "return_value" | "delete"
            ) || change.field.ends_with(".value")
                || change.field.ends_with(".incoming")
        }
        "id" => change.field == "delete",
        _ => false,
    })
}

fn checked_base(base: &Module, operation: Operation) -> Result<Definitions<'_>, EditError> {
    if operation == Operation::Generate {
        return Err(EditError::unsupported(
            "aic_main",
            "operation",
            "generate does not have an edit base",
        ));
    }
    check_representability(base).map_err(EditError::native)?;
    let definitions = Definitions::new(base)?;
    if let Err(error) = validate(base) {
        // REPAIR must retain the original bad base as the structural comparison
        // reference. These two failures can still be compared using stable IDs.
        if operation != Operation::Repair || !matches!(error.code, "E_DOMINANCE" | "E_PHI") {
            return Err(EditError::native(error));
        }
    }
    Ok(definitions)
}

pub fn validate_contract(
    base: &Module,
    contract: &EditContract,
    operation: Operation,
) -> Result<(), EditError> {
    if contract.base_version != "0.2" {
        return Err(EditError::unsupported(
            "aic_main",
            "base_version",
            "AIC/0.2 edit base version required",
        ));
    }
    let definitions = checked_base(base, operation)?;
    EditScope::read(&definitions, contract)?;
    Ok(())
}

fn opcode(kind: &InstructionKind) -> &'static str {
    match kind {
        InstructionKind::Const(_) => "const.u64",
        InstructionKind::Add { .. } => "add.wrap.u64",
        InstructionKind::Sub { .. } => "sub.wrap.u64",
        InstructionKind::Eq { .. } => "eq.u64",
        InstructionKind::Phi { .. } => "phi.u64",
    }
}

fn binary_operands(kind: &InstructionKind) -> Option<(&str, &str)> {
    match kind {
        InstructionKind::Add { lhs, rhs }
        | InstructionKind::Sub { lhs, rhs }
        | InstructionKind::Eq { lhs, rhs } => Some((lhs, rhs)),
        _ => None,
    }
}

fn by_predecessor(incomings: &[Incoming]) -> BTreeMap<&str, &str> {
    incomings
        .iter()
        .map(|input| (input.block.as_str(), input.value.as_str()))
        .collect()
}

fn compare_phi(
    id: &str,
    old: &[Incoming],
    candidate: &[Incoming],
    original_block_ids: &BTreeMap<&str, &str>,
    scope: &EditScope,
) -> Result<(), EditError> {
    let before = by_predecessor(old);
    let after = by_predecessor(candidate);
    let common_old = old
        .iter()
        .filter(|input| after.contains_key(input.block.as_str()));
    let common_new = candidate
        .iter()
        .filter(|input| before.contains_key(input.block.as_str()));
    if !common_old
        .map(|input| &input.block)
        .eq(common_new.map(|input| &input.block))
    {
        scope.changed(id, "incoming_order", "retained Phi incoming order changed")?;
    }

    for (&predecessor, &value) in &before {
        let original_predecessor = original_block_ids
            .get(predecessor)
            .copied()
            .unwrap_or(predecessor);
        match after.get(predecessor) {
            Some(&candidate_value) if value != candidate_value => scope.changed(
                id,
                &format!("{original_predecessor}.value"),
                "Phi value changed for predecessor",
            )?,
            None => scope.changed(
                id,
                &format!("{original_predecessor}.incoming"),
                "Phi predecessor/value pair was removed",
            )?,
            _ => {}
        }
    }
    for &predecessor in after.keys() {
        if !before.contains_key(predecessor) {
            let original_predecessor = original_block_ids
                .get(predecessor)
                .copied()
                .unwrap_or(predecessor);
            scope.changed(
                id,
                &format!("{original_predecessor}.incoming"),
                "Phi predecessor/value pair was added",
            )?;
        }
    }
    Ok(())
}

fn compare_instruction(
    original_id: &str,
    expected: &InstructionKind,
    actual: &InstructionKind,
    original_block_ids: &BTreeMap<&str, &str>,
    scope: &EditScope,
) -> Result<(), EditError> {
    let subject = format!("%{original_id}");
    if opcode(expected) != opcode(actual) {
        scope.changed(&subject, "op", "instruction opcode changed")?;
    }
    match (expected, actual) {
        (InstructionKind::Const(left), InstructionKind::Const(right)) => {
            if left != right {
                scope.changed(&subject, "literal", "constant literal changed")?;
            }
        }
        (InstructionKind::Phi { incomings: left }, InstructionKind::Phi { incomings: right }) => {
            compare_phi(&subject, left, right, original_block_ids, scope)?;
        }
        _ => {
            let (Some((before_lhs, before_rhs)), Some((after_lhs, after_rhs))) =
                (binary_operands(expected), binary_operands(actual))
            else {
                return Err(EditError::mismatch(
                    &subject,
                    "op",
                    "opcode change altered the operand structure",
                ));
            };
            if before_lhs != after_lhs {
                scope.changed(&subject, "lhs", "left operand changed")?;
            }
            if before_rhs != after_rhs {
                scope.changed(&subject, "rhs", "right operand changed")?;
            }
        }
    }
    Ok(())
}

fn compare_block(
    original: &Block,
    expected: &Block,
    actual: &Block,
    original_block_ids: &BTreeMap<&str, &str>,
    scope: &EditScope,
) -> Result<(), EditError> {
    let after: BTreeMap<_, _> = actual
        .instructions
        .iter()
        .map(|inst| (inst.id.as_str(), inst))
        .collect();
    let before: BTreeSet<_> = expected
        .instructions
        .iter()
        .map(|inst| inst.id.as_str())
        .collect();
    check_insertions(original, actual, &before, scope)?;

    for (prior, inst) in original.instructions.iter().zip(&expected.instructions) {
        if let Some(candidate) = after.get(inst.id.as_str()) {
            compare_instruction(
                &prior.id,
                &inst.kind,
                &candidate.kind,
                original_block_ids,
                scope,
            )?;
        } else {
            scope.changed(
                &format!("%{}", prior.id),
                "delete",
                "instruction was removed from its block",
            )?;
        }
    }

    // Insertions and deletions leave the order of retained instructions intact.
    if !expected
        .instructions
        .iter()
        .filter(|inst| after.contains_key(inst.id.as_str()))
        .map(|inst| &inst.id)
        .eq(actual
            .instructions
            .iter()
            .filter(|inst| before.contains(inst.id.as_str()))
            .map(|inst| &inst.id))
    {
        return Err(EditError::mismatch(
            &format!("^{}", original.id),
            "instruction_order",
            "retained instructions moved",
        ));
    }

    if expected.terminator.kind != actual.terminator.kind {
        let subject = format!("^{}", original.id);
        match (&expected.terminator.kind, &actual.terminator.kind) {
            (TerminatorKind::Return { .. }, TerminatorKind::Return { .. }) => {
                scope.changed(&subject, "return_value", "return operand changed")?;
            }
            _ => {
                return Err(EditError::mismatch(
                    &subject,
                    "terminator",
                    "CFG or terminator changed",
                ));
            }
        }
    }
    Ok(())
}

fn check_insertions(
    original: &Block,
    actual: &Block,
    retained_ids: &BTreeSet<&str>,
    scope: &EditScope,
) -> Result<(), EditError> {
    // A run of new instructions immediately before an anchor occupies the
    // same base position. Accepted new instructions are still fully validated.
    let mut next_retained = None;
    for instruction in actual.instructions.iter().rev() {
        if retained_ids.contains(instruction.id.as_str()) {
            next_retained = Some(instruction.id.as_str());
            continue;
        }
        let Some(permission) = scope.insertions.get(&instruction.id) else {
            return Err(EditError::mismatch(
                &format!("%{}", instruction.id),
                "insert",
                "instruction insertion is not authorized",
            ));
        };
        let anchor = match &permission.location {
            InsertionLocation::BeforeInstruction { instruction_id } => Some(
                scope
                    .renames
                    .values
                    .get(instruction_id)
                    .map_or(instruction_id.as_str(), String::as_str),
            ),
            InsertionLocation::BeforeTerminator {} => None,
        };
        if permission.block_id != original.id || anchor != next_retained {
            return Err(EditError::mismatch(
                &format!("%{}", instruction.id),
                "insert",
                "instruction was inserted outside its declared base position",
            ));
        }
    }
    Ok(())
}

/// Compares affected fields by their unmodified base identity. Selection of the
/// base artifact by version and digest, and request-semantic verdicts, belong
/// to the caller. A successful comparison only proves encoded preservation.
pub fn compare_preservation(
    base: &Module,
    candidate: &Module,
    contract: &EditContract,
    operation: Operation,
) -> Result<(), EditError> {
    if contract.base_version != "0.2" {
        return Err(EditError::unsupported(
            "aic_main",
            "base_version",
            "AIC/0.2 edit base version required",
        ));
    }
    let definitions = checked_base(base, operation)?;
    let scope = EditScope::read(&definitions, contract)?;
    check_representability(candidate).map_err(EditError::native)?;
    // This validation also rules out a deletion that leaves uses of its value.
    validate(candidate).map_err(EditError::native)?;

    let expected = scope.renames.apply(base);
    if expected.parameter != candidate.parameter {
        return Err(EditError::mismatch(
            &format!("%{}", base.parameter),
            "id",
            "parameter identity changed outside the requested rename",
        ));
    }
    if expected.blocks.len() != candidate.blocks.len() {
        return Err(EditError::mismatch("aic_main", "cfg", "block set changed"));
    }
    let original_block_ids: BTreeMap<_, _> = base
        .blocks
        .iter()
        .zip(&expected.blocks)
        .map(|(original, renamed)| (renamed.id.as_str(), original.id.as_str()))
        .collect();
    let actual_blocks: BTreeMap<_, _> = candidate
        .blocks
        .iter()
        .map(|b| (b.id.as_str(), b))
        .collect();

    for (original, block) in base.blocks.iter().zip(&expected.blocks) {
        let Some(actual) = actual_blocks.get(block.id.as_str()) else {
            return Err(EditError::mismatch(
                &format!("^{}", original.id),
                "id",
                "block identity changed outside the requested rename",
            ));
        };
        compare_block(original, block, actual, &original_block_ids, &scope)?;
    }
    if !expected
        .blocks
        .iter()
        .map(|block| &block.id)
        .eq(candidate.blocks.iter().map(|block| &block.id))
    {
        scope.changed("aic_main", "block_order", "block declaration order changed")?;
    }
    Ok(())
}
