//! Isolated, explicitly selected AIC-J/0.2-candidate.1 codec.
//!
//! The decoder preserves raw JSON positions while mapping to common AIC IR.
//! Callers retain the original bytes separately from any canonical encoding.
//! The normal AIC/0.2 compile entry does not call this module.

use std::collections::BTreeMap;

use serde::de::IgnoredAny;
use serde_json::{Value as Json, json};

use crate::diagnostic::{Diagnostic, Result, Span};
use crate::ir::{
    Block, Incoming, Instruction, InstructionKind, Module, Terminator, TerminatorKind,
};
use crate::limits::{MAX_IDENTIFIER_BYTES, MAX_SOURCE_BYTES, check_budget, check_module_budget};
use crate::wire;

pub const FORMAT_ID: &str = "AIC-J";
pub const VERSION: &str = "0.2-candidate.1";
const FORMAT_MARKER: &str = "AIC-J/0.2-candidate.1";
pub const CARD: &[u8] = include_bytes!("aic-j-0.2-candidate.1-card.txt");
pub const SCHEMA: &[u8] = include_bytes!("aic-j-0.2-candidate.1.schema.json");
pub const CODEC: &[u8] = include_bytes!("candidate.rs");

/// Check candidate syntax and shared capacity. Executable semantics are
/// still subject to the ordinary AIC validator in the caller.
pub fn decode(raw: &[u8]) -> Result<Module> {
    check_budget(raw.len(), MAX_SOURCE_BYTES, "source bytes", None)?;
    let document = Document::new(raw);
    if let Err(error) = std::str::from_utf8(raw) {
        return Err(Diagnostic::at(
            "E_ENCODING",
            document.span(error.valid_up_to()),
            "candidate input is not valid UTF-8",
        ));
    }
    // The shared visitor rejects duplicate keys before any nested object
    // can turn into a first- or last-wins map. The byte views below are used
    // only after that whole-document syntax check.
    wire::decode::<Json>(raw).map_err(|error| {
        let span = if error.line() > 0 {
            Span::new(error.line(), error.column().max(1))
        } else {
            document.span(0)
        };
        Diagnostic::at(
            "E_SYNTAX",
            span,
            "invalid candidate JSON or duplicate object key",
        )
    })?;

    let outer = document.locate(0)?.object()?;
    outer.require(&["format", "function"])?;
    let format = outer.field("format")?;
    if format.text()? != FORMAT_MARKER {
        return Err(format.error(
            "E_UNSUPPORTED_VERSION",
            "only AIC-J/0.2-candidate.1 is supported",
        ));
    }
    let function = outer.field("function")?.object()?;
    function.require(&["name", "params", "result", "blocks"])?;
    function.field("name")?.literal("aic_main")?;
    function.field("result")?.literal("u64")?;

    let params = function.field("params")?;
    let entries = params.array()?;
    let [parameter] = entries.as_slice() else {
        return Err(params.error("E_SYNTAX", "expected exactly one parameter"));
    };
    let parameter = parameter.object()?;
    parameter.require(&["id", "type"])?;
    parameter.field("type")?.literal("u64")?;
    let parameter_id = parameter.field("id")?;

    let blocks = function.field("blocks")?;
    let declarations = blocks.array()?;
    if declarations.is_empty() {
        return Err(blocks.error("E_CFG", "expected at least one block"));
    }
    let module = Module {
        parameter: parameter_id.identifier()?,
        parameter_span: parameter_id.span(),
        blocks: declarations
            .into_iter()
            .map(decode_block)
            .collect::<Result<_>>()?,
    };
    if module.blocks[0].id != "entry" {
        return Err(Diagnostic::at(
            "E_CFG",
            module.blocks[0].span,
            "first block must be entry",
        ));
    }
    check_module_budget(&module)?;
    Ok(module)
}

fn decode_block(raw: Location<'_>) -> Result<Block> {
    let block = raw.object()?;
    block.require(&["id", "ops", "term"])?;
    let id = block.field("id")?;
    Ok(Block {
        id: id.identifier()?,
        span: id.span(),
        instructions: block
            .field("ops")?
            .array()?
            .into_iter()
            .map(decode_instruction)
            .collect::<Result<_>>()?,
        terminator: decode_terminator(block.field("term")?)?,
    })
}

fn decode_instruction(raw: Location<'_>) -> Result<Instruction> {
    let instruction = raw.object()?;
    let operation = instruction.field("op")?;
    let opcode = operation.text()?;
    let kind = match opcode.as_str() {
        "const.u64" => {
            instruction.require(&["id", "op", "value"])?;
            let value = instruction.field("value")?;
            let number = wire::parse_decimal(&value.text()?)
                .ok_or_else(|| value.error("E_SYNTAX", "expected canonical u64 decimal string"))?;
            InstructionKind::Const(number)
        }
        "add.wrap.u64" | "sub.wrap.u64" | "eq.u64" => {
            instruction.require(&["id", "op", "args"])?;
            let args = instruction.field("args")?;
            let values = args.array()?;
            let [lhs, rhs] = values.as_slice() else {
                return Err(args.error("E_SYNTAX", "expected exactly two operands"));
            };
            let lhs = lhs.identifier()?;
            let rhs = rhs.identifier()?;
            match opcode.as_str() {
                "add.wrap.u64" => InstructionKind::Add { lhs, rhs },
                "sub.wrap.u64" => InstructionKind::Sub { lhs, rhs },
                _ => InstructionKind::Eq { lhs, rhs },
            }
        }
        "phi.u64" => {
            instruction.require(&["id", "op", "incoming"])?;
            let incoming = instruction.field("incoming")?;
            let values = incoming.array()?;
            if values.is_empty() {
                return Err(incoming.error("E_SYNTAX", "Phi requires at least one incoming edge"));
            }
            InstructionKind::Phi {
                incomings: values
                    .into_iter()
                    .map(decode_incoming)
                    .collect::<Result<_>>()?,
            }
        }
        _ => return Err(operation.error("E_UNSUPPORTED_OP", "unsupported candidate instruction")),
    };
    Ok(Instruction {
        id: instruction.field("id")?.identifier()?,
        kind,
        span: operation.span(),
    })
}

fn decode_incoming(raw: Location<'_>) -> Result<Incoming> {
    let incoming = raw.object()?;
    incoming.require(&["block", "value"])?;
    let block = incoming.field("block")?;
    Ok(Incoming {
        block: block.identifier()?,
        value: incoming.field("value")?.identifier()?,
        span: block.span(),
    })
}

fn decode_terminator(raw: Location<'_>) -> Result<Terminator> {
    let terminator = raw.object()?;
    let operation = terminator.field("op")?;
    let kind = match operation.text()?.as_str() {
        "br" => {
            terminator.require(&["op", "target"])?;
            TerminatorKind::Branch {
                target: terminator.field("target")?.identifier()?,
            }
        }
        "br.if" => {
            terminator.require(&["op", "condition", "true", "false"])?;
            TerminatorKind::BranchIf {
                condition: terminator.field("condition")?.identifier()?,
                if_true: terminator.field("true")?.identifier()?,
                if_false: terminator.field("false")?.identifier()?,
            }
        }
        "ret.u64" => {
            terminator.require(&["op", "value"])?;
            TerminatorKind::Return {
                value: terminator.field("value")?.identifier()?,
            }
        }
        _ => return Err(operation.error("E_UNSUPPORTED_OP", "unsupported candidate terminator")),
    };
    Ok(Terminator {
        kind,
        span: operation.span(),
    })
}

/// Produce canonical candidate bytes from a representable, valid common IR.
pub fn encode(module: &Module) -> Result<Vec<u8>> {
    crate::validate(module)?;
    let parameter = check_identifier(&module.parameter, module.parameter_span)?;
    let mut blocks = Vec::with_capacity(module.blocks.len());
    for block in &module.blocks {
        let ops = block
            .instructions
            .iter()
            .map(encode_instruction)
            .collect::<Result<Vec<_>>>()?;
        blocks.push(json!({
            "id": check_identifier(&block.id, block.span)?,
            "ops": ops,
            "term": encode_terminator(&block.terminator)?,
        }));
    }
    let mut document = json!({
        "format": FORMAT_MARKER,
        "function": {
            "name": "aic_main",
            "params": [{"id": parameter, "type": "u64"}],
            "result": "u64",
            "blocks": blocks,
        },
    });
    // Also impose ASCII key order if Cargo ever unifies the optional
    // serde_json preserve_order feature into this build.
    document.sort_all_objects();
    let encoded = serde_json::to_vec(&document)
        .map_err(|_| Diagnostic::global("E_OUTPUT", "could not encode candidate IR"))?;
    check_budget(
        encoded.len(),
        MAX_SOURCE_BYTES,
        "candidate canonical bytes",
        None,
    )?;
    Ok(encoded)
}

fn encode_instruction(instruction: &Instruction) -> Result<Json> {
    let id = check_identifier(&instruction.id, instruction.span)?;
    let binary = |op: &str, lhs: &str, rhs: &str| -> Result<Json> {
        Ok(json!({
            "id": id, "op": op,
            "args": [
                check_identifier(lhs, instruction.span)?,
                check_identifier(rhs, instruction.span)?,
            ],
        }))
    };
    match &instruction.kind {
        InstructionKind::Const(value) => Ok(json!({
            "id": id, "op": "const.u64", "value": value.to_string(),
        })),
        InstructionKind::Add { lhs, rhs } => binary("add.wrap.u64", lhs, rhs),
        InstructionKind::Sub { lhs, rhs } => binary("sub.wrap.u64", lhs, rhs),
        InstructionKind::Eq { lhs, rhs } => binary("eq.u64", lhs, rhs),
        InstructionKind::Phi { incomings } => {
            let incoming = incomings
                .iter()
                .map(|edge| -> Result<Json> {
                    Ok(json!({
                        "block": check_identifier(&edge.block, edge.span)?,
                        "value": check_identifier(&edge.value, edge.span)?,
                    }))
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(json!({ "id": id, "op": "phi.u64", "incoming": incoming }))
        }
    }
}

fn encode_terminator(terminator: &Terminator) -> Result<Json> {
    let span = terminator.span;
    Ok(match &terminator.kind {
        TerminatorKind::Branch { target } => json!({
            "op": "br", "target": check_identifier(target, span)?,
        }),
        TerminatorKind::BranchIf {
            condition,
            if_true,
            if_false,
        } => json!({
            "op": "br.if",
            "condition": check_identifier(condition, span)?,
            "true": check_identifier(if_true, span)?,
            "false": check_identifier(if_false, span)?,
        }),
        TerminatorKind::Return { value } => json!({
            "op": "ret.u64", "value": check_identifier(value, span)?,
        }),
    })
}

fn check_identifier(name: &str, span: Span) -> Result<&str> {
    let mut bytes = name.bytes();
    if name.len() <= MAX_IDENTIFIER_BYTES
        && bytes.next().is_some_and(|first| first.is_ascii_lowercase())
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    {
        return Ok(name);
    }
    Err(Diagnostic::at(
        "E_SYNTAX",
        span,
        "identifier is not representable in AIC-J",
    ))
}

struct Document<'a> {
    raw: &'a [u8],
    lines: Vec<usize>,
}

impl<'a> Document<'a> {
    fn new(raw: &'a [u8]) -> Self {
        let lines = std::iter::once(0)
            .chain(
                raw.iter()
                    .enumerate()
                    .filter(|(_, byte)| **byte == b'\n')
                    .map(|(index, _)| index + 1),
            )
            .collect();
        Self { raw, lines }
    }

    fn span(&self, position: usize) -> Span {
        let line = self.lines.partition_point(|start| *start <= position);
        Span::new(line, position - self.lines[line - 1] + 1)
    }

    fn skip_space(&self, mut position: usize) -> usize {
        while self
            .raw
            .get(position)
            .is_some_and(|byte| matches!(*byte, b' ' | b'\t' | b'\r' | b'\n'))
        {
            position += 1;
        }
        position
    }

    fn locate(&'a self, position: usize) -> Result<Location<'a>> {
        let start = self.skip_space(position);
        let mut tokens =
            serde_json::Deserializer::from_slice(&self.raw[start..]).into_iter::<IgnoredAny>();
        match tokens.next() {
            Some(Ok(_)) => Ok(Location {
                document: self,
                start,
                end: start + tokens.byte_offset(),
            }),
            _ => Err(Diagnostic::at(
                "E_SYNTAX",
                self.span(start),
                "expected candidate JSON value",
            )),
        }
    }

    fn punctuation(&self, position: usize, byte: u8) -> Result<usize> {
        let position = self.skip_space(position);
        if self.raw.get(position) == Some(&byte) {
            return Ok(position + 1);
        }
        Err(Diagnostic::at(
            "E_SYNTAX",
            self.span(position),
            "unexpected candidate JSON delimiter",
        ))
    }
}

#[derive(Clone, Copy)]
struct Location<'a> {
    document: &'a Document<'a>,
    start: usize,
    end: usize,
}

impl<'a> Location<'a> {
    fn span(self) -> Span {
        self.document.span(self.start)
    }

    fn error(self, code: &'static str, message: &'static str) -> Diagnostic {
        Diagnostic::at(code, self.span(), message)
    }

    fn text(self) -> Result<String> {
        serde_json::from_slice(&self.document.raw[self.start..self.end])
            .map_err(|_| self.error("E_SYNTAX", "expected candidate JSON string"))
    }

    fn literal(self, expected: &str) -> Result<()> {
        if self.text()? == expected {
            return Ok(());
        }
        Err(Diagnostic::at(
            "E_SYNTAX",
            self.span(),
            format!("expected fixed string {expected}"),
        ))
    }

    fn identifier(self) -> Result<String> {
        let id = self.text()?;
        check_identifier(&id, self.span())?;
        Ok(id)
    }

    fn object(self) -> Result<Fields<'a>> {
        let doc = self.document;
        let mut next = doc.punctuation(self.start, b'{')?;
        let mut values = BTreeMap::new();
        while doc.skip_space(next) < self.end - 1 {
            let key = doc.locate(next)?;
            let value = doc.locate(doc.punctuation(key.end, b':')?)?;
            if values.insert(key.text()?, (key, value)).is_some() {
                return Err(key.error("E_SYNTAX", "duplicate candidate field"));
            }
            next = doc.skip_space(value.end);
            if next < self.end - 1 {
                next = doc.punctuation(next, b',')?;
            }
        }
        Ok(Fields {
            whole: self,
            values,
        })
    }

    fn array(self) -> Result<Vec<Location<'a>>> {
        let doc = self.document;
        let mut next = doc.punctuation(self.start, b'[')?;
        let mut values = Vec::new();
        while doc.skip_space(next) < self.end - 1 {
            let value = doc.locate(next)?;
            values.push(value);
            next = doc.skip_space(value.end);
            if next < self.end - 1 {
                next = doc.punctuation(next, b',')?;
            }
        }
        Ok(values)
    }
}

struct Fields<'a> {
    whole: Location<'a>,
    values: BTreeMap<String, (Location<'a>, Location<'a>)>,
}

impl<'a> Fields<'a> {
    fn require(&self, names: &[&str]) -> Result<()> {
        for (name, &(key, _)) in &self.values {
            if !names.contains(&name.as_str()) {
                return Err(key.error("E_SYNTAX", "unknown candidate field"));
            }
        }
        for &name in names {
            self.field(name)?;
        }
        Ok(())
    }

    fn field(&self, name: &str) -> Result<Location<'a>> {
        self.values
            .get(name)
            .map(|&(_, value)| value)
            .ok_or_else(|| {
                Diagnostic::at(
                    "E_SYNTAX",
                    self.whole.span(),
                    format!("missing candidate field {name}"),
                )
            })
    }
}
