//! Serialises the initial payload in the binary format used by the challenge script.
//!
//! The script writes payload properties through the VM's object interface, then passes the
//! object to a serialiser defined by the initial program. The serialiser emits a fixed schema:
//! a short header, one presence byte and a fixed-width or length-prefixed value for each of 57
//! slots, and a footer containing the page language.

use anyhow::{Context, Result, bail, ensure};
use indexmap::IndexSet;

use crate::challenge::payload::Field;
use crate::challenge::state::ScriptState;
use crate::js::{JsObject, JsValue, Payload};

const PREFIX: [u8; 11] = [1, 0, 0, 0, 0, 0, 0, 0, 161, 0, 0];
const TRAILER: [u8; 47] = [
    242, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];
const FIELD_COUNT: usize = 51;
const TEMPLATE_FIELD_COUNT: usize = 47;
const LOCALE_FIELD: usize = 21;
const DEFAULT_LOCALE: &str = "en-us";

#[derive(Clone, Copy)]
enum SlotKind {
    String,
    U8,
    U32,
    U64,
    Dynamic,
}

use SlotKind::{Dynamic, String as Text, U8, U32, U64};

/// The payload's fixed wire slots, in order. Each entry names the payload field index and
/// encoding stored in that slot; `None` slots are always zero.
const SLOTS: [Option<(usize, SlotKind)>; 57] = [
    Some((37, U32)),
    None,
    Some((41, U64)),
    Some((38, U32)),
    Some((29, Text)),
    Some((30, Text)),
    Some((16, Text)),
    Some((35, U64)),
    Some((46, Dynamic)),
    Some((39, U32)),
    Some((33, Text)),
    Some((9, Text)),
    Some((0, Text)),
    Some((28, Text)),
    None,
    Some((4, Text)),
    Some((7, U64)),
    Some((5, U64)),
    Some((24, Text)),
    Some((49, U64)),
    None,
    None,
    Some((36, U32)),
    Some((22, Text)),
    None,
    Some((43, U64)),
    None,
    Some((47, Dynamic)),
    Some((31, Text)),
    Some((42, U64)),
    None,
    Some((48, Dynamic)),
    Some((8, U8)),
    None,
    Some((40, U64)),
    None,
    Some((11, U8)),
    None,
    Some((50, Dynamic)),
    Some((2, U8)),
    Some((44, U64)),
    Some((23, Text)),
    Some((6, U64)),
    None,
    None,
    Some((32, Text)),
    Some((1, Text)),
    Some((25, Text)),
    Some((10, Text)),
    Some((15, Text)),
    None,
    None,
    None,
    Some((34, U64)),
    None,
    Some((45, Text)),
    Some((3, U8)),
];

/// Maps each wire field index to the payload property holding it.
pub(crate) struct FieldSlots {
    names: [Option<String>; FIELD_COUNT],
    known: IndexSet<String>,
}

impl FieldSlots {
    /// Assigns the template fields their script positions and the sender's fields their
    /// appended positions.
    pub(crate) fn from_parts(fields: &[Field], state: &ScriptState) -> Result<Self> {
        ensure!(
            fields.len() <= TEMPLATE_FIELD_COUNT,
            "binary payload template has {} fields, expected at most {TEMPLATE_FIELD_COUNT}",
            fields.len()
        );
        let mut names: [Option<String>; FIELD_COUNT] = std::array::from_fn(|_| None);
        for (index, field) in fields.iter().enumerate() {
            names[index] = Some(field.name.clone());
        }
        if let Some(timing) = &state.timing {
            names[47] = Some(timing.option.clone());
        }
        if let Some(log) = &state.post_log {
            names[48] = Some(log.option.clone());
        }
        if let Some(elapsed) = &state.elapsed {
            names[49] = Some(elapsed.key.clone());
        }

        let log_key = state.post_log.as_ref().map(|log| log.option.as_str());
        let mut forwarded = state
            .forwarded
            .iter()
            .filter(|key| Some(key.as_str()) != log_key);
        if let Some(key) = forwarded.next() {
            ensure!(
                forwarded.next().is_none(),
                "the binary payload schema holds one forwarded option"
            );
            names[50] = Some(key.clone());
        }

        let known = names.iter().flatten().cloned().collect();
        Ok(Self { names, known })
    }

    fn name(&self, index: usize) -> Option<&str> {
        self.names[index].as_deref()
    }
}

/// Serialises `payload` into the binary representation the challenge script's serialiser emits.
pub(crate) fn serialize(payload: &Payload, slots: &FieldSlots) -> Result<Vec<u8>> {
    for key in payload.keys() {
        ensure!(
            slots.known.contains(key),
            "payload field {key} is not in the binary payload schema"
        );
    }

    let locale = slots
        .name(LOCALE_FIELD)
        .and_then(|name| payload.get(name))
        .and_then(JsValue::as_str)
        .unwrap_or(DEFAULT_LOCALE);

    let mut out = Vec::new();
    out.extend_from_slice(&PREFIX);
    for slot in SLOTS {
        let value = slot.and_then(|(field, kind)| {
            let name = slots.name(field)?;
            let value = payload.get(name)?;
            (!value.is_undefined()).then_some((kind, value))
        });
        let Some((kind, value)) = value else {
            out.push(0);
            continue;
        };
        out.push(1);
        match kind {
            Text => write_string(
                &mut out,
                value
                    .as_str()
                    .context("binary string field is not a string")?,
            )?,
            U8 => out.push(byte(value)?),
            U32 => out.extend_from_slice(&u32::try_from(unsigned(value)?)?.to_le_bytes()),
            U64 => out.extend_from_slice(&unsigned(value)?.to_le_bytes()),
            Dynamic => write_dynamic(&mut out, value)?,
        }
    }
    out.extend_from_slice(&TRAILER);
    write_string(&mut out, locale)?;
    out.extend_from_slice(&[0, 0, 0]);
    Ok(out)
}

fn write_string(out: &mut Vec<u8>, text: &str) -> Result<()> {
    let length = u16::try_from(text.len()).context("binary payload string is too long")?;
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

fn byte(value: &JsValue) -> Result<u8> {
    match value {
        JsValue::Bool(value) => Ok(u8::from(*value)),
        JsValue::Number(_) => {
            u8::try_from(unsigned(value)?).context("binary byte field is out of range")
        }
        _ => bail!("binary byte field is not a number or boolean"),
    }
}

fn unsigned(value: &JsValue) -> Result<u64> {
    value
        .as_u64()
        .context("binary integer field is not a nonnegative integer")
}

fn write_dynamic(out: &mut Vec<u8>, value: &JsValue) -> Result<()> {
    match value {
        JsValue::String(text) => {
            out.push(5);
            write_string(out, text)
        }
        JsValue::Number(number) if number.fract() == 0.0 => {
            let integer = i32::try_from(*number as i64).ok();
            if let (Some(integer), true) = (
                integer,
                (f64::from(i32::MIN)..=f64::from(i32::MAX)).contains(number),
            ) {
                out.push(3);
                out.extend_from_slice(&integer.to_le_bytes());
                Ok(())
            } else {
                write_double(out, *number)
            }
        }
        JsValue::Number(number) => write_double(out, *number),
        JsValue::Array(values) => {
            let count = u16::try_from(values.len()).context("binary payload array is too long")?;
            out.push(8);
            out.extend_from_slice(&count.to_le_bytes());
            for value in values {
                write_dynamic(out, value)?;
            }
            Ok(())
        }
        JsValue::Object(properties) => {
            out.push(10);
            write_object(out, properties)
        }
        JsValue::Undefined => bail!("undefined dynamic payload value"),
        JsValue::Null => bail!("null dynamic payload value"),
        JsValue::Bool(_) => bail!("boolean dynamic payload value"),
    }
}

fn write_double(out: &mut Vec<u8>, number: f64) -> Result<()> {
    ensure!(number.is_finite(), "binary payload number is not finite");
    out.push(4);
    out.extend_from_slice(&number.to_le_bytes());
    Ok(())
}

fn write_object(out: &mut Vec<u8>, properties: &JsObject) -> Result<()> {
    for value in properties.values() {
        if value.is_undefined() {
            out.push(0);
            continue;
        }
        out.push(1);
        write_dynamic(out, value)?;
    }
    Ok(())
}
