//! Recognition of the binary operator dispatcher used by newer builds.
//!
//! Handlers decode operator instructions through a small wrapper that calls a switch mapping
//! operation codes to JavaScript operators. Evaluating the wrapper on symbolic operands branches
//! over every type test, so the mapping is evaluated directly instead.

use oxc::ast::ast::{Expression, Function, Statement};
use oxc::ast_visit::{Visit, walk};
use oxc::semantic::SymbolId;
use oxc::syntax::operator::BinaryOperator;

use super::super::value::Value;
use super::semantics;
use crate::js::ast::Script;
use crate::vm::{HashMap, convert, extract};

/// Operation codes mapped to the JavaScript operators they implement.
#[derive(Clone)]
pub(crate) struct Operators {
    codes: HashMap<u8, BinaryOperator>,
}

impl Operators {
    /// Recognizes the operator dispatcher beside the VM class, using `functions`.
    pub(super) fn recognize<'a>(
        script: Script<'a>,
        functions: &HashMap<SymbolId, &'a Function<'a>>,
    ) -> Option<(SymbolId, Self)> {
        for (&symbol, function) in functions {
            if let Some(codes) = operation_codes(script, function) {
                return Some((symbol, Self { codes }));
            }
        }
        None
    }

    /// Finds the dispatcher function that calls the code map.
    pub(super) fn find<'a>(
        script: Script<'a>,
        functions: &HashMap<SymbolId, &'a Function<'a>>,
        map: SymbolId,
    ) -> Option<&'a Function<'a>> {
        let mut found = None;
        for function in functions.values() {
            if extract::parameter_count(&function.params) != 3 {
                continue;
            }
            let mut calls = Calls {
                script,
                target: map,
                found: false,
            };
            for statement in &function.body.as_ref()?.statements {
                calls.visit_statement(statement);
            }
            if !calls.found {
                continue;
            }
            let parameters = extract::parameters(&function.params)?;
            if has_discriminant_switch(script, function, parameters[0].symbol_id()) {
                if found.is_some() {
                    return None;
                }
                found = Some(*function);
            }
        }
        found
    }

    /// Applies the operator with a concrete operation code.
    pub(super) fn call<'ast>(&self, arguments: &[Value<'ast>]) -> Option<Value<'ast>> {
        let [Value::Number(code), left, right] = arguments else {
            return None;
        };
        let operator = *self.codes.get(&convert::byte(*code)?)?;
        if !left.contains_symbolic() && !right.contains_symbolic() {
            return None;
        }
        Some(semantics::binary_value(
            operator,
            left.clone(),
            right.clone(),
        ))
    }
}

/// Reads the switch that maps operation codes to binary operators.
fn operation_codes(
    script: Script<'_>,
    function: &Function<'_>,
) -> Option<HashMap<u8, BinaryOperator>> {
    if extract::parameter_count(&function.params) != 3 {
        return None;
    }
    let parameters = extract::parameters(&function.params)?;
    let body = function.body.as_ref()?;
    let [Statement::SwitchStatement(switch)] = body.statements.as_slice() else {
        return None;
    };
    let discriminant = switch.discriminant.without_parentheses();
    let Expression::Identifier(discriminant) = discriminant else {
        return None;
    };
    if script.symbol(discriminant) != Some(parameters[0].symbol_id()) {
        return None;
    }
    let mut codes = HashMap::default();
    for case in &switch.cases {
        let Some(test) = &case.test else {
            continue;
        };
        let Expression::NumericLiteral(code) = test.without_parentheses() else {
            return None;
        };
        let [Statement::ReturnStatement(statement)] = case.consequent.as_slice() else {
            return None;
        };
        let Some(argument) = &statement.argument else {
            return None;
        };
        let Expression::BinaryExpression(binary) = argument.without_parentheses() else {
            return None;
        };
        let [Expression::Identifier(left), Expression::Identifier(right)] = [
            binary.left.without_parentheses(),
            binary.right.without_parentheses(),
        ] else {
            return None;
        };
        let left = script.symbol(left)?;
        let right = script.symbol(right)?;
        let operands = [parameters[1].symbol_id(), parameters[2].symbol_id()];
        if !((left == operands[0] && right == operands[1])
            || (left == operands[1] && right == operands[0]))
        {
            return None;
        }
        codes.insert(convert::byte(code.value)?, binary.operator);
    }
    (!codes.is_empty()).then_some(codes)
}

struct Calls<'a> {
    script: Script<'a>,
    target: SymbolId,
    found: bool,
}

impl<'a> Visit<'a> for Calls<'a> {
    fn visit_call_expression(&mut self, call: &oxc::ast::ast::CallExpression<'a>) {
        if let Expression::Identifier(callee) = call.callee.without_parentheses()
            && self.script.symbol(callee) == Some(self.target)
        {
            self.found = true;
        }
        if !self.found {
            walk::walk_call_expression(self, call);
        }
    }
}

fn has_discriminant_switch(
    script: Script<'_>,
    function: &Function<'_>,
    parameter: SymbolId,
) -> bool {
    let Some(body) = &function.body else {
        return false;
    };
    body.statements.iter().any(|statement| {
        let Statement::SwitchStatement(switch) = statement else {
            return false;
        };
        let Expression::Identifier(name) = switch.discriminant.without_parentheses() else {
            return false;
        };
        script.symbol(name) == Some(parameter)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::js::ast::ParsedScript;
    use crate::vm::Term;
    use crate::vm::extract::functions;

    #[test]
    fn recognizes_operator_table_and_dispatcher() {
        let source = "function map(op, a, b) { switch (op) { case 159: return a + b; case 23: return b === a; default: throw new TypeError(); } } function dispatch(op, a, b) { if (typeof a === 'number' && typeof b === 'number') return map(op, a, b); switch (op) { case 159: return a + b; default: throw new TypeError(); } }";
        let parsed = ParsedScript::parse("t", source).expect("source parses");
        let script = parsed.script();
        let functions = functions(&script.program.body);
        let (map, operators) = Operators::recognize(script, &functions).expect("operator table");
        assert_eq!(operators.codes.get(&159), Some(&BinaryOperator::Addition));
        assert_eq!(
            operators.codes.get(&23),
            Some(&BinaryOperator::StrictEquality)
        );
        let dispatcher = Operators::find(script, &functions, map).expect("dispatcher");
        assert_eq!(
            dispatcher.body.as_ref().map(|body| body.statements.len()),
            Some(2)
        );
        let left = Value::symbolic(Term::Reg(0));
        let right = Value::symbolic(Term::Reg(1));
        let result = operators.call(&[Value::Number(159.0), left.clone(), right.clone()]);
        assert_eq!(
            result.map(|value| value.expr()),
            Some(Term::Binary(
                BinaryOperator::Addition,
                Box::new(Term::Reg(0)),
                Box::new(Term::Reg(1)),
            ))
        );
        assert!(
            operators
                .call(&[Value::Number(159.0), Value::Number(1.0), Value::Number(2.0)])
                .is_none()
        );
    }
}
