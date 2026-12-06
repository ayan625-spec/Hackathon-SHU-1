"use strict";

const fs = require("node:fs");
const ts = require(process.argv[2]);

const assignmentOps = new Set([
  ts.SyntaxKind.EqualsToken,
  ts.SyntaxKind.PlusEqualsToken,
  ts.SyntaxKind.BarBarEqualsToken,
  ts.SyntaxKind.QuestionQuestionEqualsToken,
]);
const sqlStart = /^\s*(?:select|insert|update|delete|with|alter|create|drop)\b/i;
const shellModule = /^(?:node:)?child_process$/;

function asString(node) {
  return node && ts.isStringLiteralLike(node) ? node.text : null;
}

function member(node) {
  if (ts.isPropertyAccessExpression(node)) return [node.expression, node.name.text];
  if (ts.isElementAccessExpression(node)) return [node.expression, asString(node.argumentExpression)];
  return [null, null];
}

function refersTo(node, name) {
  return node !== null && ts.isIdentifier(node) && node.text === name;
}

function sqlPrefix(node) {
  if (!node) return null;
  if (ts.isTemplateExpression(node)) return node.head.text;
  if (ts.isParenthesizedExpression(node)) return sqlPrefix(node.expression);
  if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    if (asString(node.left) !== null && asString(node.right) === null) return asString(node.left);
    return sqlPrefix(node.left);
  }
  return null;
}

function shellBindings(source) {
  const modules = new Set();
  const functions = new Map();
  for (const statement of source.statements) {
    if (ts.isImportDeclaration(statement) && shellModule.test(asString(statement.moduleSpecifier) || "")) {
      const clause = statement.importClause;
      if (!clause) continue;
      if (clause.name) modules.add(clause.name.text);
      const bindings = clause.namedBindings;
      if (bindings && ts.isNamespaceImport(bindings)) modules.add(bindings.name.text);
      if (bindings && ts.isNamedImports(bindings)) {
        for (const binding of bindings.elements) {
          functions.set(binding.name.text, binding.propertyName?.text ?? binding.name.text);
        }
      }
    }
    if (!ts.isVariableStatement(statement)) continue;
    for (const decl of statement.declarationList.declarations) {
      const value = decl.initializer;
      if (!value || !ts.isCallExpression(value) || !refersTo(value.expression, "require")) continue;
      if (!shellModule.test(asString(value.arguments[0]) || "")) continue;
      if (ts.isIdentifier(decl.name)) modules.add(decl.name.text);
      if (ts.isObjectBindingPattern(decl.name)) {
        for (const binding of decl.name.elements) {
          if (ts.isIdentifier(binding.name)) {
            functions.set(binding.name.text, binding.propertyName?.text ?? binding.name.text);
          }
        }
      }
    }
  }
  return {modules, functions};
}

function isShellOption(node) {
  return ts.isObjectLiteralExpression(node) && node.properties.some(property =>
    ts.isPropertyAssignment(property) &&
    (refersTo(property.name, "shell") || asString(property.name) === "shell") &&
    property.initializer.kind === ts.SyntaxKind.TrueKeyword
  );
}

function scan(document, findings) {
  const fileName = document.inline ? "inline.js" : document.path;
  const file = ts.createSourceFile(fileName, document.text, ts.ScriptTarget.Latest, true);
  if (file.parseDiagnostics.length > 0) return false;
  const {modules, functions} = shellBindings(file);
  const add = (node, rule) => {
    const position = file.getLineAndCharacterOfPosition(node.getStart(file));
    findings.push({
      path: document.path,
      line: document.line + position.line,
      column: position.character + 1 + (position.line === 0 ? document.column : 0),
      rule,
    });
  };

  const pending = [file];
  while (pending.length) {
    const node = pending.pop();
    if (ts.isJsxAttribute(node) && refersTo(node.name, "dangerouslySetInnerHTML")) {
      const value = node.initializer && ts.isJsxExpression(node.initializer) ? node.initializer.expression : null;
      if (value) {
        const html = ts.isObjectLiteralExpression(value) && value.properties.find(property =>
          ts.isPropertyAssignment(property) &&
          (refersTo(property.name, "__html") || asString(property.name) === "__html")
        );
        if (!html || asString(html.initializer) === null) add(node, "react-dynamic-html");
      }
    }
    if (ts.isBinaryExpression(node) && assignmentOps.has(node.operatorToken.kind)) {
      const [, property] = member(node.left);
      if (["innerHTML", "outerHTML"].includes(property) && asString(node.right) === null) {
        add(node, "web-dom-html-sink");
      }
    }
    if (ts.isCallExpression(node) && node.arguments.length) {
      const [receiver, property] = member(node.expression);
      const isDocumentWrite = refersTo(receiver, "document") && ["write", "writeln"].includes(property);
      if ((isDocumentWrite && node.arguments.some(argument => asString(argument) === null)) ||
          (property === "insertAdjacentHTML" && node.arguments.length > 1 && asString(node.arguments[1]) === null)) {
        add(node, "web-dom-html-sink");
      }
      if (["query", "execute", "executeQuery", "executeUpdate"].includes(property) &&
          sqlStart.test(sqlPrefix(node.arguments[0]) ?? "")) {
        add(node, "web-dynamic-sql");
      }
      const shellFunction = receiver && ts.isIdentifier(receiver) && modules.has(receiver.text)
        ? property
        : ts.isIdentifier(node.expression) ? functions.get(node.expression.text) : null;
      if ((["exec", "execSync"].includes(shellFunction) && asString(node.arguments[0]) === null) ||
          (["spawn", "spawnSync", "execFile", "execFileSync"].includes(shellFunction) && node.arguments.some(isShellOption))) {
        add(node, "node-shell-command");
      }
    }
    ts.forEachChild(node, child => { pending.push(child); });
  }
  return true;
}

const documents = JSON.parse(fs.readFileSync(0, "utf8"));
const findings = [];
const errors = new Set();
for (const document of documents) {
  try {
    if (!scan(document, findings)) errors.add(document.path);
  } catch (error) {
    if (!(error instanceof RangeError)) throw error;
    errors.add(document.path);
  }
}
process.stdout.write(JSON.stringify({findings, errors: [...errors]}));
