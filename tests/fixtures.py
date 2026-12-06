from pathlib import Path

FAKE_TOKEN = "ghp_ExampleFixture6D9K2R7Y4W8M1H5X3N0VQZ"
FAKE_PASSWORD = "fixture-value-not-a-real-password"
SAMPLE_REPOSITORY = "https://github.com/pypa/sampleproject"
SAMPLE_COMMIT = "621e4974ca25ce531773def586ba3ed8e736b3fc"


def write_fixture(root: Path):
    root.mkdir(parents=True, exist_ok=True)
    # Scanner input only. No application entry point, invocation, shell payload or network listener.
    decisions = "".join(f"    if value == {index}:\n        return {index}\n" for index in range(12))
    (root / "sample.py").write_text(
        'def fixture_query(database, label):\n'
        '    database.execute("SELECT label FROM examples WHERE label = " + label)\n\n'
        'def fixture_configuration(app):\n'
        '    app.run(debug=True)\n\n'
        'def branches(value):\n' + decisions + '    return None\n\n'
        f'password = "{FAKE_PASSWORD}"\n',
        encoding="utf-8",
    )
    (root / "widget.ts").write_text(
        "export function render(element: HTMLElement, value: string): void {\n"
        "  element.innerHTML = value;\n}\n", encoding="utf-8",
    )
    (root / "widget.tsx").write_text(
        "export const Fixture = ({value}: {value: string}) =>\n"
        "  <article dangerouslySetInnerHTML={{__html: value}} />;\n", encoding="utf-8",
    )
    (root / "styles.css").write_text(
        '/* @import "http://example.invalid/comment.css"; */\n'
        '@import "http://example.invalid/sample.css";\n', encoding="utf-8",
    )
    (root / "widget.html").write_text(
        '<!doctype html>\n<script src="http://example.invalid/fixture.js"></script>\n'
        '<script>\nfunction renderFixture(element, value) { element.innerHTML = value; }\n</script>\n',
        encoding="utf-8",
    )
    (root / "worker.js").write_text(
        'import { exec as fixtureShell } from "node:child_process";\n'
        'export function inspect(database, value) {\n'
        '  database.query("SELECT label FROM examples WHERE label = " + value);\n'
        '}\n'
        'export function fixtureOnly(value) { fixtureShell(value); }\n',
        encoding="utf-8",
    )
    (root / "safe.js").write_text(
        'export function inspect(database, element, label) {\n'
        '  database.query("SELECT label FROM examples WHERE label = ?", [label]);\n'
        '  element.textContent = label;\n'
        '}\n',
        encoding="utf-8",
    )
    (root / "configuration.yaml").write_text("container:\n  privileged: true\n", encoding="utf-8")
    (root / "credential.txt").write_text(f"token={FAKE_TOKEN}\n", encoding="utf-8")
    (root / "requirements.txt").write_text("django==3.2.24\n", encoding="utf-8")
