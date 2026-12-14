#!/usr/bin/env python3
"""Test runner for the Sigma-style detection rules in rules/.

For every rule it loads the YAML, checks the required fields, then runs the
rule against the samples in tests/fixtures/<rule-name>/:

  true_positive.jsonl   every line must fire the rule
  false_positive.jsonl  every line must stay quiet

Exit code 0 means every rule passed. Anything else means something failed,
and the output names the rule and the sample that broke.

The evaluator covers a small subset of Sigma: field modifiers contains,
endswith, startswith and re, plus the all modifier, and conditions built from
and, or and not over named selections. It is not a full Sigma engine. If a
rule uses something outside that subset the run fails loudly instead of
silently passing.
"""

import json
import re
import sys
import uuid
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = REPO_ROOT / "rules"
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"

REQUIRED_FIELDS = (
    "title",
    "id",
    "description",
    "references",
    "tags",
    "logsource",
    "detection",
    "level",
)
SUPPORTED_MODIFIERS = {"contains", "endswith", "startswith", "re", "all"}


def fail(message):
    raise ValueError(message)


def get_field(log, field):
    """Flat lookup, with dotted paths for nested logs."""
    value = log
    for part in field.split("."):
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def match_one(actual, expected, modifiers):
    """One expected value against one log field, case-insensitive."""
    if actual is None:
        return False
    text = str(actual)
    needle = str(expected)
    if "re" in modifiers:
        return re.search(needle, text, re.IGNORECASE) is not None
    if "contains" in modifiers:
        return needle.lower() in text.lower()
    if "endswith" in modifiers:
        return text.lower().endswith(needle.lower())
    if "startswith" in modifiers:
        return text.lower().startswith(needle.lower())
    return text.lower() == needle.lower()


def match_field(log, key, expected):
    """Evaluate one selection entry like CommandLine|contains|all: [...]"""
    parts = key.split("|")
    field = parts[0]
    modifiers = parts[1:]
    for modifier in modifiers:
        if modifier not in SUPPORTED_MODIFIERS:
            fail(f"unsupported modifier '{modifier}' in field '{key}'")
    actual = get_field(log, field)
    values = expected if isinstance(expected, list) else [expected]
    if "all" in modifiers:
        return all(match_one(actual, value, modifiers) for value in values)
    return any(match_one(actual, value, modifiers) for value in values)


def eval_selection(selection, log):
    """Every field in a selection must match. That is the AND."""
    if not isinstance(selection, dict):
        fail(f"selection is not a mapping: {selection!r}")
    return all(match_field(log, key, value) for key, value in selection.items())


def eval_detection(detection, log):
    """Evaluate the condition string over the named selections."""
    if not isinstance(detection, dict) or "condition" not in detection:
        fail("detection needs a 'condition' string")
    condition = detection["condition"]
    selections = {name: sel for name, sel in detection.items() if name != "condition"}
    results = {name: eval_selection(sel, log) for name, sel in selections.items()}
    expression = condition
    for name, matched in sorted(results.items(), key=lambda item: -len(item[0])):
        expression = re.sub(rf"\b{re.escape(name)}\b", str(matched), expression)
    leftover = expression
    for token in ("True", "False", "and", "or", "not"):
        leftover = re.sub(rf"\b{token}\b", "", leftover)
    leftover = re.sub(r"[^A-Za-z0-9_]", "", leftover)
    if leftover:
        fail(f"condition references an unknown selection: {condition!r}")
    return bool(eval(expression, {"__builtins__": {}}, {}))


def validate_rule(rule, path):
    """Structural checks. A rule that is missing fields fails here."""
    for field in REQUIRED_FIELDS:
        if field not in rule:
            fail(f"{path.name}: missing required field '{field}'")
    try:
        uuid.UUID(str(rule["id"]))
    except ValueError:
        fail(f"{path.name}: id is not a valid UUID: {rule['id']!r}")
    if not isinstance(rule["detection"], dict):
        fail(f"{path.name}: detection is not a mapping")


def load_samples(path):
    """One JSON object per line. Blank lines are skipped."""
    samples = []
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                samples.append(json.loads(line))
            except json.JSONDecodeError as exc:
                fail(f"{path.name} line {number}: not valid JSON: {exc}")
    if not samples:
        fail(f"{path.name}: no samples found")
    return samples


def test_rule(rule_path):
    """Returns (passed, messages)."""
    name = rule_path.stem
    messages = []
    try:
        with open(rule_path, encoding="utf-8") as handle:
            rule = yaml.safe_load(handle)
    except yaml.YAMLError as exc:
        return False, [f"{name}: invalid YAML: {exc}"]
    if not isinstance(rule, dict):
        return False, [f"{name}: rule file does not contain a mapping"]
    try:
        validate_rule(rule, rule_path)
    except ValueError as exc:
        return False, [str(exc)]

    fixture_dir = FIXTURES_DIR / name
    tp_path = fixture_dir / "true_positive.jsonl"
    fp_path = fixture_dir / "false_positive.jsonl"
    for path in (tp_path, fp_path):
        if not path.exists():
            return False, [f"{name}: missing fixture file {path.relative_to(REPO_ROOT)}"]
    try:
        true_positives = load_samples(tp_path)
        false_positives = load_samples(fp_path)
    except ValueError as exc:
        return False, [str(exc)]

    passed = True
    for index, sample in enumerate(true_positives, start=1):
        try:
            fired = eval_detection(rule["detection"], sample)
        except ValueError as exc:
            return False, [f"{name}: evaluation error on true positive {index}: {exc}"]
        if not fired:
            passed = False
            messages.append(
                f"{name}: true positive {index} did NOT fire: "
                f"{sample.get('CommandLine', sample)!r}"
            )
    for index, sample in enumerate(false_positives, start=1):
        try:
            fired = eval_detection(rule["detection"], sample)
        except ValueError as exc:
            return False, [f"{name}: evaluation error on false positive {index}: {exc}"]
        if fired:
            passed = False
            messages.append(
                f"{name}: false positive {index} fired when it should stay quiet: "
                f"{sample.get('CommandLine', sample)!r}"
            )
    if passed:
        messages.append(
            f"[PASS] {name} ({rule['title']}): "
            f"{len(true_positives)} true positives fired, "
            f"{len(false_positives)} false positives stayed quiet"
        )
    return passed, messages


def main():
    rule_paths = sorted(RULES_DIR.glob("*.yml"))
    if not rule_paths:
        print("No rules found in rules/")
        return 1
    failed = 0
    for rule_path in rule_paths:
        passed, messages = test_rule(rule_path)
        for message in messages:
            print(message)
        if not passed:
            failed += 1
    total = len(rule_paths)
    print(f"\n{total - failed}/{total} rules passed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
