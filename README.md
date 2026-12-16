# Detection as Code

I got tired of detection repos that are just a pile of rules nobody ever tests. An untested rule is a guess, and guesses are how you end up with alerts nobody trusts. So every rule in here has to prove itself before it ships.

This is a small repo of Sigma-style detection rules for Windows process creation logs. Sigma is a portable YAML format for detection rules, and here a small custom Python runner evaluates them. Each rule ships with test samples and a Python runner checks them. I wrote a GitHub Actions workflow for the checks too. That file is not in this repo yet, so CI is not running here. The 5/5 below is a local result.

## The rules

5 rules so far. All of them target Sysmon Event 1 process creation logs. Each rule carries its MITRE ATT&CK tactic and technique in the Sigma tags field, the same mapping the table below shows.

| Rule | Catches | MITRE | Level |
| --- | --- | --- | --- |
| Suspicious PowerShell Encoded Command | PowerShell launched with -EncodedCommand or -enc | T1059.001 | high |
| Credential Dumping via Rundll32 and Comsvcs | rundll32 abusing comsvcs.dll MiniDump to dump LSASS | T1003.001 | high |
| Scheduled Task Created Pointing at User Writable Path | schtasks /create where the command line mentions AppData, Temp, Public or ProgramData | T1053.005 | medium |
| Windows Event Log Cleared | wevtutil cl or PowerShell Clear-EventLog | T1070.001 | high |
| Certutil Used to Download a File | certutil with -urlcache and -f in the command line | T1105 | medium |

## How the tests work

Each rule has a folder under tests/fixtures/ with two files, true_positive.jsonl and false_positive.jsonl. tests/run_tests.py loads every rule, checks the required fields, then runs each sample through the detection logic. All true positives must fire and all false positives must stay quiet. Anything else fails the run and names the rule and the sample that broke.

tbh the hardest part was getting the harness to fail properly. A test that can't fail is just decoration. You can check it yourself. Copy the repo to a scratch folder, edit a true positive so its CommandLine no longer matches, then run the suite. It exits 1 and names the rule and sample. Same thing happens if you edit a false positive so it fires.

The runner only covers part of Sigma. It handles contains, endswith, startswith and re, plus the all modifier, and conditions built from and, or and not. A rule that uses something outside that fails loudly.

## Run it locally

Needs Python 3 and PyYAML locally. The workflow I wrote pins Python 3.12.

```bash
pip install pyyaml
python tests/run_tests.py
```

Run it from repo root. Output is one line per rule and a summary at the end. Right now that summary reads 5/5 rules passed.

## Add a rule

1. Copy an existing file in rules/ and rename it. The filename is how the tests find its fixtures, so keep it lowercase with underscores.
2. Fill in the fields. The runner requires title, id, description, references, tags, logsource, detection and level, and it fails the run if any of them is missing. Status, author, date and falsepositives ride along in every rule here too. The id has to be a fresh UUID. `python -c "import uuid; print(uuid.uuid4())"` gives you one.
3. Add a folder under tests/fixtures/ with the same name as the file. Put at least two true positives and two false positives in it, one JSON log per line. Make the false positives realistic. Use logs an admin would actually generate.
4. Run the tests. Green means it is ready to share. That is the point to open the pull request.

A rule looks like this. This is the PowerShell rule from rules/, as it sits in the repo:

```yaml
title: Suspicious PowerShell Encoded Command
id: 3afa1a69-be31-4009-ab3c-ae005cbe8c54
status: test
description: Detects PowerShell launched with an encoded command. Attackers hide payloads in base64 so the command line reads as gibberish instead of readable script.
author: Kail Kotz
date: 2026/12/11
references:
  - https://attack.mitre.org/techniques/T1059/001/
tags:
  - attack.execution
  - attack.t1059.001
logsource:
  category: process_creation
  product: windows
  service: sysmon
detection:
  selection:
    Image|endswith: '\powershell.exe'
    CommandLine|contains:
      - '-EncodedCommand'
      - '-enc'
  condition: selection
falsepositives:
  - Admin scripts that pass encoded commands for legitimate automation
level: high
```

## CI

I wrote the workflow, detection-tests.yml, with two jobs. test runs the suite on every push and pull request with Python 3.12 and PyYAML. package runs after test passes on pushes to main, zips the rules and uploads the bundle as a workflow artifact. The file has not landed in this repo yet, so none of that has run on GitHub. tbh that is the one loose end I keep staring at. Deploying the bundle into a live SIEM comes after that, and it waits until there is a SIEM to deploy to.

## Limits

These rules ran only against hand-written Sysmon samples so far. Production logs and a real SIEM are still ahead. Passing here means the logic does what the rule says on my own samples. Real traffic is next test. That is where detection rate and false positive rate get measured. The CI workflow is written but not in the repo yet, so treat the 5/5 as a local result until it lands and runs.
