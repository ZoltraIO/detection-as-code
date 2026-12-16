# Detection as Code

## What the project is

I kept running into detection repos that were just folders of YAML nobody had ever run. A rule nobody tests is a guess, and I didn't want to ship guesses. So I built a small repo where every rule has to prove itself first.

5 rules so far, all Sigma-style, all aimed at Windows Sysmon Event 1 process creation logs. Sigma is a portable YAML format for detection rules, and here a small custom Python runner evaluates them. Each one maps to a MITRE technique. MITRE ATT&CK is a public catalog of attacker techniques, and each rule carries its tactic and technique in the Sigma tags field, with the reference URL listed in the rule file.

| Rule | Catches | MITRE | Level |
| --- | --- | --- | --- |
| Suspicious PowerShell Encoded Command | PowerShell launched with -EncodedCommand or -enc | T1059.001 | high |
| Credential Dumping via Rundll32 and Comsvcs | rundll32 abusing comsvcs.dll MiniDump to dump LSASS | T1003.001 | high |
| Scheduled Task Created Pointing at User Writable Path | schtasks /create where the command line mentions AppData, Temp, Public or ProgramData | T1053.005 | medium |
| Windows Event Log Cleared | wevtutil cl or PowerShell Clear-EventLog | T1070.001 | high |
| Certutil Used to Download a File | certutil with -urlcache and -f in the command line | T1105 | medium |

## What it does

Each rule lives in rules/ with a matching folder under tests/fixtures/. That folder holds two files, true_positive.jsonl and false_positive.jsonl, with 2 samples in each. tests/run_tests.py loads every rule, checks the required fields, then runs each sample through the detection logic. True positives have to fire. False positives have to stay quiet. Anything else fails the run and names the rule and the sample that broke.

The runner covers a small subset of Sigma. It handles contains, endswith, startswith and re, plus the all modifier, and conditions built from and, or and not. A rule that reaches for something outside that subset fails loudly. That was a deliberate choice. Silent passes are worse than loud failures when the whole point is trust.

I wrote a GitHub Actions workflow, detection-tests.yml, to run the suite on every push and pull request with Python 3.12 and PyYAML. On pushes to main it bundles the rules into a zip and uploads it as a workflow artifact once tests pass. The file is not in the repo yet, so CI has not run on GitHub.

## What it proves

5/5 rules pass locally. Each one fires on both of its attack samples and stays quiet on both of its benign ones. That is 20 samples total. Small set, and I am saying so plainly.

tbh the harness matters more to me than the 5/5. A test suite that can't fail is decoration. The reproduce section below shows how to check it. The 5/5 means something because the harness can fail.

It proves the logic does what the rule text says, and that the fixtures behave the way I wrote them. The workflow I wrote sets the triggers I wanted, pins Python 3.12, uploads the zip artifact and only packages on main. It still has to land in the repo and run. That is the whole claim.

## How to reproduce it

Needs Python 3 and PyYAML locally. The workflow pins Python 3.12. From repo root:

```bash
pip install pyyaml
python tests/run_tests.py
```

Output is one line per rule and a summary at the end. Expect 5/5 rules passed.

To check the harness can fail, copy the repo to a scratch folder and edit one true positive. Change its CommandLine so it no longer matches the rule, then run the suite. Expect exit 1, naming the rule and the sample. Editing a false positive so it fires gives the same result.

To add a rule, copy a file in rules/, give it a fresh UUID, add a fixtures folder with the same name, put at least two true positives and two false positives in it, then run the tests. Full steps are in the README.

## Honest limits

The rules ran only against hand-written Sysmon samples so far. Production logs and a real SIEM are still ahead. 5/5 means the logic matches my own samples. Detection rate on real attacks and false positive rate on a busy network get measured once the rules see real logs. The CI workflow is written but not in the repo yet. Its first run is still ahead.

Next step is getting these in front of real logs and seeing what breaks. Starting with whatever logs I can get first and going from there.
