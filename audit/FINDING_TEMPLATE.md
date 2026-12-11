# Finding report template (F64)

Copy per finding. Severity: Critical / High / Medium / Low / Informational.
Classification (internal triage): CONFIRMED / POTENTIAL / FALSE POSITIVE /
FIXED / VERIFIED / ACCEPTED RISK.

- **ID:** F64-XX (assign on triage)
- **Title:**
- **Component:** (file paths + commit audited)
- **Severity:** Critical / High / Medium / Low / Informational
- **Classification:** CONFIRMED / POTENTIAL / FALSE POSITIVE
- **Description:** what is wrong, precisely.
- **Exploit conditions:** who (remote peer/miner/local/RPC), preconditions.
- **Impact:** consensus / funds / availability / privacy — bounded honestly.
- **Reproducibility:** deterministic / probabilistic / not reproduced.
- **Evidence:** minimal input/command sequence, output, commit hash.
- **Root cause:** file:function and why the guard is missing/wrong.
- **Suggested patch:** (maintainers fill in on triage)
- **Regression test:** (test name + location once fixed)
- **Verification status:** OPEN / FIXED / VERIFIED / ACCEPTED RISK (+date)

Rules: no finding without evidence; POTENTIAL must say what evidence is
missing; do not inflate severity beyond demonstrated impact.
