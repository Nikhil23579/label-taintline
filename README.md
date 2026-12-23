# label-taintline

Hunting one specific failure mode in Adobe Experience Platform (AEP) data
governance: **consent and data-usage labels leaking through derived
data.** Governance gets checked on the source dataset, then a team builds
a segment, feature table, model output, or lookalike seed from it — and
the DULE-style labels and consent restrictions don't follow. The derived
asset looks clean, so it activates carrying contract-only, sensitive, or
directly identifiable data, and segment members who opted out. Nothing
alarms, because every check that ran, passed.

label-taintline treats labels and consent restrictions as *taint*: they
propagate through lineage whether or not anyone re-declared them. It
finds the label gaps, evaluates activation against the *effective*
(inherited) labels, checks segment membership against contributor
consent, and explains every denial. Stdlib-only Python, synthetic seeded
data.

**This is not Adobe software.** It makes no Adobe API calls and uses no
employer or customer data. It simulates the *concepts* an AEP/AJO
consultant works with, so the logic can be run, tested, and explained in
an interview. The label definitions are a simplified local model of DULE
concepts, not Adobe's label catalogue.

## Run it

```bash
python3 label_taintline.py --demo        # the leak, concretely
python3 label_taintline.py --benchmark   # seeded benchmark vs baseline
python3 label_taintline.py --file sample_taintline.json
python3 -m unittest test_label_taintline -v   # 32 tests, stdlib only
```

No dependencies, no network, no API key. Python 3.10+.

## The failure mode, concretely

From `--demo` — Ana opted in to *everything*, so consent is not the
issue; the derived asset's hidden labels are:

```
lookalike_seed -> ad_network:          declared-label check=ALLOW  taint check=DENY ['S1_SENSITIVE_PURPOSE']
journey_entry_audience -> email_service: declared-label check=ALLOW  taint check=DENY ['C1_CONTRACT_ONLY']
analytics_mart -> analytics_warehouse: declared-label check=ALLOW  taint check=DENY ['I1_IN_ANALYTICS']
clean_web_features -> personalization_engine: declared=ALLOW  taint=ALLOW
```

`lookalike_seed` was built from CRM + health interests but only declared
its email field (`I1`); the sensitive (`S1`) taint was never re-declared,
so a declared-label check waves it through to an ad network.
`journey_entry_audience` is a *third-order* derivation (purchase history
→ churn features → churn model output → audience) whose contract-only
(`C1`) taint survived two intermediate assets that never declared it.

## What it does

- **DULE-style labels on fields/datasets** — `C1` contract-only, `C2`
  combination-restricted, `I1` directly identifiable, `I2` indirectly
  identifiable, `S1` sensitive (simplified local definitions, stated in
  the code). A dataset's labels are the union of its field labels.
- **Taint propagation through lineage** — a derived asset's *effective*
  labels are its declared labels unioned with every ancestor's effective
  labels, through joins, segment builds, aggregates, model scoring, and
  exports, to any depth. The **label gap** (effective − declared) is
  reported per asset. Cycles and unknown parents are schema errors.
- **Per-profile, per-purpose consent** — `opt_in` / `opt_out` / `unknown`
  for marketing email, marketing SMS, personalization, analytics, and
  third-party sharing, with jurisdiction rules: GDPR-style opt-in (EU,
  unknown denies), CCPA-style opt-out (CA/US, unknown allows), SMS always
  needs express opt-in, plus erasure, do-not-sell/share, and minor
  protections. A timestamp-ordered consent store means a stale opt-in
  never resurrects consent after an opt-out.
- **Data-use policies with explainable denials** — label × purpose
  conflicts (S1 never to marketing/third-party, C1 never to
  marketing/personalization/third-party, C2 never combined or shared, I1
  never into analytics or unconsented sharing), purpose/destination
  mismatch, and consent rules. All policies run — no short-circuit — so
  a denial lists *every* conflict with a stable code, a human-readable
  message, and the offending fields.
- **Segment membership checks** — activating a segment checks whether
  the build consent-filtered for that purpose; if not, opted-out, erased,
  EU-unknown, do-not-sell, and minor members still inside are counted
  and named as the denial reason. Filtering members cannot fix label
  taint in the source asset, and vice versa.
- **Field-level remediation** — for a denied source-dataset request, the
  largest field subset that would pass (drop the I1 fields, keep the
  rest). Dropping fields cannot fix an opt-out, and the code says so.

## Measured against the declared-label baseline

Seeded synthetic benchmark (`--benchmark`, seed 42): 300 profiles with
jurisdiction and correlated per-purpose consent, 6 labelled base
datasets, 12 derived assets (8 with planted label gaps, 4 correctly
labelled controls, taint to depth 3), 40 segments (21 built with no
consent filter). The baseline is the governance most teams actually
build — check the labels *declared* on the asset being activated, never
look inside a segment. A **leak** is an activation the baseline sends
that effective-label governance denies. Governed leaks are 0 by
construction; the measured quantities are how much the baseline leaks
and that legitimate activations survive.

| Metric | label-taintline | Declared-label baseline |
| --- | ---: | ---: |
| Derived assets with label gaps found | 8/12 (14 missing label instances) | 0 (never looked) |
| Derived-asset requests audited | 18,000 | 18,000 |
| **Leaks** (sent, but taint governance denies) | **0** | **4,140** |
| Legitimate derived activations preserved | 4,444/4,444 (100%) | — |
| Segment requests audited | 200 | 200 |
| **Segment leaks** (opted-out/erased/minor members inside) | **0** | **96** |
| Legitimate segment activations | 53/53 | — |
| Source-dataset requests audited / governed activations | 9,000 / 2,458 | — |

Top derived deny reasons: `C1_CONTRACT_ONLY` 6,000, `CONSENT_OPT_OUT`
4,548, `S1_SENSITIVE_PURPOSE` 2,700, `CONSENT_UNKNOWN_SMS` 1,776,
`I1_IN_ANALYTICS` 1,500 (a request can carry several). Top segment deny
reasons: `SEGMENT_CONTAINS_OPTED_OUT` 105,
`SEGMENT_CONTAINS_UNKNOWN_GDPR` 103, `SEGMENT_CONTAINS_ERASURE` 65.

Reproduce with `python3 label_taintline.py --benchmark` (also try
`--seed 7 --profiles 500`: 6,671 baseline leaks and 107 segment leaks,
governed 0, legitimate preserved 7,264/7,264).

## Architecture

```
base datasets (field labels) ──┐
                               ├─▶ lineage graph ─▶ effective labels (taint)
derived assets (declared only)─┘        │ label gaps
                                        ▼
profiles (consent × purpose,     policy evaluation ─▶ ALLOW / DENY + reasons
 jurisdiction, erasure/DNS)  ──▶        ▲
segments (members, filtered?) ──────────┘
                                        ▼
                              destinations (email, SMS,
                              personalization, analytics, ad network)
```

Single file, `label_taintline.py`; tests in `test_label_taintline.py`
(32 tests: schema validation, consent/jurisdiction rules, label
policies, consent-store ordering, taint propagation incl. third-order
and partial relabelling, segment leaks, benchmark invariants, seeded
reproducibility).

## Limits — say this in an interview

This is a local simulation of AEP governance *concepts*, not Adobe
Experience Platform itself: no Adobe API, no real DULE label catalogue or
policy service, no dataset/profile enablement, no real customer data —
every record is synthetic and seeded, and the label definitions and
jurisdiction rules are simplified models (for example, C1 data is
modelled as usable for internal analytics, which is a modelling choice,
not a legal reading). Three honest limits of the taint approach itself:
(1) union-of-ancestors taint is *conservative* — real governance can
legitimately shed labels after aggregation, anonymization, or a reviewed
transformation, and this model has no declassification step, so it will
over-deny there; (2) it can only propagate along lineage it is told
about — an undeclared parent is invisible, which is why real programmes
pair this with lineage capture and dataset registration; (3) a segment
recorded as consent-filtered is trusted to actually be filtered. What it
does show is the logic underneath: why checking declared labels at
activation time is insufficient, how restrictions must follow data
through derivations and segment builds, and how to make every denial
explainable to an auditor.

## Skills this shows

Adobe Experience Platform data governance concepts (DULE-style labels,
data-use policies, consent), lineage/taint tracking, GDPR/CCPA-style
consent rules, segment activation governance, Python, unit testing,
benchmarking against a baseline. All are on the author's resume; no
employer data, systems, or proprietary configuration are used here.
