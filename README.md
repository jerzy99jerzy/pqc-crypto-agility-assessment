# PQC Crypto-Agility Assessment

### Codename: ANANKE

[![CI](https://github.com/jerzy99jerzy/pqc-crypto-agility-assessment/actions/workflows/ci.yml/badge.svg)](https://github.com/jerzy99jerzy/pqc-crypto-agility-assessment/actions/workflows/ci.yml)

ANANKE counts the certificates in an estate that rely on quantum-vulnerable
public-key cryptography and sorts them against a migration milestone: those
that normal rotation replaces before the milestone, those that need work
outside the renewal cycle, and those it cannot classify.

Third-party estate is read from public Certificate Transparency logs only.
Active traffic goes to hosts the operator owns and to declared reference
implementations, and the code refuses any other target.

## Thesis

The EU milestone for initial national PQC roadmaps is 2026-12-31, and the first
step the roadmap names is identification. The bottleneck in the migration is
inventory, not cryptography: before anything can be replaced, someone has to
find every place where quantum-vulnerable public-key cryptography is in use,
and that is a data engineering and telemetry problem.

A headline such as "X% of domains in sector Y still serve RSA" is easy to
produce. This repository holds the parts that take building and upkeep: a
pipeline that reruns from a pinned sample, a provenance value on every output
record, and detection content that puts the same questions to a SOC in Sigma,
KQL and SPL. [`docs/COMPETITORS.md`](./docs/COMPETITORS.md) records which of
these parts exist elsewhere.

## Regulatory anchors

Each date comes from the document linked in its row. The three milestones are
from the Coordinated Implementation Roadmap.

| Date | Event |
|---|---|
| 2024-04-11 | [Commission Recommendation (EU) 2024/1101](https://eur-lex.europa.eu/eli/reco/2024/1101/oj) on a coordinated implementation roadmap for the transition to PQC |
| 2024-08-13 | NIST [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) (ML-KEM), [204](https://csrc.nist.gov/pubs/fips/204/final) (ML-DSA) and [205](https://csrc.nist.gov/pubs/fips/205/final) (SLH-DSA) published |
| 2025-06-23 | [Coordinated Implementation Roadmap](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography) published by the NIS Cooperation Group |
| 2026-12-31 | Initial national roadmaps and first steps: identification, awareness |
| 2030-12-31 | High-risk use cases migrated; quantum-safe upgrades enabled by default |
| 2035-12-31 | Full transition |

The roadmap is most specific about 2030: for high-risk use cases,
quantum-vulnerable public-key mechanisms are not to be used stand-alone after
the end of that year. The risk holders in scope are NIS2 entities and the
financial sector under DORA.

The reference hybrid group is `X25519MLKEM768`, TLS supported-groups codepoint
`0x11EC`, registered by
[draft-ietf-tls-ecdhe-mlkem](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/),
with hybrid terminology per [RFC 9794](https://www.rfc-editor.org/rfc/rfc9794).
[OpenSSL 3.5](https://openssl-library.org/policies/releasestrat/), an
LTS release supported to April 2030, offers it as a default key share. PQC
algorithm identifiers in X.509 follow
[RFC 9881](https://www.rfc-editor.org/rfc/rfc9881) (ML-DSA) and
[RFC 9935](https://www.rfc-editor.org/rfc/rfc9935) (ML-KEM).

## Modalities

Collection is split by modality, and both the code and the directory layout
enforce the split. Each letter is the modality tag the code writes into its
output records; C is unassigned.

**Modality A, passive, third-party estate.** Certificate Transparency logs,
queried through [crt.sh](https://crt.sh/). No packet goes to any target host.
From each current leaf certificate the parser reads the public key algorithm
and parameter, the signature algorithm, the validity window, whether the
validity outlives the configured milestone, and any PQC algorithm identifiers.
Output is aggregated by sector, and aggregation enforces a minimum bucket size.
No organisation name appears next to a vulnerability label.

**Modality B, active, own and reference infrastructure only.** One TLS 1.3
handshake per target, offering `X25519MLKEM768`, reading back the negotiated
group and inferring whether the server sent a HelloRetryRequest. A target has
to be listed in the allowlist under `self` or `reference`, and
`ananke/active/handshake_demo.py` refuses any other host before it opens a
socket. Reference hosts are public implementations that serve internet-scale
traffic, used as positive controls for the method. No `self` host is declared
yet, so the method has been shown against reference implementations only (T2
in `TODO.md`).

**Modality D, the operator's own certificates, offline.** A directory of PEM or
DER files, parsed with the same code and no network peer. Every field is read
from the certificates themselves. That the directory holds the whole estate is
the operator's claim, so the output marks the set with provenance `reported`.
`pqc-crosscheck` compares the set with the same operator's public CT footprint,
which is the one check available on that claim.

**Modality E, at-rest key inventory.** `pqc-keys` reads an export the operator
produces from their own key management service and emits counts. The export is
the operator's, so the counts carry provenance `reported`.

**Rejected: mass active sweeps of third-party estate.** A sweep would send
traffic much like a single handshake, but the entities in scope log and
monitor their perimeter, and to them a sweep reads as reconnaissance.
[`docs/DECISIONS.md`](./docs/DECISIONS.md) records the decision and the
condition that would reopen it.

## Architecture

The diagram shows the pipeline as built. Solid arrows are data flow, dashed
arrows are enforcement. Everything in the raw store is host-level and never
committed. Only counts cross into the committed zone, and every writer that
produces them calls the disclosure guard first. The component view, with an
index from each block to the document that explains it, is in
[`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md).

```mermaid
flowchart TB
    subgraph inputs["Inputs, operator-supplied"]
        rank["Public ranking<br/>Tranco, pinned and hashed"]
        pem["Own certificate dump<br/>PEM or DER directory"]
        kms["Key management export"]
        inv["Software inventory export"]
        allow["Allowlist<br/>self and reference hosts"]
    end

    subgraph seam["Source seam, sources.py"]
        sel["select_targets.py<br/>classify by sector"]
        ct["CrtShSource, modality A<br/>crtsh.py, public CT<br/>rate-limited, retried<br/>issuance history, status per host"]
        lp["LocalPemSource, modality D<br/>offline, no network peer"]
    end

    cp["certparse.py<br/>key, signature, validity<br/>flags True / False / None"]
    store[("store.py<br/>data/raw/, host-level<br/>atomic, TTL, resumable<br/>hosts not collected retried<br/>git-ignored")]

    subgraph derive["Counting"]
        agg["passive_cert.py<br/>sector aggregate<br/>with, without, not collected<br/>regime, decision layer<br/>minimum bucket"]
        hndl["hndl_score.py<br/>certificate dimensions x<br/>configured sector horizon"]
        xc["crosscheck.py<br/>reported estate vs CT"]
        keys["keys.py, modality E<br/>wrapping vs signing keys"]
        cap["pqc_capability.py<br/>capable / not_capable / unknown"]
    end

    hs["handshake_demo.py, modality B<br/>one TLS 1.3 handshake<br/>OpenSSL 3.5 or later"]

    guard{{"disclosure.py<br/>forbidden keys, hostnames<br/>IPv4, IPv6, fingerprints<br/>bucket size, FAIL CLOSED"}}

    exp["splunk_export.py, pqc-splunk<br/>one event per count<br/>review file in exports/, git-ignored"]
    hec[("Splunk HEC, operator-owned<br/>https, verified, no redirect")]

    subgraph committed["Committed artefacts"]
        man["selection manifest<br/>counts and hashes, no names"]
        rep_in["sector aggregates, scores<br/>capability"]
        hsrec["handshake record<br/>names allowlisted hosts"]
        side["key inventory<br/>estate completeness"]
        report["build_report.py, html_report.py<br/>docs/report.md"]
        detect["detection/<br/>Sigma, KQL, SPL"]
    end

    rank --> sel --> ct
    pem --> lp
    ct --> cp
    lp --> cp
    cp --> store
    store --> agg
    store --> hndl
    store --> xc
    kms --> keys
    inv --> cap
    allow --> hs
    sel --> man
    agg --> rep_in
    hndl --> rep_in
    cap --> rep_in
    hs --> hsrec
    xc --> side
    keys --> side
    rep_in --> report
    hsrec --> report
    store -. "date pairs, first-party chart only" .-> report
    man --> exp
    rep_in --> exp
    side --> exp
    exp --> hec

    guard -.-> man
    guard -.-> rep_in
    guard -.-> side
    guard -.-> report
    guard -. "every event, again" .-> exp

    classDef raw fill:#2a2a2a,stroke:#888,color:#eee;
    classDef safe fill:#14342b,stroke:#3fae7c,color:#eee;
    classDef gate fill:#3a1414,stroke:#c0564a,color:#fff;
    classDef peer fill:#1b2a3a,stroke:#5a8fc0,color:#eee;
    class store raw;
    class man,rep_in,hsrec,side,report,detect safe;
    class guard gate;
    class hec peer;
```

In order: a pinned public ranking defines the denominator. Passive collection,
or an offline dump, fills a host-level store that never leaves the machine.
Counting collapses the store to sectors, and scoring adds the one named
assumption, the sector horizon. No count reaches the committed zone without
passing the guard. The handshake record is the one exception: it names the
allowlisted hosts it probed, so the structural guard does not run on it (T1).
The report does not yet render two outputs, the key inventory and the estate
completeness check. `pqc-splunk` carries the committed counts, and nothing
else, to a Splunk the operator names, and the guard checks every event again on
the way; the handshake record is not exported. The detection pack is content
for a SOC to load into its own SIEM, and no stage of the pipeline reads it.

## Runtime mechanism

The second diagram is the order of a run: the seven `make` targets, the offline
branch, and the two places where a run stops itself, the rate-limited
collection loop and the fail-closed guard. The last target, the Splunk export,
is optional.

```mermaid
sequenceDiagram
    actor Op as Operator
    participant SEL as select_targets
    participant CT as crt.sh (public CT)
    participant PEM as local-pem (operator dump, offline)
    participant ST as store (data/raw, git-ignored)
    participant AGG as passive_cert.aggregate
    participant G as disclosure guard
    participant SC as hndl_score
    participant CAP as pqc_capability
    participant REP as build_report
    participant EXP as splunk_export
    participant HEC as Splunk HEC (operator-owned)

    Op->>SEL: make select (pinned, hashed ranking)
    SEL-->>Op: selection manifest (counts, hashes, no names)

    alt third-party estate (modality A)
        Op->>CT: make collect
        loop per domain, rate-limited, retried on 429 and 5xx
            CT-->>ST: parsed dimensions (vuln flags True/False/None)
            Note over ST: atomic write, TTL freshness, resumable
        end
    else operator's own estate (modality D, offline)
        Op->>PEM: pqc-collect --source local-pem
        PEM-->>ST: same dimensions, provenance reported
        Note over PEM: no network peer, host from subject, never filename
    end

    Op->>AGG: make aggregate
    AGG->>ST: read host records
    AGG->>G: sector aggregate (counts only)
    alt host identifier, IP literal, fingerprint, or bucket below minimum
        G--xAGG: FAIL CLOSED, write aborted
    else clean
        G-->>AGG: data/aggregates written
    end

    Op->>SC: make score
    SC->>ST: read host records
    SC-->>Op: sector scores (certificate dimensions x configured horizon), guarded

    Op->>CAP: make capability (inventory export)
    CAP-->>Op: capable / not_capable / unknown, counted, guarded

    Op->>REP: make report
    REP->>G: rendered markdown
    G-->>REP: docs/report.md (guard-clean, or build fails)

    opt Splunk export, to the operator's own collector
        Op->>EXP: make splunk-export
        EXP->>G: each event alone
        alt any event fails
            G--xEXP: FAIL CLOSED, nothing written, exit 3
        else clean
            EXP-->>Op: batch file in exports/, for review
        end
        Op->>EXP: pqc-splunk --send-file
        EXP->>G: every line again
        EXP->>HEC: batches over verified https, redirects refused
        HEC-->>EXP: status code only, body unread
    end
```

Each participant maps to the module that implements it and to the section of
[`docs/MECHANISMS.md`](./docs/MECHANISMS.md) that explains it. The mapping table
is kept in that document, where a renamed module leaves a visibly stale row.

## Provenance field

Every output record carries a `provenance` field, and the Splunk export puts it
on every event. It takes one of seven values:

- `measured`: read from a certificate, a handshake or a log, without
  interpretation.
- `reported`: supplied by the party the assessment is for. In an operator's
  dump every certificate is parsed here, so its fields are `measured`; the
  reported part is the claim that the dump is the whole estate, and the value
  applies to the set as a whole.
- `inference`: derived from an observable proxy. HelloRetryRequest, inferred
  from a client that sent its ClientHello twice, is one.
- `assumption`: chosen by the analyst and not observed. The sector
  confidentiality horizon in `ananke/scoring/weights.yaml` is the assumption
  the model depends on.
- `speculation`: uncertain, carried through to the output unresolved.
- `unknown`: an input that could not be identified. A scoring component with an
  unknown input is priced at 0.5, so it pushes the score toward neither verdict.
- `not_applicable`: a capability threshold that cannot exist. BoringSSL is
  vendored per product and versioned by commit, so a row naming it gets the
  verdict `unknown`.

A composite value inherits the weakest provenance of its inputs, so the HNDL
score is an `inference`, and its record says so. Where a result could be a
collection artefact or a real change in posture, the record names both
readings and leaves the question open.

The documents in this repository say where a number comes from in the sentence
that carries it, with the command or the source next to it.
`tests/lint_prose.py` fails the build on a bracketed provenance or status label
anywhere in the tree.

## HNDL scoring

HNDL stands for harvest now, decrypt later: traffic recorded today and decrypted
once a cryptographically relevant quantum computer exists. The score uses
observable proxies only, because no data classification is available to it.
Four inputs are read from certificates: the key algorithm, the signature
algorithm, the validity window and any PQC indicators. The fifth, the sector
confidentiality horizon, is an assumption set in configuration.

The output is the years of exposure projected onto the configured milestone
(default 2030-12-31), plus a weighted composite that lists each component's
contribution, so a reader can dispute a single term.

All weights, horizons and thresholds live in `ananke/scoring/weights.yaml`. A
constant hardcoded in `ananke/scoring/hndl_score.py` is a bug, and
`test_no_hardcoded_weights_in_scoring_module` fails on one. The config, the
code and every output record label the sector horizon as an assumption.

The saturation cap for the exposure term is derived from the longest configured
horizon, because the two numbers have to agree and nothing used to check that
they did. A fixed cap of 20 years against a 30-year horizon collapsed
healthcare, defence and government onto one score, on a component weighted
0.30. `make validate` fails on that kind of config drift, and CI runs it.

No estimate of Q-Day, the date such a computer exists, enters the arithmetic.
The model is anchored to the regulatory milestone, which is a published date.

## Detection layer

Sigma rules, KQL queries and SPL searches that look for quantum-vulnerable
cryptography in enterprise telemetry: TLS handshake logs, Microsoft Sentinel
and Defender tables, Splunk data models, crypto library inventory and Key Vault
key material. [`detection/README.md`](./detection/README.md) has a
validation-status table that separates what was checked locally from what rests
on vendor documentation. The field names come from that documentation and have
not yet been run against a live tenant or indexer (T4, T15).

`pqc-splunk` exports the committed aggregates to Splunk as events (Stage 7), so
the assessment can sit in the same indexer as the telemetry. A dashboard in
`detection/splunk/` and two searches in `detection/spl/` read those events.
None of the three has run against a live indexer yet (T29).

## What this assessment will not tell you

Each bullet below is registered in `tests/lint_limitations.py` with a probe or a
manual-review note, and the generated report prints the same list from
`ananke/reporting/limitations.py`.

**Cryptography at rest is four layers, which differ in exposure and in
visibility.**

- **Bulk data encryption is not in migration scope.** Volumes, databases and
  object stores are encrypted with AES. Grover's algorithm halves the effective
  key length, so AES-256 keeps 128 bits of security and needs no replacement.
  This layer is most of what an organisation means by "encrypted at rest".
- **The key-wrapping layer is the real at-rest exposure, and it is
  countable.** Envelope encryption puts data under a symmetric data key and
  wraps that key with an RSA or EC key encryption key, so a quantum adversary
  gets at the data by unwrapping its key. `pqc-keys` summarises an
  operator-supplied key management export into counts, and
  `detection/kql/arg_keyvault_key_inventory.kql` answers the same question from
  Azure Resource Graph.
- **Signing keys run on a different clock and are counted separately.** A
  document that must stay verifiable in 2040 and is signed today with RSA-2048
  can be forged once a quantum computer exists. The risk is forgery, and the
  HNDL score does not measure it.
- **Application-layer cryptography is not observable.** A key compiled into a
  binary, or encryption written by hand inside application code, has no surface
  to enumerate.

Beyond the at-rest layers:

- It does not see HSM internals beyond the attributes a key management API
  exposes, and a key held outside any managed service is invisible to every
  modality here. That category is likely the worst part of many estates, and
  nothing here can count it.
- It does not see internal PKI, except indirectly through endpoint certificate
  inventory in the detection layer.
- It does not see code, embedded libraries, or pinned certificates in
  applications.
- It does not see the negotiated key exchange group of third-party services.
  Key agreement readiness cannot be read from certificate data; it needs an
  active handshake, which this project does not perform against third-party
  estate.
- A certificate that uses RSA says nothing about whether that service already
  negotiates a hybrid group. The certificate and the key exchange are separate
  layers of the handshake.

## Ethics and scope statement

Code enforces the rules below, and CI runs the enforcement. The one item no
check can enforce is a position, and it is marked as one.

- Third-party estate: public data only, from Certificate Transparency and
  equivalent public sources. Nothing is sent to a third-party host.
- Active handshakes: own infrastructure and public reference implementations
  only. `ananke/active/handshake_demo.py` refuses a target the allowlist does
  not declare as `self` or `reference`, before it opens a socket. One handshake
  per target.
- Position: a single handshake to a documented reference implementation is
  ordinary client traffic, the connection a browser makes, made once and
  recorded.
- Aggregation is by sector with a minimum bucket size, counted on the hosts
  with a parsed certificate and re-checked at write time by
  `assert_bucket_sizes`. A sector below the threshold is dropped from the
  output. Only a source can relax the threshold, and only for a first-party
  estate. Selection records the threshold in its manifest. Aggregation and
  scoring read it from there and fail on a different value unless the reason is
  written into their output.
- No organisation is named next to a vulnerability finding.
  `assert_no_host_identifiers` rejects four things in anything committed under
  `data/aggregates/`: the field names listed in `FORBIDDEN_KEYS` in
  `ananke/collectors/disclosure.py`, among them `host`, `subject_cn`,
  `san_dns`, `sha256` and `serial_number`; hostname-shaped strings; IPv4 and
  IPv6 literals; and SHA-256 fingerprints.
- Host-level raw data stays in `data/raw/`, which is git-ignored. Only sector
  aggregates are committed.
- Target lists are not committed. `config/targets.yaml` is git-ignored, and
  `tests/lint_disclosure.py` fails the build if it ever becomes tracked.

Certificate SHA-256 fingerprints count as host identifiers, because a
fingerprint resolves back to a domain through the same public CT logs the data
came from. Since 0.15.6 the guard rejects them by value as well as by field
name: 64 hex digits, or 32 colon-separated pairs, under any key or inside a
string. The selection manifest carries two hashes, of the ranking file and of
the classification ruleset, and the guard admits each at its exact path only.

## Layout

```
pqc-crypto-agility-assessment/
├── ananke/                   # one namespace; five generic top-level packages
│   │                         # were collision candidates on every install
│   ├── config.py             #   the configured milestone, read in one place
│   ├── fixture.py            #   synthetic estates: clean, partial, hostile
│   ├── collectors/           # Modality A passive, D offline, E key inventory
│   │   ├── sources.py        #     source seam: CT, offline PEM, and the regime each implies
│   │   ├── crtsh.py          #     CT client, rate limited, backoff, retry, issuance history
│   │   ├── certparse.py      #     X.509 dimension extraction, PQC OID aware, never raises
│   │   ├── store.py          #     idempotent per-host store, atomic writes, TTL, collection status
│   │   ├── disclosure.py     #     scope statement as an executable guard
│   │   ├── select_targets.py #     ranking to targets, a committed manifest, rule-order ranges
│   │   ├── crosscheck.py     #     reported estate vs public CT footprint, counts only
│   │   ├── keys.py           #     at-rest key inventory: the wrapping layer, counts only
│   │   ├── runlog.py         #     crt.sh failure classes from run logs, counts only
│   │   └── passive_cert.py   #     CLI: collect, then aggregate to sector level
│   ├── active/
│   │   └── handshake_demo.py # Modality B: allowlisted targets only, preflight gated
│   ├── scoring/
│   │   ├── cadence.py        #   issuance cadence per name and sector, read from coverage
│   │   ├── hndl_score.py     #   scoring engine, no hardcoded constants
│   │   └── weights.yaml      #   milestone, weights, sector horizons, assumptions
│   ├── inventory/
│   │   └── pqc_capability.py #   software inventory to capability verdicts, version aware
│   └── reporting/
│       ├── build_report.py   #   aggregates to docs/report.md; HTML chart reads date pairs
│       ├── html_report.py    #   single file, no network, chart gated to first-party
│       ├── limitations.py    #   the limits both reports print, checked against README
│       └── splunk_export.py  #   aggregates to Splunk HEC events, guarded per event
├── detection/
│   ├── sigma/                #   Zeek and Windows inventory rules
│   ├── kql/                  #   Defender, Sentinel, Resource Graph queries
│   ├── spl/                  #   Splunk searches: telemetry, plus two over the export
│   └── splunk/               #   dashboard over the exported assessment
├── config/
│   ├── targets.example.yaml
│   ├── seed.example.yaml     # named entities per sector, each sector citing its frame
│   ├── classification.yaml   # sector rules, hashed into the manifest
│   ├── pqc_capability.yaml   # library thresholds, each with its source
│   └── reference_hosts.yaml  # active-probe allowlist
├── data/
│   ├── raw/                  #   host level, git-ignored, never committed
│   └── aggregates/           #   sector level, counts only, committed
├── docs/
│   ├── ARCHITECTURE.md       #   what talks to what, block index
│   ├── METHODOLOGY.md        #   what may be claimed, plus the defect log
│   ├── MECHANISMS.md         #   how each mechanism works
│   ├── MVP.md                #   release criteria per audience, definition of done
│   ├── THREAT-MODEL.md       #   adversaries against the guard and the number
│   ├── DECISIONS.md          #   decisions, rejected options, and what would reopen each
│   ├── COMPETITORS.md        #   what else exists, and what that leaves standing
│   ├── ROTATION-CADENCE.md   #   issuance cadence as a capability proxy, counted from 0.18.0
│   ├── FIELD-RUN.md          #   first real run: protocol and observed failures
│   ├── SPLUNK.md             #   the Splunk export: contract, transport, receiving side
│   └── report.md             #   generated
├── tests/
│   ├── conftest.py           # puts repo root on sys.path once
│   ├── fixtures/             # synthetic handshake transcripts, marked as synthetic
│   ├── test_pipeline.py      # behaviour by area
│   ├── test_collection.py
│   ├── test_capability.py
│   ├── test_handshake.py
│   ├── test_sprint2.py       # regression, one file per sprint
│   ├── test_sprint6.py       #   correctness fixes F1-F3, regression against 0.5.0
│   ├── test_sprint7.py       #   NSS / LibreSSL thresholds, sourced negative
│   ├── test_sprint8.py       #   disclosure guard boundaries, derived allowlist
│   ├── test_sprint9.py       #   source seam, first-party regime
│   ├── test_sprint10.py      #   adversarial estates, sector label validation
│   ├── test_sprint11.py      #   configurable milestone, decision layer, HTML
│   ├── test_sprint12.py      #   cross-check asymmetry, SPL discipline
│   ├── test_sprint13.py      #   at-rest keys, two clocks
│   ├── test_sprint14.py      #   IPv6 and byte-string guard bypasses
│   ├── test_sprint15.py      #   layout exemption, report drift, citations, prose lint, threshold
│   ├── test_sprint16.py      #   Splunk export, dashboard budget, prose without labels
│   ├── test_sprint17.py      #   hosts not collected, issuance history
│   ├── test_sprint18.py      #   cadence across the 2026 cut, failure classes, rule order
│   ├── test_sprint19.py      #   selection from a seed of named entities
│   ├── test_sprint20.py      #   cadence from coverage, a site read on its www name
│   ├── validate_sigma.py     # executable checks on the repo itself
│   ├── validate_spl.py
│   ├── lint_disclosure.py
│   ├── lint_limitations.py
│   ├── lint_layout.py
│   └── lint_prose.py
├── README.md
├── ENGINEERING.md            # portable standard, every rule traced to a defect
├── CLAUDE.md                 # rules for AI coding sessions: no push to main, no tags
├── CONTRIBUTING.md           # invariants a contributor must not break
├── SECURITY.md               # reporting a defect in the guard
├── LICENSE                   # AGPL-3.0-only
├── LICENSING.md              # dual-license terms
├── NOTICE                    # third-party components and data sources
├── CHANGELOG.md
├── TODO.md                   # open items, each with an acceptance test
├── Makefile                  # `make verify` is the only gate anyone needs
├── pyproject.toml            # installable, console scripts, ruff, mypy, coverage
├── requirements.txt          # mirrors pyproject; pyproject is the source of truth
└── .github/                  # ci.yml calls `make verify` plus hygiene and tag checks;
                              # dependabot moves action pins; the pull request template
```

Code under `collectors/` never opens a connection to a target host, and the
active probe under `active/` reads its targets only from the allowlist, so the
two never share a target.

## Running it

### Prerequisites

- Python 3.11 or newer (`python3 --version`).
- For the active probe only: OpenSSL 3.5 or newer (`openssl version`). Every
  other stage runs without it.
- Network egress to crt.sh for passive collection. The active probe connects to
  allowlisted hosts only, and every other stage is offline.

Command blocks below are safe to paste into zsh, the macOS default shell: they
have no inline comments and no unquoted globs.

### Install

```bash
git clone https://github.com/jerzy99jerzy/pqc-crypto-agility-assessment.git
cd pqc-crypto-agility-assessment
python3 -m venv .venv
source .venv/bin/activate
make install
```

`make install` runs `pip install -e ".[dev]"`, which puts the `pqc-*` console
scripts on your PATH and adds the development tools (pytest, pytest-cov,
[pySigma](https://github.com/SigmaHQ/pySigma), ruff, mypy). Confirm:

```bash
pqc-score --help
make verify
```

`make verify` is the whole local gate: the test suite with its coverage floor,
ruff and mypy, the Sigma and SPL structure checks, the scoring config
validator, the limitations registry, the repository map, the disclosure scan
and the prose lint. CI runs the same target on Python 3.12 and 3.14, plus three
repository checks: no tracked patch files, no host-specific paths, and, on a
tag, a tag that matches the version.

### Stage 1: select the sample (defines your denominator)

Every percentage in the output is a share of the sample selected here, so
selection writes its own record. Use a fixed public ranking file
([Tranco](https://tranco-list.eu/) or an equivalent `rank,domain` CSV);
`pqc-select` records its SHA-256 in the manifest and classifies the domains by
sector:

```bash
pqc-select --ranking tranco_2026_07.csv --suffix .pl --top 10000
```

`make select RANKING=tranco_2026_07.csv SUFFIX=.pl TOP=10000` does the same.

Outputs:
- `config/targets.yaml`: the working target list, git-ignored.
- `data/aggregates/selection_manifest.json`: committed, with hashes and
  per-sector counts and no domain names. A reviewer checks the sample through
  this file, because the domain list itself is never committed.

Watch the console for a rule-collision warning. When a domain matches more than
one sector, the manifest records it. Narrow the matching token in
`config/classification.yaml`; reordering the rules would change which sector
wins and move published counts (T7). From 0.18.0 the manifest records how far:
each sector's count with its rules last and first, and the sectors whose side
of the minimum depends on the order (T21). `pqc-select --ranges-from
config/targets.yaml` adds the ranges to a manifest written before 0.18.0, if
the rules file is the one the manifest pins. Sector keys there must match the
keys in `ananke/scoring/weights.yaml`.

A ranking reads sectors off domain names, so it picks whatever a keyword
matches: faculty sites, small services, and no transport or water at all. From
0.19.0 a sample can instead come from a seed list of named entities, each
sector citing the frame its entities were taken from, a public register or a
named group of operators (`config/seed.example.yaml` shows the format):

```bash
pqc-select --seed config/seed.yaml
```

The seed names organisations and is git-ignored like the targets file. The
manifest records its SHA-256, the counts and the frame names, and no domain.
A seed is refused when a domain is malformed or listed twice, a sector label is
not a plain token, a cited frame is not defined, or its minimum disagrees with
`--min-bucket`. Sectors come from the frame, so no rule order moves a count.

Skip this stage if you supply `config/targets.yaml` by hand. Its shape:

```yaml
sectors:
  finance:    [example-bank.pl, another-bank.pl]
  healthcare: [example-clinic.pl]
```

### Stage 2: passive collection (third-party estate, public data only)

```bash
pqc-collect --targets config/targets.yaml -v
```

`make collect` does the same. The collector queries Certificate Transparency
through crt.sh, fetches the current leaf certificates and writes their
dimensions to `data/raw/certs/<host>.json`. The raw store is git-ignored,
host-level and resumable: on a rerun, hosts still fresh under the 7-day TTL are
skipped, and a host the last run did not collect is asked for again.

Each record says whether the host was collected. A host is not collected when
crt.sh did not answer with a list of log entries, or named current
certificates and none of them could be fetched and read; a host for which
crt.sh holds no current certificate is collected, without a certificate.
From 0.20.0 a name with no current certificate is asked for again as
`www.<name>`, because many organisations serve their site on the www name
alone; when that name has a current certificate, the record reads it and its
history, and `identity` says which name it read. A failed www query leaves the
host not collected, so the next pass asks again. `--no-www-fallback` turns
the second query off. The
run ends with a log line counting the hosts not collected. The same query
returns expired entries too, and the record keeps every issuance as dates and a
serial number, at most the 500 most recent (`--history-limit`), for the cadence
metric in [`docs/ROTATION-CADENCE.md`](./docs/ROTATION-CADENCE.md). Only
current certificates are fetched. A history query for a busy name returns the
largest answer this client asks for; `--timeout` (default 45 seconds) sets how
long to wait for it. `--no-history` asks crt.sh for current
entries only and keeps no history, which is lighter on crt.sh and leaves the
cadence metric nothing to read.

crt.sh is a free community service with rate limits. The client backs off and
retries, so a large target list takes a long time. The first real run kept no
log, and its crt.sh errors could not be told apart afterwards;
[`docs/FIELD-RUN.md`](./docs/FIELD-RUN.md) gives the protocol, with every
command under `tee`. `pqc-runlog` reads those logs and the store and counts
retries and failures by class: rate limiting, each 5xx status, timeouts,
broken connections, answers that are empty or not JSON. It prints no host
name. Then aggregate to sector level:

```bash
pqc-collect --aggregate-only
```

This writes `data/aggregates/sectors.json` (`make aggregate`). Each sector
counts its observed hosts three ways: with a parsed certificate, without a
current certificate, and not collected. A sector in which fewer hosts have a
parsed certificate than the threshold the selection manifest recorded (default
5) is dropped, and the write is refused if a host identifier would reach the
aggregate. The issuance history stays in the raw store; the aggregate carries
only the cadence counts computed from it. Each name with a history is put in
one class by how its certificates were renewed over the 730 days before it was
collected: ahead, last minute, lapsed, or not renewed in the window. The class
is read from coverage, the days on which any certificate naming the name was
valid, so several certificates for one name do not read as renewals days apart
as they did before 0.20.0. Cadence has its own minimum, counted on the names
with a history, so a sector can publish cadence while its certificate counts
stay suppressed. A different `--min-bucket` here fails with exit 2,
unless `--min-bucket-override-reason` gives the reason, which the aggregate
records.

### Stage 3: HNDL scoring

```bash
pqc-score --from-store
```

`make score` does the same. It reads the raw store, applies the model in
`ananke/scoring/weights.yaml` and writes
`data/aggregates/hndl_sector_scores.json` at sector level. Two diagnostics:

```bash
pqc-score --validate-config
pqc-score --explain '{"sector":"finance","key_quantum_vulnerable":true,
  "signature_quantum_vulnerable":true,"valid_beyond_milestone":true,
  "validity_days":398}'
```

`--validate-config`, also `make validate`, checks saturation, floors, weights
and bands. It exits non-zero on an error-severity issue, such as a fixed cap
that saturates the top sectors, and CI runs it. `--explain` prints the
per-component breakdown for one subject. Weights and horizons are edited in the
YAML; the scorer holds no constants of its own.

### Stage 4: endpoint capability (optional, needs an inventory export)

This stage answers how many hosts have a crypto stack that can negotiate a
hybrid group at all, which decides whether a finding becomes a policy ticket or
an upgrade ticket. The input is a software-inventory CSV, such as a Defender
`DeviceTvmSoftwareInventory` export, with device, name, vendor and version
columns.

```bash
pqc-capability --inventory software_export.csv
pqc-capability --check openssl 3.4.1
```

The first command writes `data/aggregates/pqc_capability.json` (`make
capability INVENTORY=software_export.csv`); the second resolves a single
library and version and prints the verdict. Verdicts are `capable`,
`not_capable`, and `unknown` for libraries whose threshold has not been
verified. Each threshold in `config/pqc_capability.yaml` names its source.
Device identifiers are counted and then discarded; none is written to disk.

### Stage 5: active PQC demonstration (own and reference hosts only)

```bash
openssl version
pqc-handshake --allowlist config/reference_hosts.yaml
```

`openssl version` must report 3.5 or later; `make handshake` runs the second
line. The probe makes one TLS 1.3 handshake per allowlisted host, offering
`X25519MLKEM768` and reading back the negotiated group. It refuses to run below
OpenSSL 3.5, because a negative result from an older client would say nothing
about the server. Add your own infrastructure under `self` and keep the
reference implementations under `reference`. To keep a raw transcript for
audit:

```bash
pqc-handshake --allowlist config/reference_hosts.yaml --capture-dir captures/
```

`captures/` is git-ignored.

### Stage 6: the report

```bash
pqc-report
```

`make report` does the same. It renders `docs/report.md` from the committed
aggregates and scans its own output for host-like strings before writing. A
missing input produces an explicit "no data" section, and a missing selection
manifest produces a "no denominator reported" note with no percentage.

`pqc-report --format html` renders the same aggregates into one self-contained
file. For a first-party estate it also draws a horizon chart from the
certificates' validity dates, read from the raw store. For a third-party estate
it leaves the chart out, because unique date pairs are searchable in CT
([`docs/THREAT-MODEL.md`](./docs/THREAT-MODEL.md), A7).

### Stage 7: Splunk export (optional, to your own collector)

`pqc-splunk` sends the committed aggregates to a Splunk
[HTTP Event Collector](https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/10.4/get-data-with-http-event-collector/http-event-collector-rest-api-endpoints),
one sourcetype per artefact. It reads `data/aggregates/` and nothing else, and
every event passes the disclosure guard on its own before anything is written
or sent. The handshake record is not exported (T1). The field contract, the
transport rules and the receiving side's configuration are in
[`docs/SPLUNK.md`](./docs/SPLUNK.md).

Write the batch to a file and read it before anything leaves the machine:

```bash
pqc-splunk --dry-run
pqc-splunk --out exports/assessment.json
```

`make splunk-export` writes the same batch under a timestamped name, and
`exports/` is git-ignored. Events go to the token's default index unless
`ANANKE_HEC_INDEX` names another before the batch is written.

The next two blocks each ask for a value, and a command that reads input takes
the rest of a paste as its answer, so each block is one line, pasted alone. The
first asks for the collector's address, `https://` with the port. The second
asks for the token without echoing it and refuses an empty value or one that
carries whitespace: `IFS= read` keeps the stray space a paste brings along,
which a plain `read` would trim without a word. The token goes to a file only
you can read. Where `pbcopy` exists, as on macOS, the block then empties the
clipboard the token was pasted from.

```bash
printf 'HEC URL: ' && IFS= read -r ANANKE_HEC_URL && export ANANKE_HEC_URL
```

```bash
printf 'HEC token: ' && IFS= read -rs ANANKE_T && echo && if [ -z "$ANANKE_T" ] || printf '%s' "$ANANKE_T" | grep -q '[[:space:]]'; then echo "STOP: the token is empty or carries whitespace"; else (umask 077 && mkdir -p "$HOME/.config/ananke" && printf '%s\n' "$ANANKE_T" > "$HOME/.config/ananke/hec.token") && echo "token file written, ${#ANANKE_T} characters"; fi; unset ANANKE_T; if command -v pbcopy >/dev/null; then pbcopy < /dev/null && echo "clipboard emptied"; fi
```

A collector whose certificate comes from a private CA needs that CA's PEM. Put
it at `~/.config/ananke/hec-ca.pem`; this line trusts it when it is there and
says so when it is not:

```bash
if [ -f "$HOME/.config/ananke/hec-ca.pem" ]; then export ANANKE_HEC_CA_BUNDLE="$HOME/.config/ananke/hec-ca.pem" && echo "trusting the CA in hec-ca.pem"; else echo "no hec-ca.pem, so the system trust store decides"; fi
```

Then test the path and send the file you reviewed:

```bash
export ANANKE_HEC_TOKEN_FILE="$HOME/.config/ananke/hec.token"
pqc-splunk --check
pqc-splunk --send-file exports/assessment.json
```

`--check` asks the collector's health endpoint whether the route, the firewall
and the certificate let this host through, without the token and without data.
Certificate verification has no off switch. Exit codes: 2 for configuration, 3
when the guard refuses an event and nothing is written or sent, 4 when delivery
fails, with the status and the first thing to check.

### One-shot

With `config/targets.yaml` in place:

```bash
make collect aggregate score report
```

### Troubleshooting

- `command not found: pqc-score`: the venv is not active, or `make install` was
  skipped. Run `source .venv/bin/activate`, then `make install`.
- `crt.sh unreachable after N attempts`, or a high count in `not collected` at
  the end of a run: the service is rate-limiting or down. Raise `--rate`
  (seconds between calls) and rerun; the store resumes, and the rerun asks only
  for the hosts not yet collected. If crt.sh keeps timing out on large
  histories, `--no-history` makes each query smaller.
- `preflight failed: OpenSSL 3.0.x cannot offer X25519MLKEM768`: expected on
  older OpenSSL. Only Stage 5 needs 3.5.
- `DisclosureViolation` on report or aggregate: a host identifier reached the
  output, and the guard stopped the write. Find where the identifier came from;
  suppressing the error would publish it.
- Coverage below the floor: logic coverage regressed. `make coverage` shows the
  missing lines.
- `pqc-splunk` exits 4 with `certificate is not trusted`: the collector's
  certificate comes from a CA this machine does not trust. Point
  `ANANKE_HEC_CA_BUNDLE` at that CA's PEM. With `unreachable`, something between
  this host and the collector is in the way, and `pqc-splunk --check` tests that
  path alone.

## Current state

Known gaps that change the published numbers, each with its item in
[`TODO.md`](./TODO.md):

- Sector classification is keyword-based, so rule order is a free parameter
  that moves published counts (T7). The committed selection manifest predates
  the range that measures it (T21) until the next run adds it.
- The cadence classes rest on thresholds this project chose and has not yet
  calibrated against an estate whose automation is known (T33,
  [`docs/ROTATION-CADENCE.md`](./docs/ROTATION-CADENCE.md)), and the committed
  aggregate predates them. Coverage counts a name as covered while any
  certificate naming it is valid, so the lapses it counts are a lower bound.
- No handshake record is committed and no `self` host is declared (T1, T2).
- The only real collection, from 2026-08-06, covers one sector of nine, and
  that sector is below the minimum bucket, so the committed aggregate publishes
  no sector ([`docs/FIELD-RUN.md`](./docs/FIELD-RUN.md)).
- For the same reason the Splunk export of the committed aggregates carries two
  events, the selection and the run, and no sector. Nothing on the Splunk side
  has run against a live indexer yet (T29).

## Documentation

| Read | When |
| --- | --- |
| [`docs/MVP.md`](./docs/MVP.md) | you want what finished means for each audience |
| [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md) | you want what talks to what, with a block-to-document index |
| [`docs/MECHANISMS.md`](./docs/MECHANISMS.md) | you want how each mechanism works |
| [`docs/METHODOLOGY.md`](./docs/METHODOLOGY.md) | you want what may be claimed from the data, and the defect log |
| [`docs/THREAT-MODEL.md`](./docs/THREAT-MODEL.md) | you review the guard and the number as a security boundary |
| [`docs/DECISIONS.md`](./docs/DECISIONS.md) | you want the rejected options and what would reopen each |
| [`docs/FIELD-RUN.md`](./docs/FIELD-RUN.md) | you run the pipeline against a real target set |
| [`docs/SPLUNK.md`](./docs/SPLUNK.md) | you send the assessment to Splunk, or configure the receiving side |
| [`docs/COMPETITORS.md`](./docs/COMPETITORS.md) | you want what else exists and what that leaves standing |
| [`docs/ROTATION-CADENCE.md`](./docs/ROTATION-CADENCE.md) | you want the issuance-cadence proposal |
| [`detection/README.md`](./detection/README.md) | you deploy the detection pack and want its validation status |
| [`ENGINEERING.md`](./ENGINEERING.md) | you want the standard this repository is held to |
| [`CONTRIBUTING.md`](./CONTRIBUTING.md) | you change the repository |
| [`CHANGELOG.md`](./CHANGELOG.md) | you want every release, with each defect named |
| [`TODO.md`](./TODO.md) | you want what is not done, each item with an acceptance test |

## Security

To report a defect in the guard, the allowlist or the provenance field, see
[`SECURITY.md`](./SECURITY.md).

## Author

Jerzy Siwecki, Warsaw. Security engineering, detection, cloud posture and
AI-native security automation.

## On the name

**ANANKE** comes from "Ananke", the 1971 story by Stanisław Lem that closes the
Pilot Pirx cycle; in English it appears in *More Tales of Pirx the Pilot*
(1982). The Greek word, Ἀνάγκη, is the personification of necessity.

**Necessity.** The regulatory milestones, and the Q-Day horizon behind them,
are fixed points that a migration programme has to plan around.

**Inherited brittleness.** In Lem's story a control system fails because it was
trained into the rigid, compulsive habits of the man who built it, and those
habits hold until conditions move outside what they were formed for.
Cryptography hard-wired into an estate behaves the same way: it works until the
environment changes, and then there is no seam through which to replace it.
This project counts how much of an estate is wired that way.

The name also keeps away from a triumphalist register. *The Invincible*, a
better-known Lem title, would be the wrong name for a tool that publishes a
list of what it cannot see.

### Naming convention

Tools in this line are codenamed after Lem, following `phantomatics`, named for
*fantomatyka* in *Summa Technologiae*, Lem's 1964 book on the future of
technology.

Each name follows from its job. A repository slug is a search term, so it stays
descriptive: `pqc-crypto-agility-assessment` tells someone who has never heard
of the project what it does. Console scripts are typed by hand and grouped by
domain, so they stay `pqc-*`. An import path is a namespace and has to be
unique, so the code lives in one package, `ananke`. Until v0.10.0 it lived in
five top-level packages, `collectors`, `active`, `scoring`, `inventory` and
`reporting`, and installing the wheel put five generic names into
site-packages, where any other package could collide with them. The
distribution installs as `pqc-crypto-agility-assessment` and imports as
`ananke`.

## Licensing

Dual-licensed: **AGPL-3.0-only** (see [`LICENSE`](./LICENSE)) **or** a commercial
license from the author. Running a modified version as a network service under
AGPL-3.0 obliges you to release your source (AGPL section 13); a commercial
license waives that. Details and contact in [`LICENSING.md`](./LICENSING.md).

Copyright (c) 2026 Jerzy Siwecki.
