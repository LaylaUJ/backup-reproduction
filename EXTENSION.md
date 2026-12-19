# Reproduction guide for the four-history study

## Read the data offline

Use Python 3.11 or later. Run the following from the repository root. These checks require only the standard library.

```sh
python -m unittest -v
python verify.py
python extension_checks.py
```

The first verification command reads the original 13 records. The last command validates the extension records, recomputes the expanded tables and audits the paired builds. The original analysis/*.csv files and comparison.html document the first two workloads. For the expanded article use these outputs.

| Question | Location |
|---|---|
| Source sizes and digests | expected.csv, public_inputs.json, sources.json |
| All primary retention queries | analysis/engine_queries.csv |
| Duplicity object counts and output | analysis/extended_costs.csv |
| Post hoc policy selection | analysis/extended_choices.csv |
| Fault outcomes, intended and captured digests | extension/fault-*.json, analysis/fault_checks.csv |
| Acceptance under fault injection | analysis/fault_rules.csv, analysis/fault_summary.csv |
| Paired output sensitivity | analysis/repeat_costs.csv |
| Fixed-object Linux migration | results/linux-migration.json, analysis/migration*.csv |

H denotes full history, T trimmed, R required only, I independent fulls, L latest full, F final increment. In engine_queries.csv, present means a manifest endpoint or surviving snapshot tag exists. An orphaned increment can have a manifest but no working chain. An empty matched field means the observed tree did not equal a known snapshot. No stored keys or encrypted backup files are needed to recompute these tables. The original private artifacts permit validation of the logged measurements, not independent decryption of the discarded experiment files.

## Experiments

| Workflow run | Jobs | Restore commands |
|---|---|---:|
| [Original](https://github.com/LaylaUJ/backup-reproduction/actions/runs/50472101884) | Duplicity Linux and GovInfo plus fixed-object migration | 60 |
| [Second engine](https://github.com/LaylaUJ/backup-reproduction/actions/runs/50475848963) | Restic on Linux and GovInfo | 32 |
| [Additional workloads](https://github.com/LaylaUJ/backup-reproduction/actions/runs/50475895867) | Both engines on IANA releases and NYC taxi Parquet files | 80 |
| [Controlled faults](https://github.com/LaylaUJ/backup-reproduction/actions/runs/50475958884) | Isolated challenges on GovInfo, IANA and taxi | 84 |
| [Cost repeats](https://github.com/LaylaUJ/backup-reproduction/actions/runs/50476148592) | Four additional paired builds on each smaller history | 96 |

The initial subset and extension are separate. The 64 matched Duplicity queries are a subset of 96 Duplicity policy tests. The date-set sensitivity calculations reuse those observations. There are 352 distinct restore commands, not 352 independent replications. For each run the metadata in provenance.json or extension/*.meta include the experiment commit, job links, GitHub artifact SHA-256 values and hashes of the JSON members. Reviewers can validate the member hashes offline. Verifying the original Actions archives against GitHub requires private repository access while the artifacts are retained.

## Re-execution

Read [METHODS.md](METHODS.md) for the original workflow. Use **Actions → Extension → Run workflow** for the added experiments. Each line below is a separate input to the jobs box. Each execution consumes Actions minutes. Packages are installed in an isolated Debian 13 container. For exact script history, use the head_sha in each .meta file. Runner images, packages and download availability can change.

```json
["restic-linux","restic-gov"]
```
```json
["dup-tz","dup-taxi","restic-tz","restic-taxi"]
```
```json
["fault-tz","fault-taxi","fault-gov"]
```
```json
["repeat-taxi","repeat-tz","repeat-gov"]
```

For a local Linux experiment, follow the isolated environment instructions in METHODS.md, also install Restic 0.18.0 and run one or more commands below. The OpenPGP build is needed for workloads.py and repeat_cost.py. The scripts check input digests and create temporary repositories. Keep the resulting runs directory separate from the committed evidence. Rebuilds use fresh randomness. The archived verification commands authenticate the archived record set only.

```sh
python3 restic_study.py gov
python3 workloads.py tz
python3 fault_study.py taxi
python3 repeat_cost.py gov
```

### Scope of the comparisons

Restic snapshots carry unique tags t0 through t3. After all four snapshots are written, forget removes references in sequence t0, t2, t1 without pruning. The tests run restore latest with an exact tag and verification enabled. Duplicity selects by time from separately built histories. The common subsets H, T, R and L align requested and retained dates, not encryption, query semantics or storage representation. Restic does not take part in the RSA retirement test.

The IANA releases 2023d, 2024a, 2024b and 2025a use the original regular files. The January–April 2024 NYC green taxi Parquet files are renamed to green.parquet and replace each other. The ZIP, tarball and Parquet hashes pin the source bytes. The taxi data remain at the publisher. No individual trip data are retained here.

For the fault tests each engine, smaller corpus and required date receives seven fresh single-version builds. The clean source inventory precedes any mutation. The captured digest records the tree supplied to the engine. For source changes only a temporary copy is edited. Within that copy the largest file is chosen with path order breaking ties. The low bit of its middle byte, mode 0644 to 0600, a renamed path, and substitution of the preceding tree are separate cases. The storage cases use a fresh repository copy. The target is Duplicity volume 1 or the Restic pack containing the longest data blob. A bit is changed at the volume or blob midpoint, or the whole corresponding file is removed. Duplicity uses a plain compressed archive in this arm. Restic uses its native encrypted repository. The challenges test visible failures and state comparisons under these conditions, not malicious manipulation of trusted references.

The four additional paired builds alternate the order of R and I within one job per smaller history. The original build supplies the first of five pairs. These repeats were added after observing the small taxi gap. The reported ranges do not estimate cross-host uncertainty.
