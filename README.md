# Version identity and data integrity in backup restores

**[Reproduction guide and execution records](EXTENSION.md)** · [Engine queries](analysis/engine_queries.csv) · [Fault checks](analysis/fault_rules.csv) · [Paired costs](analysis/repeat_costs.csv)

The expanded study contains 352 restore commands across five successful GitHub Actions runs. The 60 initial commands are included once. The extension adds 292 commands and 22 raw JSON records. The workloads are Linux kernel releases, GovInfo Title 21 editions, IANA time-zone distributions and NYC green taxi Parquet files.

| Question | Observed result |
|---|---|
| Requested date present | 40/40 exact for each engine under the four matched policies |
| Requested date absent | Duplicity time queries returned 24 other versions. Restic filtered by a unique tag rejected 24 requests. |
| Altered source before capture | 48/48 successful restores matched the captured tree and differed from the earlier intended state. |
| Stored object damage or loss | 24/24 attempts reported nonzero exit status. All 12 clean controls passed. |
| Output saved by one direct increment vs two fulls | Linux 49.7290%, GovInfo 21.3550%, time zones 39.2221%, taxi 0.0046% in the primary builds |

The comparison measures different query semantics. It cannot establish a general engine ranking. Only Duplicity was used for the external OpenPGP migration and encrypted-output comparisons. The four histories are fixed case studies. A clean reference recorded after an unintended change would not expose that change.

## Recompute from the stored records

Use Python 3.11 or later in the repository root. No credentials, network access or third-party Python packages are required after downloading the archive.

```sh
python -m unittest -v
python verify.py
python extension_checks.py
```

Run `python acceptance.py` to regenerate the earlier two-history acceptance comparison separately. The new analysis uses [extended choices](analysis/extended_choices.csv) for all four histories. The original study below remains available for historical comparison. Its HTML covers only the first two workloads.

## Original two-history study



This repository compares a fresh Linux execution with Dot's measurements in Revision 3. It separates source checks, actual restore attempts and arithmetic derived from existing tables.

**[Open the analysis tables](analysis) · [Read the methods](METHODS.md) · [Inspect the Actions run](https://github.com/LaylaUJ/backup-reproduction/actions/runs/50472101884)**

Download [comparison.html](comparison.html) and open it locally for an interactive comparison. Select dates to see which policies meet that requirement at the lowest observed encrypted output size. All data are embedded in the file.

### Linux migration

A separate hybrid-only process staged the readable objects for each restore with a fresh cache. Each arm was tested at four experimental dates on one Duplicity chain.

| Strategy | Dot exact | New exact | Dot bytes | New bytes |
|---|---:|---:|---:|---:|
| RSA only | 0/4 | 0/4 | 281,206,274 | 281,151,372 |
| Hybrid recipient rewrap | 4/4 | 4/4 | 281,237,915 | 281,183,012 |
| Fresh hybrid encryption | 4/4 | 4/4 | 281,256,591 | 281,201,672 |

Rewrapping preserved each of the 35 encrypted payloads within the new run. The gap was **18,660 bytes** (0.006636% of fresh output), compared with 18,676 bytes in Dot's archive. Data volumes accounted for the entire 16-byte difference between gaps. The new class gaps were 16,164 bytes for volumes, 479 for manifests and 2,017 for signature archives. All 35 individual differences were positive in both runs. The median was 677 bytes and the range was 50–1,813 in each.

The four source inventories matched exactly. None of the 35 unencrypted Duplicity archive objects shared the same SHA-256 digest across runs. Differences therefore existed before encryption. The available evidence does not isolate their causes. The rewrap and fresh paths also use different encrypted packet formats. The measured gap is specific to these workflows.

### Rebuilds

All 48 binary exactness decisions and all 12 policy object counts matched the paper. Each workload produced the same matrix. A wrong date means Duplicity exited zero and returned the indicated version. The only nonzero exits occurred with the final increment alone. The worker opened the three objects, but Duplicity lacked a full backup.

| Policy | t0 | t1 required | t2 | t3 required |
|---|---|---|---|---|
| Full history | Exact | Exact | Exact | Exact |
| Trimmed from t1 | Wrong → t1 | Exact | Exact | Exact |
| Required only | Wrong → t1 | Exact | Wrong → t1 | Exact |
| Independent fulls | Wrong → t1 | Exact | Wrong → t1 | Exact |
| Latest full only | Wrong → t3 | Wrong → t3 | Wrong → t3 | Exact |
| Final increment only | Exit 30 | Exit 30 | Exit 30 | Exit 30 |

Across both workloads, 40 commands exited zero but only 24 returned the requested inventory. Exit status alone would have accepted 16 wrong versions. The remaining eight checks failed with exit 30.

| Comparison | Dot bytes saved | New bytes saved | Dot saving | New saving |
|---|---:|---:|---:|---:|
| Linux required only vs independent fulls | 278,184,504 | 278,137,259 | 49.7286% | 49.7290% |
| GovInfo required only vs independent fulls | 2,175,363 | 2,173,596 | 21.3547% | 21.3550% |
| Linux full history vs required only | −32,859 | −32,705 | −0.0117% | −0.0116% |
| GovInfo full history vs required only | −4,727,784 | −4,723,440 | −59.0127% | −59.0078% |

The second policy supplies the denominator. Negative savings indicate extra bytes. All 12 [new policy byte totals](analysis/policies.csv) were lower than the archived figures. The direction and ranking agreed. The operational trade-off differs by workload. Keeping both optional dates cost 32,705 extra bytes on Linux and 4,723,440 on GovInfo.

### What can be verified

* [Raw run records](results) contain per-object lengths, packet checks, inventory hashes, decryption counts, exit codes and restore classifications. [Provenance](provenance.json) identifies the execution commit and artifact digests. The earlier [preflight run](https://github.com/LaylaUJ/backup-reproduction/actions/runs/50471582415) was cancelled after an input metadata mismatch. Its outputs are excluded.
* [Reference evidence](reference) contains Dot's migration data and transcribed paper values. The old rebuild table gives binary exactness and aggregate outcomes. It cannot establish which old cells returned which wrong versions. The [new per-cell results](analysis/outcomes.csv) come from actual restore attempts.
* [Synthetic sensitivity](analysis/synthetic_sensitivity.csv) recalculates the 15 nonempty date sets from the published pilot table. For t1 and t3 the trimmed policy saves 1,154,585 bytes (48.0094%) against independent fulls. The original deterministic generator, envelope implementation and 20 restore records were unavailable. This result is arithmetic only.
* The experiment shares Dot's OpenPGP controller and worker. It uses the pinned source commit documented in [Methods](METHODS.md). The source package declares 6.3.1, while the draft labels it 6.3.3. The separate GnuPG 2.5.25 packet inspection remains reference evidence only.

### Check the archived results

With Python 3.11 or newer, run the following from the repository root.

```sh
python -m unittest -v
python verify.py
python report.py
```

These commands require no network access. They verify the recorded hashes, recompute the tables and regenerate the HTML. See [Methods](METHODS.md) to rerun the experiments from public inputs. The input sources are [kernel.org](https://cdn.kernel.org/pub/linux/kernel/v6.x/) and [GovInfo](https://www.govinfo.gov/bulkdata/CFR). The original manuscript, production credentials and newly generated private keys are excluded.
