# Reproducing the measurements

## Evidence and scope

The supplied Full_Linux_Release_Backup_Benchmark.zip has SHA-256 `96f18cba73fa76d4a95d8f0b89cc5b4c093e95ef2429507a72f28b30087956a8`. Its archived JSON and compressed inventory are under [reference](reference). The baseline in [revision3.json](reference/revision3.json) was transcribed from Tables 2–4 and the exactness matrix in RSA_Backup_Manuscript_Revision_3.docx (SHA-256 `d8afd2d9b0138d88c62fe561d4df784a7c2fc33c95e8de60640aa178962b58ec`). The draft itself is excluded.

The reproduction has a separate Python driver, backup construction, input checks, restore classification and analysis. The two OpenPGP JavaScript programs are adapted from the supplied harness, with fixture paths adjusted. This is a new execution using a shared cryptographic implementation. The runner never reads Dot's byte totals or restore decisions. A preflight comparison against known input hashes prevents measuring the wrong source trees.

The [RFC 9980 Appendix A.2 messages and example key](https://www.rfc-editor.org/rfc/rfc9980.html#appendix-A.2) are public interoperability fixtures. The original manifest also describes a certificate omitted from the bundle and unused here. No operational key is included. Disposable keys and decrypted objects stay in temporary directories.

## Rerun on GitHub

Choose **Actions → Reproduce → Run workflow**. The default matrix starts seven Linux jobs and one job for all six GovInfo policies. For only the government data enter `["gov"]`. Each run consumes Actions minutes. Download and extract the eight JSON artifacts into an empty `runs/` directory, then run `python3 compare.py runs`. Generated analysis files replace the local CSVs. The committed evidence in `results/` stays unchanged.

## Rerun on Linux

Use a fresh Debian 13 environment, Python 3.13, Duplicity 3.0.4, Node 24.24.0 with npm, GNU tar, coreutils, curl, xz-utils, Git, GnuPG and CA certificates. Use a case-sensitive filesystem with symlink support and ample temporary space. The workflow installs packages in a disposable container. The build installs npm 12.2.3 globally in that container. Use an isolated environment. The source archive is checked before extraction. The Debian image and runner updates can change over time.

```sh
bash build.sh
for job in migration H T R I L F gov
do
  python3 -u experiment.py "$job" || exit 1
done
python3 sources_check.py data
python3 audit.py data
python3 compare.py runs
python3 -m unittest -v
```

For offline analysis use Python 3.11 or later and run `python audit.py`, `python compare.py results` and `python -m unittest -v`. No third-party Python packages are needed. The [independent source check](sources_check.py) also needs Git and the eight archives in [sources.json](sources.json). It streams the base tarball and applies each cumulative patch only to affected files in a temporary directory. On Windows Git may warn that temporary copies lack execute bits. The verifier reads modes from tar and patch metadata and checks the resulting hashes.

## Data preparation

* [Linux releases](https://cdn.kernel.org/pub/linux/kernel/v6.x/) use the 6.12 tarball and cumulative patches 1, 2 and 3, each applied to the base. The source digests match the supplied reference. Publisher signatures were not verified independently. Extraction applies umask 022 and normalizes redundant dot components in symlink targets to match the reference. All four snapshots have 86,680 paths including 62 symbolic links.
* [GovInfo CFR bulk data](https://www.govinfo.gov/bulkdata/CFR) use the Title 21 ZIP for each edition from 2022 to 2025. Each ZIP has nine members. CRC checks and exact member names are required. Only the filenames change to vol1.xml through vol9.xml. See [member hashes and dates](analysis/govinfo_members.csv). The REVISED title-page year predates the edition for 2022 volume 5, 2023 volume 4 and 2025 volume 7. AMDDATE is a separate field.
* Four experimental UTC midnights start on 2026-10-01. A changed file is dated 60 seconds before its backup and unchanged files retain preceding modification times. Fingerprints cover sorted compact JSON of paths, regular-file lengths, SHA-256 values and modes, plus literal symlink targets. Empty directories, timestamps, ownership and extended attributes are outside the comparison.

## Measurements

Duplicity runs with internal encryption disabled and a 10 MB volume setting. The same-object experiment applies three external OpenPGP treatments to one full and three increments. A hybrid-only worker stages readable artifacts for each cold restore. The old RSA key is unavailable to this worker. The controller also verifies both RFC messages, bulk preservation under rewrap, replacement under fresh encryption and plaintext equality.

| Code | Policy | Construction |
|---|---|---|
| H | Full history | Full at t0, then t1, t2, t3 increments |
| T | Trimmed | Full at t1, then t2 and t3 increments |
| R | Required only | Full at t1 and direct increment to t3 |
| I | Independent fulls | Fulls at t1 and t3 in one repository |
| L | Latest full | t3 full without its separate signature catalogue |
| F | Final increment | Only the t2 to t3 increment retained from H |

Only fresh hybrid output counts toward rebuild costs. Additional control encryptions used by the harness are excluded. A restore is **Exact** when every retained artifact decrypts, Duplicity exits zero and the inventory equals the requested tree. **Wrong-version** requires the same successful processing but a match to a different date. **Other** includes a nonzero exit or unmatched inventory. An empty returned-date cell means no tree matched.

The required dates are t1 and t3. For eligible policies P and Q the reported percentage is 100 × (bytes_Q − bytes_P) / bytes_Q, with Q positive. Negative values mean P emitted more. Each count sums encrypted object lengths. The two migration arms use different packet formats, so the gap cannot isolate the effect of session-key replacement. These measurements do not establish physical I/O, network transfer, runtime, native recipient changes or population averages.

## Limits

The 48 historical rebuild logs and original synthetic generator were absent. Real-workload policies were reconstructed from the manuscript. The synthetic table permits all 15 nonempty requirement sets to be evaluated arithmetically. Its original 20 restore checks cannot be established by that calculation. The new run does not repeat Dot's separate GnuPG 2.5.25 packet inspection. It checks packet headers in JavaScript. The supplied source build identifies itself as 6.3.1 at commit `12bc9727adc966444b802ea7d482b640dc9ed825`. Describing the measured code as the npm 6.3.3 release would be inaccurate.

Run "node test_selector.cjs" after generating the report to check all 16 selector states, including an empty selection.
