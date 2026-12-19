"""Build a self-contained HTML comparison from the validated records."""

import csv
from pathlib import Path

from audit import OUT, sensitivity
from compare import analyze


def read(name):
    with (OUT / (name + ".csv")).open() as f:
        return list(csv.DictReader(f))


def table(head, rows):
    return (
        '<div class="scroll"><table><thead><tr>'
        + "".join("<th>" + x + "</th>" for x in head)
        + "</tr></thead><tbody>"
        + "".join(
            "<tr>" + "".join("<td>" + str(x) + "</td>" for x in row) + "</tr>"
            for row in rows
        )
        + "</tbody></table></div>"
    )


def num(v):
    return f"{int(v):,}"


names = {
    "H": "Full history",
    "T": "Trimmed from t1",
    "R": "Required only",
    "I": "Independent fulls",
    "L": "Latest full only",
    "F": "Final increment only",
}


def report(root):
    analyze(root)
    sensitivity()
    cells = read("outcomes")
    pol = read("policies")
    mig = read("migration")
    mlogs = read("migration_restores")
    res = []
    for k in ("Exact", "Wrong-version", "Other"):
        res.append(f"<div><b>{sum(x['outcome'] == k for x in cells)}</b>{k}</div>")
    out = (
        """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Encrypted backup reproduction</title>
<style>
*{box-sizing:border-box}body{max-width:990px;margin:auto;padding:4vw 24px;color:#162e40;font:16px/1.55 system-ui,sans-serif;background:#fff}
small{color:#406371;font-weight:600;letter-spacing:.1em}h1,h2,h3{line-height:1.18;letter-spacing:-.025em}h1{font-size:clamp(30px,4vw,46px);margin:14px 0 20px}h2{margin-top:38px;border-top:2px solid #cbdada;padding-top:20px}
.stats{display:flex;gap:12px;flex-wrap:wrap}.stats div{background:#ecf4f5;padding:14px 20px;flex:1}.stats b{display:block;font-size:34px}
table{width:100%;border-collapse:collapse;white-space:nowrap;font-size:14px;font-variant-numeric:tabular-nums}td,th{padding:9px 12px;text-align:right;border-bottom:1px solid #dce4e8}td:first-child,th:first-child{text-align:left}th{background:#193f52;color:white}.scroll{overflow:auto;margin:14px 0}
span{display:inline-block;width:100%;padding:3px 7px;text-align:center;border-radius:3px}.Exact{color:#005943;background:#d9f3e9}.Wrong-version{color:#813604;background:#ffebcf}.Other{color:#6a3547;background:#f5e5eb}a{color:#006967}
fieldset{border:0;padding:0;margin:12px 0}label{display:inline-block;margin-right:12px;background:#eef4f6;padding:6px 14px}input{accent-color:#006967}#choice{padding:12px 16px;background:#e7f5ed}details{margin:20px 0}summary{cursor:pointer;font-weight:600}footer{margin-top:34px;color:#49606e}
@media print{body{padding:0;font-size:12px}table{font-size:10px}.scroll{break-inside:avoid}td,th{padding:4px}h2,h3{break-after:avoid}.scroll{overflow:visible}}
</style><main><small>REPRODUCTION STUDY &nbsp; / &nbsp; DECEMBER 2026</small>
<h1>Can a backup restore the requested version?</h1>
<p>Two public source histories, six retention policies and four requested dates per policy. Each restore is compared with the complete expected inventory. These 48 checks are separate from the 12 migration checks below.</p>
<div class="stats">"""
        + "".join(res)
        + "</div>"
    )
    out += "<h2>Required dates and output costs</h2><p>Select one or more dates to identify the lowest measured output among policies that returned every requested version. The study requires t1 and t3. Changing the selection only filters the measured rows.</p><fieldset><legend>Required snapshots</legend>"
    for i in range(4):
        out += f'<label><input type="checkbox" value="{i}" {"checked" if i in (1, 3) else ""}> t{i}</label>'
    out += '</fieldset><div id="choice" role="status">Enable JavaScript for the date selector.</div>'
    for w, title in [
        ("linux", "Linux 6.12 through 6.12.3"),
        ("gov", "GovInfo Title 21, 2022–2025"),
    ]:
        out += f"<h3>{title}</h3>"
        matrix = []
        cost = []
        for p, n in names.items():
            d = next(x for x in pol if x["workload"] == w and x["policy"] == p)
            line = [n]
            for x in cells:
                if (x["workload"], x["policy"]) != (w, p):
                    continue
                category = x["outcome"]
                label = {
                    "Exact": "Exact",
                    "Wrong-version": "Wrong → t" + x["returned"],
                    "Other": "Exit " + x["exit"],
                }[category]
                line.append(f'<span class="{category}">{label}</span>')
            matrix.append(line)
            cost.append(
                [
                    f'<strong data-w="{w}" data-mask="{d["run_mask"]}" data-cost="{d["run_bytes"]}">{n}</strong>',
                    d["dot_count"] + " / " + d["run_count"],
                    num(d["dot_bytes"]),
                    num(d["run_bytes"]),
                    f"{int(d['run_minus_dot']):+,}",
                ]
            )
        out += table(["Requested date", "t0", "t1", "t2", "t3"], matrix)
        out += table(
            ["Policy", "Objects · Dot / run", "Dot bytes", "Run bytes", "Run − Dot"],
            cost,
        )
    out += "<p>Wrong means exit zero with another date’s exact inventory. Exit 30 indicates that Duplicity found no full backup in the final-increment repository. The latest full excludes its separate signature catalogue.</p>"
    out += "<h3>Equal required-date coverage</h3>" + table(
        ["Workload", "Evidence", "P", "Q", "Bytes saved", "Saving"],
        [
            [
                "Linux" if x["workload"] == "linux" else "GovInfo",
                x["source"],
                names[x["P"]],
                names[x["Q"]],
                num(x["saved"]),
                f"{float(x['percent']):.4f}%",
            ]
            for x in read("costs")
        ],
    )
    out += "<p>Saving equals 100 × (Q − P) / Q using encrypted output bytes. Negative values indicate extra output.</p><h2>Linux migration on one chain</h2>"
    out += table(
        ["Strategy", "Dot exact", "Run exact", "Dot bytes", "Run bytes"],
        [
            [
                label,
                ref,
                str(
                    sum(x["strategy"] == key and x["outcome"] == "Exact" for x in mlogs)
                )
                + "/4",
                num(mig[-1]["dot_" + key]),
                num(mig[-1]["run_" + key]),
            ]
            for key, label, ref in [
                ("rsa", "RSA only", "0/4"),
                ("rewrap", "Hybrid rewrap", "4/4"),
                ("fresh", "Fresh hybrid", "4/4"),
            ]
        ],
    )
    out += table(
        ["Fresh minus rewrap", "Objects in run", "Dot gap (bytes)", "Run gap (bytes)"],
        [
            [r["class"].title(), r["run_count"], num(r["dot_gap"]), num(r["run_gap"])]
            for r in mig
        ],
    )
    out += "<p>These are whole encrypted object lengths. Different packet formats limit attribution of the gap. The new execution uses Dot’s OpenPGP controller and worker with independent archive orchestration and analysis.</p>"
    out += "<h2>Synthetic pilot</h2><p>Arithmetic only. Dot’s reported trimmed chain saved 1,154,585 bytes (48.01%) against independent fulls. The original generator and execution logs were unavailable.</p>"
    out += (
        "<details><summary>All 15 nonempty required-date sets</summary>"
        + table(
            ["Dates", "Eligible policies in ascending byte order"],
            [
                [k, ", ".join(names[v] for v in order.split(","))]
                for k, order in {
                    r["required"]: r["eligible_by_cost"]
                    for r in read("synthetic_sensitivity")
                }.items()
            ],
        )
        + "</details>"
    )
    out += """<footer><a href="https://github.com/LaylaUJ/backup-reproduction">Private repository</a> · <a href="https://github.com/LaylaUJ/backup-reproduction/actions/runs/50472101884">Execution record</a></footer></main>
<script>
function update(){
 const dates=Array.from(document.querySelectorAll('input:checked'),x=>Number(x.value));
 const summary=[];
 for (const w of ['linux','gov']) {
 const rows=Array.from(document.querySelectorAll('strong[data-w="'+w+'"]'));
 const eligible=rows.filter(row=>dates.every(i=>row.dataset.mask[i]==='1')).sort((a,b)=>Number(a.dataset.cost)-Number(b.dataset.cost));
 const best=eligible[0];
 summary.push((w==='linux'?'Linux':'GovInfo')+' — '+(best?best.textContent+' ('+Number(best.dataset.cost).toLocaleString('en-US')+' bytes)':'No eligible policy'));
 }
 document.getElementById('choice').textContent=dates.length?summary.join('  ·  '):'Select at least one date.';
}
document.querySelectorAll('input').forEach(x=>x.addEventListener('change',update));update();
</script></html>"""
    Path("comparison.html").write_text(out, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    import sys

    report(Path(sys.argv[1] if len(sys.argv) > 1 else "results"))
