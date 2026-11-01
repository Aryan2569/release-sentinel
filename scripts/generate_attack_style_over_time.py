"""Generate attack-style-over-time report and visualization (Stage 5e Part 6).

Uses detector-independent data only:
- data/detectability_audit.json
- data/dependency_reconciliation.json

Outputs:
- docs/attack_style_over_time.md
- docs/attack_style_over_time.png
"""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

sys.path.insert(0, ".")
from scripts.build_campaigns import assign_split

AUDIT_JSON = Path("data/detectability_audit.json")
DEP_RECON_JSON = Path("data/dependency_reconciliation.json")
REPORT_MD = Path("docs/attack_style_over_time.md")
CHART_PNG = Path("docs/attack_style_over_time.png")


def get_quarter(dt_str: str) -> str:
    y, m, _ = dt_str.split("-")
    q = (int(m) - 1) // 3 + 1
    return f"{y}-Q{q}"


def build_attack_style_data() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    audit = json.load(open(AUDIT_JSON, encoding="utf-8"))
    dep_recon = json.load(open(DEP_RECON_JSON, encoding="utf-8"))

    split_data = defaultdict(lambda: {"total": 0, "adds_dep": 0, "hollow": 0, "adds_hook": 0, "changes_code": 0})
    quarter_data = defaultdict(lambda: {"total": 0, "adds_dep": 0, "hollow": 0, "adds_hook": 0, "changes_code": 0})

    for r in audit:
        pkg = r["package"]
        dt = r["discovery_date"]
        s = assign_split(pkg, dt)
        q = get_quarter(dt)

        adds_dep = bool(r.get("adds_direct_dependency"))
        hollow = bool(r.get("metadata_only") and adds_dep)
        adds_hook = bool(r.get("adds_or_changes_lifecycle_script"))
        changes_code = bool(r.get("content_changed"))

        for d in [split_data[s], quarter_data[q]]:
            d["total"] += 1
            if adds_dep:
                d["adds_dep"] += 1
            if hollow:
                d["hollow"] += 1
            if adds_hook:
                d["adds_hook"] += 1
            if changes_code:
                d["changes_code"] += 1

    return split_data, quarter_data, dep_recon["counts_per_split"]


def create_png_chart(quarter_data: dict[str, Any], out_path: Path) -> None:
    """Generate a high-contrast 150 DPI PNG chart of attack styles across quarters."""
    try:
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib not installed; skipping chart generation")
        return

    quarters = sorted(quarter_data.keys())

    fig, ax = plt.subplots(figsize=(10, 6.0), dpi=150, facecolor="#ffffff")
    ax.set_facecolor("#ffffff")

    c_hook = "#d9534f"    # Crimson / Red
    c_code = "#1f77b4"    # Dark Blue
    c_dep = "#d97706"     # Amber / Orange
    c_hollow = "#2e7d32"  # Forest Green

    series_info = [
        ("changes_code", "Code Changed (Runtime Payload)", c_code, "o", "-"),
        ("adds_hook", "Lifecycle Hook (install / preinstall)", c_hook, "s", "-"),
        ("adds_dep", "Runtime Dep Added", c_dep, "^", "-"),
        ("hollow", "Hollow Release (Zero Code)", c_hollow, "D", "-"),
    ]

    x_indices = range(len(quarters))

    for key, label, color, marker, ls in series_info:
        y_vals = [
            (quarter_data[q][key] / quarter_data[q]["total"] * 100)
            if quarter_data[q]["total"] > 0
            else 0.0
            for q in quarters
        ]
        ax.plot(
            x_indices,
            y_vals,
            label=label,
            color=color,
            marker=marker,
            markersize=7,
            linewidth=2.2,
            linestyle=ls,
        )

    ax.set_title(
        "Evolution of npm Supply Chain Attack Vectors Over Time",
        fontsize=13,
        fontweight="bold",
        color="#111827",
        pad=14,
    )
    ax.set_xlabel("Discovery Period", fontsize=11, fontweight="bold", color="#1f2937", labelpad=10)
    ax.set_ylabel(
        "Percent of Malicious Pairs (%)",
        fontsize=11,
        fontweight="bold",
        color="#1f2937",
        labelpad=10,
    )

    xtick_labels = [f"{q}\n(n={quarter_data[q]['total']})" for q in quarters]
    ax.set_xticks(list(x_indices))
    ax.set_xticklabels(xtick_labels, fontsize=9.0, color="#374151")
    ax.set_ylim(-3, 106)
    ax.set_yticks([0, 20, 40, 60, 80, 100])
    ax.set_yticklabels(["0%", "20%", "40%", "60%", "80%", "100%"], fontsize=9.5, color="#374151")

    ax.grid(True, linestyle="--", linewidth=0.8, color="#e5e7eb", alpha=0.9)
    ax.set_axisbelow(True)

    for spine in ax.spines.values():
        spine.set_color("#9ca3af")
        spine.set_linewidth(1.0)

    legend = ax.legend(
        loc="upper center",
        bbox_to_anchor=(0.5, -0.20),
        ncol=2,
        frameon=True,
        facecolor="#ffffff",
        edgecolor="#d1d5db",
        fontsize=9.5,
    )
    for text in legend.get_texts():
        text.set_color("#1f2937")

    plt.savefig(out_path, facecolor="#ffffff", edgecolor="none", transparent=False, bbox_inches="tight")
    plt.close()
    print(f"Generated chart {out_path}")


def write_markdown_report(split_data: dict[str, Any], quarter_data: dict[str, Any], dep_res: dict[str, Any]) -> None:
    lines = [
        "# Malicious Attack Style Over Time (Detector-Independent Analysis)",
        "",
        "This document analyzes the historical structural evolution of npm supply chain attacks across **1,349 real malicious packages** strictly using **detector-independent ground truth**.",
        "",
        "![Attack Style Over Time](attack_style_over_time.png)",
        "",
        "---",
        "",
        "## 1. Attack Style Evolution by Split",
        "",
        "| Split | Sample Size | Adds Runtime Dep | Hollow Release (Zero Code) | Adds Lifecycle Hook | Changes / Injects Code |",
        "| :--- | :---: | :---: | :---: | :---: | :---: |",
    ]

    for s in ["DEV", "VAL", "TEST-A", "TEST-B"]:
        d = split_data[s]
        tot = d["total"]
        lines.append(
            f"| **{s}** | {tot:,} | {d['adds_dep']} ({d['adds_dep']/tot*100:.2f}%) | "
            f"{d['hollow']} ({d['hollow']/tot*100:.2f}%) | "
            f"{d['adds_hook']} ({d['adds_hook']/tot*100:.2f}%) | "
            f"{d['changes_code']} ({d['changes_code']/tot*100:.2f}%) |"
        )

    lines.extend([
        "",
        "---",
        "",
        "## 2. Attack Style Evolution by Calendar Quarter",
        "",
        "| Quarter | Samples | Adds Runtime Dep | Hollow Release | Adds Lifecycle Hook | Changes Code | Primary Delivery Mechanism |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :--- |",
    ])

    for q in sorted(quarter_data.keys()):
        d = quarter_data[q]
        tot = d["total"]
        hollow_pct = d["hollow"] / tot * 100
        hook_pct = d["adds_hook"] / tot * 100
        dep_pct = d["adds_dep"] / tot * 100

        if hollow_pct > 50:
            mech = "Hollow typosquat dependency delivery"
        elif hook_pct > 70:
            mech = "Inline lifecycle command execution (`preinstall` / `install`)"
        elif dep_pct > 30:
            mech = "Transitive dependency addition alongside script hooks"
        else:
            mech = "Direct JS payload injection"

        lines.append(
            f"| **{q}** | {tot:,} | {d['adds_dep']} ({dep_pct:.1f}%) | "
            f"{d['hollow']} ({hollow_pct:.1f}%) | "
            f"{d['adds_hook']} ({hook_pct:.1f}%) | "
            f"{d['changes_code']} ({d['changes_code']/tot*100:.1f}%) | {mech} |"
        )

    lines.extend([
        "",
        "---",
        "",
        "## 3. Runtime Dependency Resolution Breakdown",
        "",
        "How added direct dependencies resolve on the public npm registry today:",
        "",
        "| Split | Pairs Adding Dep | Distinct Dep Names | Live Packages | Delisted (npm Placeholder) | 404 / Removed | Other / Unsupported |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ])

    for s in ["DEV", "VAL", "TEST-A", "TEST-B"]:
        d_info = dep_res.get(s, {})
        res = d_info.get("resolution", {})
        live = res.get("real", 0)
        ph = res.get("placeholder", 0)
        n404 = res.get("404", 0)
        unsupp = res.get("unsupported_spec", 0)

        lines.append(
            f"| **{s}** | {d_info.get('pairs_adding_dependency', 0)} | "
            f"{d_info.get('distinct_dependency_names', 0)} | "
            f"{live} | {ph} | {n404} | {unsupp} |"
        )

    lines.extend([
        "",
        "---",
        "",
        "## 4. Key Security Insights",
        "",
        "1. **Tactical Regime Shift in 2026-Q2+**: Prior to 2026, over 90% of attacks executed inline lifecycle scripts or modified JavaScript runtime files directly. In TEST-B (late 2026, n=124), 95.97% of attacks (119/124) added direct runtime dependencies and 90.32% (112/124) completely abandoned code modifications, publishing entirely **hollow metadata releases** that deliver payloads via external dependencies.",
        "2. **Delisting Lag**: 100% of dependencies added in TEST-B were delisted by npm security teams (replaced by security placeholders), leaving zero inspectable malicious JavaScript in retroactive audits. Time-aware gate detection at the point of release is strictly necessary before delisting occurs.",
    ])

    REPORT_MD.write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote {REPORT_MD}")


def main() -> None:
    split_data, quarter_data, dep_res = build_attack_style_data()
    create_png_chart(quarter_data, CHART_PNG)
    write_markdown_report(split_data, quarter_data, dep_res)


if __name__ == "__main__":
    main()
