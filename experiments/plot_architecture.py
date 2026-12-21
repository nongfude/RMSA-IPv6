"""Vector diagrams matching the RMSA architecture and its component roles."""
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

OUT = Path(__file__).resolve().parents[2] / "figures" / "architecture"
INK = "#263746"


def canvas(height):
    fig, ax = plt.subplots(figsize=(6.6, height))
    ax.set_xlim(0, 6.6)
    ax.set_ylim(0, height)
    ax.axis("off")
    fig.subplots_adjust(left=0, right=1, top=1, bottom=0)
    return fig, ax


def box(ax, x, y, width, height, heading, body, color="#edf3f8"):
    ax.add_patch(FancyBboxPatch(
        (x, y), width, height, boxstyle="round,pad=0.025,rounding_size=0.07",
        facecolor=color, edgecolor=INK, linewidth=1.1,
    ))
    ax.text(x + width / 2, y + height - .22, heading, ha="center",
            va="center", fontsize=12, weight="bold", color=INK)
    ax.text(x + width / 2, y + height / 2 - .13, body, ha="center",
            va="center", fontsize=11, linespacing=1.4, color=INK)


def arrow(ax, start, end, label=None, label_offset=(.12, 0)):
    ax.add_patch(FancyArrowPatch(start, end, arrowstyle="-|>",
                                 mutation_scale=13, linewidth=1.1, color=INK))
    if label:
        ax.text((start[0] + end[0]) / 2 + label_offset[0],
                (start[1] + end[1]) / 2 + label_offset[1], label,
                ha="left", va="center", fontsize=9, color=INK)


def save(fig, stem):
    OUT.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUT / f"{stem}.pdf", bbox_inches="tight", pad_inches=.04)
    fig.savefig(OUT / f"{stem}.png", dpi=220, bbox_inches="tight", pad_inches=.04)
    plt.close(fig)


def overview():
    fig, ax = canvas(5.0)
    box(ax, .8, 3.62, 5.5, 1.12, "Perception",
        "Telemetry extraction / compact Isolation Forest\nAnomaly scores and observed network conditions")
    box(ax, .8, 2.05, 5.5, 1.12, "Decision: STAR",
        "Bounded complete-path candidates / risk filtering\nLinear Q selection / packet-outcome updates", "#edf4ec")
    box(ax, .8, .48, 5.5, 1.12, "Execution: IPv6 multi-homing / MH-SKAP",
        "Address lifecycle / authenticated associations\nThreshold keys / predictive satellite replacement", "#fbf0e5")
    arrow(ax, (3.55, 3.60), (3.55, 3.20))
    arrow(ax, (3.55, 2.03), (3.55, 1.63))
    ax.text(3.72, 3.39, "Alerts and state", fontsize=9, va="center")
    ax.text(3.72, 1.82, "Route / association decisions", fontsize=9, va="center")
    # The return path denotes the architecture's feedback interface.
    ax.plot([.77, .30, .30], [1.04, 1.04, 4.18], color=INK, linewidth=1.1)
    arrow(ax, (.30, 4.18), (.77, 4.18))
    ax.text(.11, 2.63, "Performance feedback", rotation=90, va="center",
            ha="center", fontsize=10, color=INK)
    save(fig, "rmsa_overview")


def star():
    fig, ax = canvas(5.15)
    box(ax, .25, 3.76, 6.1, 1.10, "1. Observe network state",
        "Source / destination / topology / link conditions\nRoute history and expiring forwarding evidence")
    box(ax, .25, 2.13, 2.88, 1.12, "2. Build candidate paths",
        "Minimum delay / minimum risk\nOne diverse alternative")
    box(ax, 3.47, 2.13, 2.88, 1.12, "3. Select a complete path",
        "Risk guard / linear Q scoring\nEpsilon-greedy selection", "#edf4ec")
    box(ax, .25, .40, 2.88, 1.15, "5. Update feedback",
        "Path / node / link evidence\nPacket reward / Q replay", "#fbf0e5")
    box(ax, 3.47, .40, 2.88, 1.15, "4. Forward selected route",
        "Delivery or drop / latency\nModeled hop witnesses")
    arrow(ax, (1.70, 3.74), (1.70, 3.28))
    arrow(ax, (3.16, 2.69), (3.44, 2.69))
    arrow(ax, (4.91, 2.10), (4.91, 1.58))
    arrow(ax, (3.44, .97), (3.16, .97))
    arrow(ax, (1.70, 1.58), (1.70, 2.10))
    save(fig, "star_controller")


def handoff():
    fig, ax = canvas(5.25)
    box(ax, .25, 3.96, 6.1, 1.0, "1. Initial association",
        "Certificate-bound identities / fresh session context\nIPv6 address assignment")
    box(ax, .25, 2.75, 6.1, .95, "2. Threshold key distribution",
        "Master-key shares / association-specific key material")
    box(ax, .25, 1.32, 6.1, 1.17, "3. Predictive handoff",
        "Prepare candidate / obtain vouches / validate context\nActivate replacement / deprecate previous address\nEmergency switching reuses a prepared candidate", "#edf4ec")
    box(ax, .25, .13, 6.1, .93, "4. Key maintenance",
        "Periodic refresh / association revocation / share renewal", "#fbf0e5")
    for top, bottom in ((3.93, 3.73), (2.72, 2.52), (1.29, 1.09)):
        arrow(ax, (3.30, top), (3.30, bottom))
    save(fig, "mhskap_handoff")


if __name__ == "__main__":
    overview()
    star()
    handoff()
    print(f"Wrote RMSA architecture diagrams under {OUT}")
