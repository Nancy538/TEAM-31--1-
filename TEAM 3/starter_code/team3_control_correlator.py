import csv
import json
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parents[1] / "inputs"

# -------------------------
# Loaders
# -------------------------

def load_csv(name):
    with open(DATA_DIR / name, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))

def load_jsonl(name):
    with open(DATA_DIR / name, encoding="utf-8") as f:
        return [json.loads(line) for line in f]

# -------------------------
# Data extraction
# -------------------------

def get_ids_pairs():
    alerts = load_jsonl("team3_suricata_eve_part1.jsonl") + \
             load_jsonl("team3_suricata_eve_part2.jsonl")

    pairs = set()
    for a in alerts:
        if a.get("event_type") == "alert":
            pairs.add((a.get("src_ip"), a.get("dest_ip")))
    return pairs

def get_honeypot_ips():
    events = load_jsonl("team3_cowrie_events.jsonl")
    return set(e.get("src_ip") for e in events if "src_ip" in e)

def get_flow_pairs():
    flows = load_csv("team3_flow_summary.csv")
    return set((f.get("src_ip"), f.get("dest_ip")) for f in flows)

# -------------------------
# Core correlation
# -------------------------

def correlate_controls():
    firewall_hits = load_csv("team3_firewall_hits.csv")

    ids_pairs = get_ids_pairs()
    honeypot_ips = get_honeypot_ips()
    flow_pairs = get_flow_pairs()

    noisy_alerts = []
    blind_spots = []
    confirmed_attacks = []

    for hit in firewall_hits:
        src = hit.get("src_ip")
        dst = hit.get("dest_ip")
        action = (hit.get("action") or "").lower()

        pair = (src, dst)

        # -------------------------
        # NOISY ALERTS
        # -------------------------
        if pair in ids_pairs:
            if action == "blocked":
                noisy_alerts.append({
                    "src": src,
                    "dst": dst,
                    "reason": "IDS alert but firewall BLOCKED it"
                })

            elif src in honeypot_ips:
                noisy_alerts.append({
                    "src": src,
                    "dst": dst,
                    "reason": "Seen in honeypot → likely internet noise"
                })

        # -------------------------
        # BLIND SPOTS
        # -------------------------
        if action == "allowed":
            if pair in flow_pairs and pair not in ids_pairs:
                blind_spots.append({
                    "src": src,
                    "dst": dst,
                    "reason": "Allowed + flow observed BUT no IDS alert"
                })

        # -------------------------
        # CONFIRMED ATTACKS (good detection)
        # -------------------------
        if action == "allowed" and pair in ids_pairs:
            confirmed_attacks.append({
                "src": src,
                "dst": dst,
                "reason": "Allowed traffic correctly detected by IDS"
            })

    return noisy_alerts, blind_spots, confirmed_attacks

# -------------------------
# Main
# -------------------------

if __name__ == "__main__":
    noisy, blind, confirmed = correlate_controls()

    print("\n=== CONTROL CORRELATION RESULTS ===")

    print("\n--- NOISY / MISLEADING ALERTS ---")
    for n in noisy:
        print(f"  {n['src']} → {n['dst']}: {n['reason']}")

    print("\n--- BLIND SPOTS (CRITICAL) ---")
    for b in blind:
        print(f"  {b['src']} → {b['dst']}: {b['reason']}")

    print("\n--- CONFIRMED DETECTIONS ---")
    for c in confirmed:
        print(f"  {c['src']} → {c['dst']}: {c['reason']}")

    print("\n=== SUMMARY ===")
    print(f"Noisy alerts: {len(noisy)}")
    print(f"Blind spots: {len(blind)}")
    print(f"Confirmed detections: {len(confirmed)}")

    # Save results
    with open("correlation_results.txt", "w") as f:
        f.write("NOISY ALERTS:\n")
        for n in noisy:
            f.write(f"  {n['src']} → {n['dst']}: {n['reason']}\n")

        f.write("\nBLIND SPOTS:\n")
        for b in blind:
            f.write(f"  {b['src']} → {b['dst']}: {b['reason']}\n")

        f.write("\nCONFIRMED DETECTIONS:\n")
        for c in confirmed:
            f.write(f"  {c['src']} → {c['dst']}: {c['reason']}\n")

    print("\nSaved results to correlation_results.txt")