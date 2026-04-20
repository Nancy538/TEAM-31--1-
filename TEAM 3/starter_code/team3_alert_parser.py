import json
import csv
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parents[1] / "inputs"

# -------------------------
# Loaders
# -------------------------

def load_jsonl(name):
    with open(DATA_DIR / name, encoding="utf-8") as f:
        return [json.loads(line) for line in f]

def load_csv(name):
    with open(DATA_DIR / name, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))

# -------------------------
# Supporting data
# -------------------------

def get_honeypot_ips():
    events = load_jsonl("team3_cowrie_events.jsonl")
    return set(e.get("src_ip") for e in events if "src_ip" in e)

def get_known_services():
    services = load_csv("team3_known_services.csv")
    return set(row.get("ip") for row in services if "ip" in row)

# -------------------------
# Core filtering logic
# -------------------------

def filter_high_value_alerts(rows):
    honeypot_ips = get_honeypot_ips()
    known_services = get_known_services()
    
    # Load additional context for correlation
    firewall_hits = load_csv("team3_firewall_hits.csv")
    flow_data = load_csv("team3_flow_summary.csv")
    
    # Build lookup for firewall actions
    firewall_actions = {}
    for hit in firewall_hits:
        key = (hit["src_ip"], hit["dst_ip"], hit.get("dst_port"))
        firewall_actions[key] = hit.get("action", "unknown")
    
    # Build lookup for flow data
    flow_lookup = {}
    for flow in flow_data:
        key = (flow["src_ip"], flow["dst_ip"])
        flow_lookup[key] = flow

    filtered = []

    for r in rows:
        if r.get("event_type") != "alert":
            continue

        severity = r.get("alert", {}).get("severity", 99)
        src_ip = r.get("src_ip")
        dest_ip = r.get("dest_ip")
        signature = r.get("alert", {}).get("signature", "")
        proto = r.get("proto", "")

        # Skip low severity alerts
        if severity > 2:
            continue

        # Analyst note: Skip expected vendor update traffic from 10.12.20.55
        if "vendor update" in signature.lower() and src_ip == "10.12.20.55":
            continue

        # Check if traffic was blocked upstream (reduce noise)
        fw_key = (src_ip, dest_ip, proto)
        if fw_key in firewall_actions and firewall_actions[fw_key] == "block":
            r["correlation_note"] = "Traffic blocked by firewall - noisy alert"
            r["priority"] = "low"
        else:
            r["priority"] = "high"

        # Prioritize alerts targeting honeypot
        if dest_ip == "10.12.60.15":  # Honeypot IP
            r["priority"] = "high"
            r["correlation_note"] = "Targets honeypot"

        # Check for known noisy patterns (SQLMap, Nmap from user subnets)
        if "sqlmap" in signature.lower() or "nmap" in signature.lower():
            if src_ip.startswith("10.12.20."):  # User subnet
                r["correlation_note"] = "Noisy scan from user subnet"
                r["priority"] = "low"

        # Only keep alerts targeting known services or honeypot
        if dest_ip not in known_services and dest_ip != "10.12.60.15":
            continue

        filtered.append(r)

    return filtered

# -------------------------
# Main
# -------------------------

if __name__ == "__main__":
    alerts = load_jsonl("team3_suricata_eve_part1.jsonl") + \
             load_jsonl("team3_suricata_eve_part2.jsonl")

    filtered = filter_high_value_alerts(alerts)

    print("\n=== ALERT PARSER RESULTS ===")
    print("Total alerts:", len(alerts))
    print("High-value alerts after filtering:", len(filtered))

    # Analyze by priority
    high_priority = [a for a in filtered if a.get("priority") == "high"]
    low_priority = [a for a in filtered if a.get("priority") == "low"]

    print("High priority alerts:", len(high_priority))
    print("Low priority (noisy) alerts:", len(low_priority))

    # Show top signatures
    from collections import Counter
    signatures = Counter(a.get("alert", {}).get("signature", "unknown") for a in filtered)
    print("\nTop alert signatures:")
    for sig, count in signatures.most_common(5):
        print(f"  {sig}: {count}")

    # Save output
    with open("filtered_alerts.json", "w") as f:
        json.dump(filtered, f, indent=2)

    print("\nSaved all filtered alerts to filtered_alerts.json")