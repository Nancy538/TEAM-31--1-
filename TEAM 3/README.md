# Team 3: Security Control Correlation Analysis

## Overview

This project implements a comprehensive security control correlation system that analyzes firewall logs, IDS alerts, honeypot events, and network flow data to identify noisy alerts and detection blind spots. The system correlates multiple security controls to provide actionable insights for security operations.

## Project Goals

- **Correlation Analysis**: Combine firewall, IDS, honeypot, and flow data sources
- **Noise Reduction**: Identify alerts that are blocked upstream or represent false positives
- **Gap Detection**: Find blind spots where attacks bypass detection
- **Evidence-Based Conclusions**: Support findings with data from multiple control sources

## Key Requirements

- Do not trust any single control source in isolation
- Demonstrate at least one noisy/misleading alert pattern
- Demonstrate at least one true detection gap across controls
- Provide correlation evidence from multiple data sources

## Project Structure

```
TEAM 3/
├── inputs/                          # Input data files
│   ├── team3_suricata_eve_part1.jsonl    # IDS alerts (part 1)
│   ├── team3_suricata_eve_part2.jsonl    # IDS alerts (part 2)
│   ├── team3_firewall_hits.csv           # Firewall logs
│   ├── team3_flow_summary.csv            # Network flow data
│   ├── team3_cowrie_events.jsonl         # Honeypot events
│   ├── team3_firewall_rules.conf         # Firewall rules
│   ├── team3_known_services.csv          # Known service IPs
│   ├── team3_network_segments.csv        # Network segmentation
│   └── team3_analyst_note.txt            # Analyst context
├── starter_code/                    # Analysis scripts
│   ├── team3_alert_parser.py         # Alert filtering and analysis
│   ├── team3_control_correlator.py   # Control correlation logic
│   └── correlation_results.txt       # Generated results
├── templates/                       # Report templates
│   ├── team_3_report_template.md     # Final report template
│   ├── team3_attack_timeline_template.csv  # Timeline template
│   └── team3_tuning_matrix_template.csv    # Tuning recommendations
└── TEAM 3_START_HERE.md            # Getting started guide
```

## Data Sources

### Primary Security Controls
- **Firewall**: Blocks/allows traffic based on rules
- **IDS (Suricata)**: Signature-based threat detection
- **Honeypot (Cowrie)**: SSH honeypot capturing attacker behavior
- **Flow Data**: Network traffic summaries

### Supporting Data
- Network segmentation rules
- Known service IPs
- Analyst notes and context

## Analysis Scripts

### `team3_alert_parser.py`
- Loads and filters IDS alerts by severity
- Identifies expected vendor traffic (10.12.20.55)
- Flags noisy scanning patterns from user subnets
- Prioritizes alerts targeting honeypot systems

### `team3_control_correlator.py`
- Correlates firewall actions with IDS alerts
- Identifies noisy alerts (blocked upstream)
- Detects blind spots (traffic passed but no alert)
- Finds confirmed detections (proper correlation)

## Key Findings Categories

### Noisy/Misleading Alerts
- Alerts for traffic already blocked by firewall
- Scanning activity from user subnets (10.12.20.0/24)
- Expected vendor update traffic

### Blind Spots (Critical Gaps)
- Traffic allowed by firewall but no IDS alert
- Honeypot interactions not detected by IDS
- Policy violations in network segmentation

### Confirmed Detections
- Proper correlation between controls
- Attacks correctly identified and handled

## Usage

See `run.md` for detailed execution instructions.

## Deliverables

- **Correlation Scripts**: Two Python analysis tools
- **Final Report**: Using `team_3_report_template.md`
- **Tuning Matrix**: Security control optimization recommendations
- **Attack Timeline**: Chronological evidence from all controls
- **Presentation**: Demo of noisy alerts and blind spots

## Important Notes

- **Analyst Context**: Vendor updates from 10.12.20.55 are expected
- **Previous Issues**: Students over-prioritized SQLMap alerts without checking firewall blocks
- **Network Policy**: User subnet (10.12.20.0/24) should have no admin access
- **Research Exception**: Limited malware-telemetry study approved

## Dependencies

- Python 3.6+
- Standard library only (json, csv, pathlib, collections)

## Output Files

- `correlation_results.txt`: Detailed correlation findings
- `filtered_alerts.json`: Processed alert data
- Report files using provided templates