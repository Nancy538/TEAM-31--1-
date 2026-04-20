# Team 3: Execution Guide

## Quick Start

```bash
cd "TEAM 3/starter_code"
python team3_alert_parser.py
python team3_control_correlator.py
```

## Prerequisites

- Python 3.6 or higher
- All input data files in the `inputs/` directory
- No external dependencies required

## Step-by-Step Execution

### 1. Alert Analysis

Run the alert parser to filter and analyze IDS alerts:

```bash
python team3_alert_parser.py
```

**Expected Output:**
```
Total alerts: XXX
After severity filtering: XX
High-value alerts (after context filtering): XX
High-priority alerts: XX

Top alert patterns:
  ET SCAN Possible Nmap Scripting Engine User-Agent: XX
  ET POLICY Suspicious inbound to honeypot: XX
  ...

Top alert sources:
  10.12.20.21: XX
  10.12.45.88: XX
  ...
```

### 2. Control Correlation

Run the correlation analysis to identify noisy alerts and blind spots:

```bash
python team3_control_correlator.py
```

**Expected Output:**
```
=== CONTROL CORRELATION RESULTS ===

--- NOISY / MISLEADING ALERTS ---
  10.12.20.21 → 10.12.50.12: IDS alert but firewall BLOCKED it
  203.0.113.55 → 10.12.60.15: Seen in honeypot → likely internet noise
  ...

--- BLIND SPOTS (CRITICAL) ---
  10.12.45.88 → 10.12.40.10: Allowed + flow observed BUT no IDS alert
  ...

--- CONFIRMED DETECTIONS ---
  10.12.30.15 → 10.12.60.15: Allowed traffic correctly detected by IDS
  ...

=== SUMMARY ===
Noisy alerts: X
Blind spots: X
Confirmed detections: X

Saved results to correlation_results.txt
```

## Understanding the Results

### Noisy/Misleading Alerts
These are alerts that may not require immediate action because:
- Traffic was already blocked by the firewall
- Activity is expected (vendor updates)
- Source is known to be noisy (user subnet scanning)

### Blind Spots (Critical)
These represent potential security gaps:
- Traffic passed through all controls undetected
- Honeypot interactions not flagged by IDS
- Policy violations in network segmentation

### Confirmed Detections
These show proper security control alignment:
- Multiple controls detected the same threat
- Appropriate blocking and alerting occurred

## Output Files

After running both scripts, you'll have:

- `correlation_results.txt`: Detailed findings with all correlations
- `filtered_alerts.json`: Processed alert data (if generated)
- Console output with summary statistics

## Troubleshooting

### Common Issues

**File Not Found Errors:**
- Ensure you're running from the `starter_code/` directory
- Verify all input files exist in `../inputs/`

**Encoding Errors:**
- Files use UTF-8 encoding
- If issues occur, check for special characters in input files

**No Results:**
- Check that input files contain expected data
- Verify firewall actions include both "pass" and "block"

### Data Validation

Run these commands to verify data loading:

```bash
# Check IDS alerts
python -c "from team3_alert_parser import load_jsonl; print(len(load_jsonl('team3_suricata_eve_part1.jsonl')))"

# Check firewall hits
python -c "from team3_control_correlator import load_csv; print(len(load_csv('team3_firewall_hits.csv')))"

# Check honeypot events
python -c "from team3_alert_parser import load_jsonl; print(len(load_jsonl('team3_cowrie_events.jsonl')))"
```

## Advanced Usage

### Custom Analysis

You can modify the scripts to:

1. **Adjust Severity Thresholds**: Change severity filtering in `filter_high_value_alerts()`
2. **Add New Correlation Rules**: Extend `correlate_controls()` function
3. **Include Additional Data Sources**: Add new loaders following the existing pattern

### Integration with Templates

After analysis, use the correlation results to populate:

- `templates/team_3_report_template.md`: Main findings report
- `templates/team3_attack_timeline_template.csv`: Timeline of events
- `templates/team3_tuning_matrix_template.csv`: Control tuning recommendations

## Key Analyst Notes

Remember these important context points:

- **Vendor Traffic**: 10.12.20.55 updates are expected once daily
- **Previous Issues**: Don't over-prioritize SQLMap alerts without firewall verification
- **Network Policy**: User subnet (10.12.20.0/24) should not have admin access
- **Research Context**: Limited malware-telemetry study approved

## Next Steps

1. Review correlation results for patterns
2. Identify specific noisy alerts and blind spots
3. Populate report templates with findings
4. Create tuning recommendations
5. Prepare presentation/demo