# KQL queries for threat hunting and analytic rules

This is my personal collection of Kusto Query Language (KQL) queries for security operations. I write and refine them for three kinds of work:

- Threat hunting, to find suspicious activity that existing security controls may have missed.
- Analytic rules, so a SIEM such as Microsoft Sentinel can flag malicious behaviour automatically.
- Incident response, where having a query ready speeds up exploring the data during an investigation.

I keep testing and improving these queries as I use them, to get better detections and quicker investigations.

## Layout

Queries are grouped by platform, then by purpose:

- `Microsoft/Threat-Hunting`: queries I run by hand to look for something specific, such as tracing a suspect email through Defender.
- `Microsoft/Detection-Rules`: queries written to run as custom detections in Defender XDR or analytic rules in Sentinel.

The Microsoft folder covers both Defender XDR and Sentinel. Some column names differ between the two (for example `Timestamp` in Defender and `TimeGenerated` in Sentinel), so check the columns before you deploy a query on the other platform.
