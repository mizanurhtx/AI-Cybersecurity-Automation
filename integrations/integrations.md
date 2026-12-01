# Integrations — Design Notes (Conceptual)

> Status: **design only**. No live integration with any other project
> is implemented or claimed. These notes describe how Modules 1–6
> would connect to the sibling portfolio projects if built later,
> and what would need to be true before that happened.

## With Project 1 — SOC Operations and Playbooks

- The alert summarizer (Module 1) output maps to a playbook's
  "initial triage" section; the playbook remains the authority on
  procedure, the summary is a draft input to it.
- The phishing analyzer (Module 2) feeds the phishing and BEC
  playbooks' investigation checklists.
- The orchestrator's audit log format is designed to match the
  incident timeline template in Project 1.

## With Project 2 — SIEM Detection Engineering

- Suggested queries from Module 5 are generic wording; converting
  one into a Sigma rule or LogScale query is a manual detection
  engineering task, reviewed under Project 2's validation process.
- Enrichment results (Module 3) would attach to detection alerts as
  context, not as detection logic.

## With Project 4 — Python Security Automation

- The IOC extractor (Project 4, Tool 2) produces IOCs that Module 3
  can enrich; the file-hash calculator (Tool 1) produces hashes that
  Module 3 can classify.
- The log analyzer (Project 4, Tool 3) produces structured alerts
  that the orchestrator (Module 6) can ingest after schema validation.
- The report generator (Module 4) output format is compatible with
  the report generator in Project 4 (Tool 5); shared field names are
  `report_id`, `severity`, `findings`, `recommendations`.

## Prerequisites before any live integration

1. Human-in-the-loop gate retained at every boundary.
2. Input/output schemas versioned and agreed between projects.
3. No production data flows until a data-handling review is done.
4. Each integration tested with synthetic data first, per Project 6's
   evaluation methodology.
