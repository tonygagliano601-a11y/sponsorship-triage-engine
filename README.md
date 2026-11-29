# Inbound Message & Invoice Triage Engine

A Python-based text and link triage utility designed to flag phishing patterns, high-risk top-level domains (TLDs), and social-engineering lures in incoming messages—such as spoofed vendor invoices, payment-change requests, and suspicious links targeting accounting or project teams.

---

## Triage Workflow

External emails, payment updates, and unexpected links often reach accounting or project staff before verification. This workflow screens message text for risky domains, high-abuse TLDs, and urgency/payment-change language before internal action.

```mermaid
graph TD
    classDef risk fill:#ef4444,stroke:#991b1b,stroke-width:2px,color:#fff;
    classDef gate fill:#00758f,stroke:#003545,stroke-width:2px,color:#fff;
    classDef ok fill:#1679a7,stroke:#003545,stroke-width:2px,color:#fff;

    A[Inbound Email or Message Text]:::gate --> B[Triage Engine Scan]:::gate
    B --> C{Domain & TLD Check}:::gate
    C -->|High-Risk TLD Flagged: .zip, .click, .top, .download| D[FLAG: HIGH RISK - HOLD & VERIFY]:::risk
    C -->|Allowlisted Partner Domain| E[PASS: ALLOWLISTED DOMAIN]:::ok
    B --> F{Social Engineering & Lure Scan}:::gate
    F -->|Wire / Bank Change / Credential / Urgency Lure| D
    F -->|No Risk Indicators Matched| E
