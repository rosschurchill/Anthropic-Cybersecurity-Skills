---
name: sec-skill
description: Start a defensive security task from the current project or conversation when the user asks for a specialist skill.
---

Use the request following the invocation, or the most recent unresolved security question. If both are empty, ask what the user wants to investigate.

Use the [defensive finder](../find-cyber-skill/SKILL.md) for the current step. Translate shorthand into the defensive objective. For “IOCs for CVE-…”, use threat-intelligence and “analyzing indicators of compromise”. Follow the finder’s verification and single-skill read rules, then answer the original question.

For CVE indicators, confirm the CVE ID or advisory URL, consult current vendor or incident-response reporting, and cite the source and date for each reported indicator. If the reporting contains no confirmed indicators, say so and distinguish suggested log checks from observed IOCs.
