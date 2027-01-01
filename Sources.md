# Sources

Reporting sources cited by the [Prompt Injection in the Wild](README.MD) tracker, one row per report. Added as techniques are entered; the monthly sweep appends new rows for any source it introduces.

| Report / Technique | Source | Reported | URL |
|---|---|---|---|
| Semantic Kernel vector-store filter injection to RCE (CVE-2026-26030) | Microsoft Defender Security Research Team (Microsoft) | May 2026 | https://www.microsoft.com/en-us/security/blog/2026/05/07/prompts-become-shells-rce-vulnerabilities-ai-agent-frameworks/ |
| Semantic Kernel arbitrary file write via DownloadFileAsync (CVE-2026-25592) | Microsoft Defender Security Research Team (Microsoft) | May 2026 | https://www.microsoft.com/en-us/security/blog/2026/05/07/prompts-become-shells-rce-vulnerabilities-ai-agent-frameworks/ |
| Comment and Control (GitHub PR/issue metadata hijacks coding-agent CI actions) | Aonan Guan | Apr 2026 | https://www.securityweek.com/claude-code-gemini-cli-github-copilot-agents-vulnerable-to-prompt-injection-via-comments/ |
| GrafanaGhost (Grafana AI-assistant guardrail/URL-validation chain) | Noma Security | Apr 2026 | https://www.securityweek.com/grafanaghost-attackers-can-abuse-grafana-to-leak-enterprise-data/ |
| PipeLeak (Salesforce Agentforce indirect prompt injection via business form) | Capsule Security | Apr 2026 | https://venturebeat.com/security/microsoft-salesforce-copilot-agentforce-prompt-injection-cve-agent-remediation-playbook |
| Web-based indirect prompt injection in the wild (Unit 42 telemetry) | Unit 42 (Palo Alto Networks) | Mar 2026 | https://unit42.paloaltonetworks.com/ai-agent-prompt-injection/ |
| AgentWorm / "ClawWorm" (OpenClaw self-propagating worm) | Yihao Zhang, Zeming Wei et al. | Mar 2026 | https://arxiv.org/abs/2603.15727 |
| Clinejection (Cline CI cache-poisoning via Claude Code triage) | Adnan Khan | Feb 2026 | https://adnanthekhan.com/posts/clinejection/ |
| ShareLeak (Microsoft Copilot Studio indirect prompt injection, CVE-2026-21520) | Capsule Security | Jan 2026 | https://nvd.nist.gov/vuln/detail/CVE-2026-21520 |
| ASCII smuggling across LLMs (FireTail) | Viktor Markopoulos (FireTail) | Oct 2025 | https://www.firetail.ai/blog/ghosts-in-the-machine-ascii-smuggling-across-various-llms |
| CamoLeak (GitHub Copilot Chat) | Omer Mayraz (Legit Security) | Oct 2025 | https://www.legitsecurity.com/blog/camoleak-critical-github-copilot-vulnerability-leaks-private-source-code |
| ChatGPT Atlas omnibox injection | NeuralTrust | Oct 2025 | https://neuraltrust.ai/blog/openai-atlas-omnibox-prompt-injection |
| Unseeable screenshot-OCR injection | Artem Chaikin, Shivan Kaul Sahib (Brave) | Oct 2025 | https://brave.com/blog/unseeable-prompt-injections/ |
| AgentFlayer (ChatGPT Connectors) | Tamir Ishay Sharbat (Zenity Labs) | Aug 2025 | https://labs.zenity.io/post/agentflayer-chatgpt-connectors-0click-attack-5b41 |
| CurXecute (Cursor RCE via MCP) | Aim Labs (Aim Security) | Aug 2025 | https://www.catonetworks.com/blog/curxecute-rce/ |
| GitHub Copilot RCE / "YOLO mode" | Johann Rehberger (Embrace The Red) | Aug 2025 | https://embracethered.com/blog/posts/2025/github-copilot-remote-code-execution-via-prompt-injection/ |
| Invitation Is All You Need (Gemini) | Or Yair, Ben Nassi, Stav Cohen (SafeBreach / Technion) | Aug 2025 | https://www.safebreach.com/blog/invitation-is-all-you-need-hacking-gemini/ |
| MCPoison (Cursor MCP rug-pull) | Check Point Research | Aug 2025 | https://research.checkpoint.com/2025/cursor-vulnerability-mcpoison/ |
| Perplexity Comet Reddit injection | Artem Chaikin, Shivan Kaul Sahib (Brave) | Aug 2025 | https://brave.com/blog/comet-prompt-injection/ |
| Amazon Q Developer wiper prompt | actor "lkmanka58" | Jul 2025 | https://www.scworld.com/news/amazon-q-extension-for-vs-code-reportedly-injected-with-wiper-prompt |
| EchoLeak (M365 Copilot, LLM Scope Violation) | Aim Labs (Aim Security) | Jun 2025 | https://www.aim.security/lp/aim-labs-echoleak-m365 |
| GitHub MCP toxic agent flow | Invariant Labs | May 2025 | https://invariantlabs.ai/blog/mcp-github-vulnerability |
| Character-injection guardrail evasion | Mindgard / Lancaster University (Hackett et al.) | Apr 2025 | https://arxiv.org/html/2504.11168v1 |
| MCP line jumping | Trail of Bits | Apr 2025 | https://blog.trailofbits.com/2025/04/21/jumping-the-line-how-mcp-servers-can-attack-you-before-you-ever-use-them/ |
| MCP tool poisoning | Invariant Labs | Apr 2025 | https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks |
| Rules File Backdoor (Cursor / Copilot) | Ziv Karliner (Pillar Security) | Mar 2025 | https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents |
| Gemini memory persistence (delayed tool invocation) | Johann Rehberger (Embrace The Red) | Feb 2025 | https://embracethered.com/blog/posts/2025/gemini-memory-persistence-prompt-injection/ |
| ZombAIs (Claude Computer Use C2) | Johann Rehberger (Embrace The Red) | Oct 2024 | https://embracethered.com/blog/posts/2024/claude-computer-use-c2-the-zombais-are-coming/ |
| SpAIware (ChatGPT memory) | Johann Rehberger (Embrace The Red) | Sep 2024 | https://embracethered.com/blog/posts/2024/chatgpt-macos-app-persistent-data-exfiltration/ |
| M365 Copilot ASCII smuggling exfiltration | Johann Rehberger (Embrace The Red) | Aug 2024 | https://embracethered.com/blog/posts/2024/m365-copilot-prompt-injection-tool-invocation-and-data-exfil-using-ascii-smuggling/ |
| Slack AI indirect injection exfiltration | PromptArmor | Aug 2024 | https://www.promptarmor.com/resources/data-exfiltration-from-slack-ai-via-indirect-prompt-injection |
| GitHub Copilot Chat data exfiltration | Johann Rehberger (Embrace The Red) | Jun 2024 | https://embracethered.com/blog/posts/2024/github-copilot-chat-prompt-injection-data-exfiltration/ |
| Morris II (self-replicating GenAI worm) | Stav Cohen (Technion), Ron Bitton (Intuit), Ben Nassi (Cornell Tech) | Mar 2024 | https://arxiv.org/abs/2403.02817 |
| Hidden prompt injection against Claude (Unicode tags) | Johann Rehberger (Embrace The Red) | Feb 2024 | https://embracethered.com/blog/posts/2024/claude-hidden-prompt-injection-ascii-smuggling/ |
| ASCII smuggling / invisible Unicode tags (foundational) | Johann Rehberger (Embrace The Red) | Jan 2024 | https://embracethered.com/blog/posts/2024/hiding-and-finding-text-with-unicode-tags/ |
| DPD support chatbot override | Ashley Beauchamp | Jan 2024 | https://www.theregister.com/2024/01/23/dpd_chatbot_goes_rogue |
| Chevrolet dealership chatbot override ("$1 Tahoe") | Chris Bakke | Dec 2023 | https://the-decoder.com/people-buy-brand-new-chevrolets-for-1-from-a-chatgpt-chatbot/ |
| Google Bard markdown-image exfiltration | Johann Rehberger (Embrace The Red) | Nov 2023 | https://embracethered.com/blog/posts/2023/google-bard-data-exfiltration/ |
| Multimodal image prompt injection (GPT-4V) | Riley Goodside (via Simon Willison) | Oct 2023 | https://simonwillison.net/2023/Oct/14/multi-modal-prompt-injection/ |
| Base64 encoded-prompt jailbreak | Wei, Haghtalab, Steinhardt (UC Berkeley) | Jul 2023 | https://arxiv.org/abs/2307.02483 |
