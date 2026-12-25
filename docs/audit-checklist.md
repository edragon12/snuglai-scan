# Snuglai AI Risk Audit - consultant checklist (policy, process, people)

`snuglai-scan` covers what can be seen on an endpoint. The items below cannot be checked by a scanner; ask them in the audit interview and record the answer (Yes / Partly / No + note) in the client report.

Source tag used below: **[AISP-29]** = AI Security Podcast ep. 29, "Building an AI Security Program: From Asset Intelligence to Incident Response", guest Chris Jones (Chief Trust and Security Officer, Axonius), published 2026-11-18. <https://podcasts.apple.com/us/podcast/ai-security-podcast/id1711183470?i=1000802773250>. Items are paraphrased from the episode; nothing here is a claim the guest did not make. The related scanner rules are listed so the interview and the scan results line up.

## 1. Agent inventory and ownership
- [ ] **Every AI agent has a named, accountable human owner.** For each agent, can the client say what it is for, what it can access, which tokens it uses and who owns it? [AISP-29] *(scanner: `app.*`, `editor-ext`, `mcp.inventory`, `agent.scheduled`)*
- [ ] **Agents started on laptops are tracked.** People spin up "5, 10, 15 agents", forget them, then move them to cloud servers (EC2). Is there a way to find and retire these? [AISP-29] *(scanner: `agent.scheduled`; cloud-hosted agents are out of scope)*
- [ ] **AI is treated as an asset class** in the asset inventory/CMDB, not as a side note. [AISP-29]
- [ ] **The CMDB is trusted because it is kept up to date.** There is a workflow for adding and updating assets (including agents); nobody trusts a CMDB without one. [AISP-29]
- [ ] **Finance is a partner for shadow AI.** AI subscriptions and expense claims are reviewed with Finance to find tools nobody registered. [AISP-29]

## 2. Stopping an agent (kill switch)
- [ ] **Someone has the authority to stop any agent immediately, without asking first.** This includes customer-facing agents. [AISP-29]
- [ ] **The emergency stop has been rehearsed.** "You can't approve something that you've never rehearsed." [AISP-29]
- [ ] **Stopping an agent is treated as a business decision, made ahead of time.** Who decides, and what is the cost of stopping it? Keeping an agent running to "watch the attacker" is no longer an option. [AISP-29]
- [ ] **Security leaders have used the agents themselves.** They have run one, tried to break it and stopped it in an emergency. They know what it can access, which logs it touches and how to stop it. [AISP-29]

## 3. Incident response for agents
- [ ] **There is a leaked-agent-token tabletop that reaches decisions within 30 minutes.** [AISP-29] It covers:
  - Which agent is it, who owns it, and what can the token reach (the blast radius)? If the team cannot answer these quickly, record that as the first finding.
  - Is this outside access, a manipulated agent (an insider risk), or the agent acting on its own?
  - What scope did the token touch? Did the agent create anything that persists, such as scheduled jobs or auth grants? *(scanner: `agent.scheduled` on endpoints)*
  - Revoke the token and stop the agent.
- [ ] **Tabletop exercises are regular** (the guest's team runs them weekly, e.g. with Backdoors & Breaches cards). [AISP-29]
- [ ] **The SOC uses AI to respond at machine speed, with humans in the loop for decisions.** [AISP-29]
- [ ] **Leaders are honest with the security team about how AI changes their jobs.** Senior staff are developing communication skills as well as technical ones. [AISP-29]

## 4. Least privilege and credentials
- [ ] **No long-lived tokens or over-permissioned service accounts for agents.** The guest named these, together with unknown assets and open egress, as the common root causes. Short-lived, scoped credentials are the norm. [AISP-29] *(scanner: `cred.aws-static-key`, `cred.gcp-service-account-key`, `secret.*`, `mcp.plaintext-secret`, `agent.permission-bypass`, `agent.broad-allow`, `mcp.shell-access`, `mcp.filesystem-root`)*
- [ ] **Agent access is changed through a defined process,** whether access goes up or down. [AISP-29]
- [ ] **Identity basics are in place** (SSO, MFA, joiner/mover/leaver). [AISP-29]

## 5. Visibility and logging
- [ ] **Security can see each agent's logs and actions.** This includes logs held by SRE or cloud teams, which have sometimes withheld them. [AISP-29]
- [ ] **Cloud logging is on and reaches security.** [AISP-29]
- [ ] **Network egress is mapped:** where agents and endpoints can send data. [AISP-29] *(scanner: network map shows local exposure only; egress is not checked)*

## 6. Customer-facing agents
- [ ] **Each customer-facing agent runs in a defined enclave**, with documented purpose, scope and tokens. It has the three things the guest named: visibility, processes and authority. [AISP-29]
- [ ] **Customers can set the risk dial** (what the agent may do for them). The company is transparent with them about how its agents work. [AISP-29]
- [ ] **The company can prove its own security practices to customers.** "You're a high value target, act like it." [AISP-29]

## 7. Engineering and code
- [ ] **The SDLC is mature enough to handle AI-generated code volume.** Code review and QA are in place. Teams that had them coped best with AI finding and creating more issues ("volume management"). [AISP-29] *(scanner: `mcp.unpinned`, `docker.floating-tag`, `rules.injection` cover the endpoint side only)*
- [ ] **Developers' own AI tools (e.g. Claude Code, Codex) are known and approved.** [AISP-29] *(scanner: `app.*`, `agent.*`)*
- [ ] **Code-host accounts are company-managed.** Personal email at first login can lead to company code being pushed to a personal Git repository. Is SSO enforced, and are personal accounts blocked from company orgs? [AISP-29] *(scanner: `git.personal-identity` with `--company-domain`)*

## 8. Culture
- [ ] **Security works with IT and engineering as partners**, with a culture of security rather than gatekeeping. [AISP-29]
- [ ] **AI is used to scale the security team without extra headcount.** The guest cited incident response going from 4 days to 4 hours, and from 30 people to 10. Track the client's own before/after numbers. [AISP-29]

## 9. Local AI model files (v0.2.8)
- [ ] **Downloaded models come from known publishers.** Ask where local models (Ollama, LM Studio, Jan, GPT4All, Hugging Face downloads) came from, and whether checksums are compared with the publisher's. *(scanner: `gguf.trailing-payload` (GGUF-001) finds data hidden after the last tensor, `gguf.chat-template` (GGUF-002) finds poisoned chat templates, `gguf.malformed` (GGUF-003) finds truncated or crafted headers)*
- [ ] **Model folders cannot be changed by other users.** *(scanner: `hygiene.ollama-models-writable`, `hygiene.ollama-third-party-registry`)*
- Threat patterns for the GGUF checks follow the public GGUF Radar project by @Root0ne (<https://github.com/Root0ne/gguf-radar>; code MIT, rules and docs CC BY 4.0). The scanner's checks are an independent pure-Go implementation.
