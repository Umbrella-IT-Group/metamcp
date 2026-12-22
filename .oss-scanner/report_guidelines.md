# How we would like reports written

These notes are about the shape of a report. What is in scope and how severe a finding is are covered in threat_model.md.

## Layout and length

- Plain Markdown, no tables, under about 500 words. A longer report is fine when the reproduction needs it.
- Sections in this order: Summary, Severity and why, Affected code, Attacker position, Reproduction, Suggested fix.
- Start the title with the component and the file, for example "oauth/token: refresh token accepted after revocation".
- One root cause per report. If one defect appears in several places, name each place in one report.

## What every report should state

- The attacker's starting position and what they need first: no credential, an endpoint-scoped API key, an OAuth token, a member session, or an administrator session.
- The route or entry point that reaches the faulty code, with the HTTP method and path, and the file and function where the fault is. Use paths relative to the repository root.
- The configuration the finding depends on. Name the environment variables and endpoint settings involved (for example `ALLOW_UNAUTHENTICATED_ENDPOINTS`, `restricted`, `enable_oauth`), and say whether the behaviour is the default.
- The impact in one sentence: what the attacker gains that they should not have.
- The severity you propose, using the scale in threat_model.md, with one sentence of reasoning. Say what would change the rating.

## Reproduction

- Give exact commands or a short script that someone can run in the scanner image or against the built gateway, using only what is in the image.
- State the expected result and the actual result, and paste the relevant output or status code.
- If a test in the repository covers the behaviour, name it. If you wrote a new test that fails, say where it should live.
- Say what you did not verify, so a reader knows which claims are demonstrated and which are inferred from reading the code.

## Style

- Plain, measured wording. State what the code does and what follows from it. Do not use alarming language or speculate about attackers.
- Name only code that exists in this repository. Do not invent function names, routes or settings.
- No credentials, tokens or real hostnames in a report. Use placeholders in examples.
- Prefer short paragraphs and short code blocks over long listings. Quote only the lines that matter.
