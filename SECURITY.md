# Security Policy for SOC AI Assistant

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Reporting a Vulnerability

Please report security issues privately to the maintainers instead of opening a public issue with exploit details.

Include:

- A clear description of the issue.
- Steps to reproduce.
- Impact and affected files.
- Suggested mitigation, if known.

## Security Practices

- Do not commit real production logs.
- Do not commit API keys, passwords, tokens, or private network captures.
- Treat generated reports as analyst-support output, not final incident truth.
- Review LLM output before operational use.
- Run Suricata only on networks where you have permission to monitor traffic.
- Keep Python dependencies and model artifacts versioned consistently.

## Known Considerations

- Pickle files can execute code when loaded. Only load model artifacts from trusted sources.
- scikit-learn version mismatches can affect model behavior.
- Local LLMs may still hallucinate; prompts restrict output, but analyst review is required.
