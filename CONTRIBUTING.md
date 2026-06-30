# Contributing to SOC AI Assistant

Thank you for your interest in contributing to SOC AI Assistant.

## Getting Started

1. Fork the repository.
2. Clone your fork:

   ```bash
   git clone https://github.com/YOUR_USERNAME/soc_ai_git.git
   cd soc_ai_git/project
   ```

3. Install dependencies:

   ```bash
   chmod +x setup
   ./setup
   source venv/bin/activate
   ```

4. Create a feature branch:

   ```bash
   git checkout -b your-branch-name
   ```

## How to Contribute

- Fix bugs in feature extraction or report generation.
- Improve documentation.
- Add tests for model loading and feature preparation.
- Add support for more Suricata event types.
- Improve Wazuh integration when it is added.

## Code Guidelines

- Keep changes focused and readable.
- Keep artifact paths repo-relative.
- Do not commit credentials, private logs, or sensitive security data.
- Include a clear explanation in pull requests.
- Verify Python files compile before submitting:

  ```bash
  python -m py_compile project/src/live_wazuh_soc_ai.py project/src/soc_trigger.py
  ```

## Reporting Issues

When reporting an issue, include:

- Operating system and Python version.
- Suricata version, if live mode is involved.
- Command used.
- Relevant error output.
- Whether the issue affects CSV replay, live Suricata mode, or Ollama report generation.

## License

By contributing, you agree that your contributions will be licensed under the same license as this project.
