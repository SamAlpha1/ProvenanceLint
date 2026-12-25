# Changelog

All notable changes to ProvenanceLint are documented in this file.

## [0.1.0] - Unreleased

### Added

- Supply-chain linting for agent instructions, skills, and MCP configuration.
- Detection of private keys, common live-token shapes, invisible Unicode, and bidirectional control characters.
- Detection of download-and-execute shell pipelines and instruction-override or approval-bypass phrases.
- Integrity manifests and verification for discovered instruction surfaces.
- JSON output with stable finding fingerprints and SARIF output for GitHub code scanning.
- Automation-friendly exit codes: 0 clean, 1 threshold reached, 5 manifest drift, 2 invalid input.
