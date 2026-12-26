# Contributing

Use synthetic event fixtures, not real logs. Preserve the schema, bounded parsing, count/ordinal output and read-only/no-action contract. Include unit tests for changed status or reason logic. Run the tests using an isolated installation and exercise the optional stdio MCP test before proposing changes. Never add a provider integration, execution capability, arbitrary MCP path read, authorization bypass or credential processing. Discuss schema changes before implementation.
