# Changelog

## 0.1.0

Breaking. Azure SQL firewall rules now use the same name as PostgreSQL Flexible Server: `clearance-<expiry unix seconds>-<26-character Crockford Base32 ULID>`.

The `sbc-` prefix is removed. Names that used it are not accepted. There is no compatibility path. Removed exports: `SBC_RULE_PREFIX`, `isSbcRuleName`, `parseSbcRuleName`, and `ParsedSbcRuleName`.

`AzureSqlFirewallRuleProvider.listSbcRules` is now `listClearanceRules`. `SbcRuleView` is `ClearanceRuleView`. `SqlListSbcRulesRequest` is `SqlListClearanceRulesRequest`. `SqlListSbcRulesValue` is `SqlListClearanceRulesValue`.

Shared replacements, used by both Azure SQL and PostgreSQL Flexible Server: `CLEARANCE_RULE_NAME`, `parseClearanceRuleName`, and `ParsedClearanceRuleName`. `CLEARANCE_RULE_PREFIX` and `isClearanceRuleName` are unchanged. `isClearanceRuleName` remains the wider child-writer allowlist. `parseClearanceRuleName` is the exact `clearance-<expiry>-<ulid>` parser. A name that fails that parser is refused before any ARM call.

The package version moves from `0.0.0` to `0.1.0`. `package.json` and `WRITERS_VERSION` stay equal. While the major version is 0, an incompatible API change increments the minor version.
