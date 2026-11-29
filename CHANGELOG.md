# Changelog

## 0.1.0

Breaking. Azure SQL and PostgreSQL Flexible Server share one firewall rule name: `sarambar-<expiry unix seconds>-<26-character Crockford Base32 ULID>`.

The `sbc-` prefix is removed. A `clearance-` prefix is not accepted either. There is no compatibility path for either. Removed exports: `SBC_RULE_PREFIX`, `isSbcRuleName`, `parseSbcRuleName`, and `ParsedSbcRuleName`.

The public rule-name API uses one Sarambar-named scheme:

- `SARAMBAR_RULE_PREFIX`
- `SARAMBAR_RULE_NAME`
- `SARAMBAR_RULE_NAME_MIN_LENGTH` (37)
- `SARAMBAR_RULE_NAME_MAX_LENGTH` (49)
- `parseSarambarRuleName`
- `ParsedSarambarRuleName`
- `isSarambarRuleName` (wider child-writer allowlist: `sarambar-` plus 8 to 119 of `[0-9A-Za-z_-]`)
- `parseSarambarAllowlistName`
- `SarambarRuleView`
- `SqlListSarambarRulesRequest`
- `SqlListSarambarRulesValue`
- `AzureSqlFirewallRuleProvider.listSarambarRules`

`parseSarambarRuleName` is the exact parser. A name that fails it is refused before any ARM call. `isSarambarRuleName` is the wider allowlist and still refuses customer names and any name that does not start with `sarambar-`.

A canonical name is 37 to 49 characters. That fits Azure SQL (1 to 128 characters, `[0-9A-Za-z_-]`) and PostgreSQL Flexible Server (3 to 128, the same characters).

The package version moves from `0.0.0` to `0.1.0`. `package.json` and `WRITERS_VERSION` stay equal. While the major version is 0, an incompatible API change increments the minor version.
