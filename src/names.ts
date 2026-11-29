// Copyright 2026 Sarambar
// SPDX-License-Identifier: Apache-2.0

import { containsDisallowedCharacters, escapeForOutput } from "./codec.js";
import { writerError, type WriterError } from "./errors.js";

/**
 * Firewall rule names start with this exact prefix. Comparison is case-sensitive.
 * Customers searching a server for Sarambar rules look for this string.
 */
export const SARAMBAR_RULE_PREFIX = "sarambar-";

/**
 * Characters Azure SQL and PostgreSQL Flexible Server both allow in a firewall
 * rule name. SQL allows 1–128 of these. PostgreSQL Flexible Server allows 3–128.
 */
export const CLOUD_RULE_NAME_CHARACTERS = /^[0-9A-Za-z_-]+$/;

/** Names Azure uses for "allow all Azure IPs". Never a Clearance rule. */
export const RESERVED_FIREWALL_RULE_NAMES = [
  "AllowAllAzureIPs",
  "AllowAllWindowsAzureIps",
] as const;

/**
 * Wider child-writer allowlist. `sarambar-` is 9 characters, so 8 to 119
 * following characters keep the whole name inside 17 to 128.
 * The canonical `sarambar-<expiry>-<ulid>` name is a subset of this pattern.
 */
export const SARAMBAR_ALLOWLIST = /^sarambar-[0-9A-Za-z_-]{8,119}$/;

/**
 * Canonical name for one firewall rule on Azure SQL and PostgreSQL Flexible
 * Server: sarambar-<positive unix seconds>-<26-char Crockford Base32 ULID>.
 * Shortest match is 37 characters. Longest match is 49. Both sit inside SQL's
 * 1–128 limit and PostgreSQL Flexible Server's 3–128 limit, and every character
 * is in CLOUD_RULE_NAME_CHARACTERS.
 */
export const SARAMBAR_RULE_NAME = /^sarambar-([1-9][0-9]{0,12})-([0-9A-HJKMNP-TV-Z]{26})$/;

/** `sarambar-` + 1 expiry digit + hyphen + 26-character ULID. */
export const SARAMBAR_RULE_NAME_MIN_LENGTH = SARAMBAR_RULE_PREFIX.length + 1 + 1 + 26;

/** `sarambar-` + 13 expiry digits + hyphen + 26-character ULID. */
export const SARAMBAR_RULE_NAME_MAX_LENGTH = SARAMBAR_RULE_PREFIX.length + 13 + 1 + 26;

export interface ParsedSarambarRuleName {
  ruleName: string;
  expiresAtSeconds: number;
  ulid: string;
}

export function parseSarambarRuleName(
  input: unknown,
): { ok: true; value: ParsedSarambarRuleName } | { ok: false; error: WriterError } {
  if (typeof input !== "string") {
    return { ok: false, error: writerError({ code: "invalid_rule_name", message: "Rule name must be a string." }) };
  }
  if (input.length > 128) {
    return {
      ok: false,
      error: writerError({ code: "invalid_rule_name", message: "Rule name is longer than 128 characters." }),
    };
  }
  if (containsDisallowedCharacters(input) || input !== input.normalize("NFC") || !CLOUD_RULE_NAME_CHARACTERS.test(input)) {
    return {
      ok: false,
      error: writerError({
        code: "invalid_rule_name",
        message: `Rule name ${escapeForOutput(input)} contains characters that are not allowed.`,
      }),
    };
  }
  const match = SARAMBAR_RULE_NAME.exec(input);
  if (match === null) {
    return {
      ok: false,
      error: writerError({
        code: "invalid_rule_name",
        message: "Rule name must match sarambar-<expiry>-<ulid>.",
      }),
    };
  }
  const expiresAtSeconds = Number(match[1]);
  if (!Number.isSafeInteger(expiresAtSeconds) || expiresAtSeconds <= 0) {
    return {
      ok: false,
      error: writerError({ code: "invalid_rule_name", message: "Rule name expiry must be a positive Unix timestamp." }),
    };
  }
  return {
    ok: true,
    value: { ruleName: input, expiresAtSeconds, ulid: match[2] ?? "" },
  };
}

export function parseSarambarAllowlistName(
  input: unknown,
): { ok: true; value: string } | { ok: false; error: WriterError } {
  if (typeof input !== "string") {
    return { ok: false, error: writerError({ code: "invalid_rule_name", message: "Rule name must be a string." }) };
  }
  if (input.length > 128) {
    return {
      ok: false,
      error: writerError({ code: "invalid_rule_name", message: "Rule name is longer than 128 characters." }),
    };
  }
  if (containsDisallowedCharacters(input) || input !== input.normalize("NFC")) {
    return {
      ok: false,
      error: writerError({
        code: "invalid_rule_name",
        message: `Rule name ${escapeForOutput(input)} contains characters that are not allowed.`,
      }),
    };
  }
  const reserved = RESERVED_FIREWALL_RULE_NAMES.some((name) => name.toLowerCase() === input.toLowerCase());
  if (reserved || !SARAMBAR_ALLOWLIST.test(input)) {
    return {
      ok: false,
      error: writerError({
        code: "invalid_rule_name",
        message: `Rule name ${escapeForOutput(input)} must match ${SARAMBAR_RULE_PREFIX} plus 8 to 119 letters, digits, underscores, or hyphens.`,
      }),
    };
  }
  return { ok: true, value: input };
}

export function isSarambarRuleName(name: string): boolean {
  return parseSarambarAllowlistName(name).ok;
}

export function parseOpaqueResourceId(
  input: unknown,
): { ok: true; value: string } | { ok: false; error: WriterError } {
  if (typeof input !== "string") {
    return {
      ok: false,
      error: writerError({ code: "invalid_resource_id", message: "Resource id must be a string." }),
    };
  }
  if (input.length === 0 || input.length > 2048) {
    return {
      ok: false,
      error: writerError({ code: "invalid_resource_id", message: "Resource id length is not allowed." }),
    };
  }
  if (containsDisallowedCharacters(input) || /\s/.test(input) || input.includes("\\") || input.includes("%")) {
    return {
      ok: false,
      error: writerError({
        code: "invalid_resource_id",
        message: `Resource id ${escapeForOutput(input)} contains characters that are not allowed.`,
      }),
    };
  }
  return { ok: true, value: input };
}
