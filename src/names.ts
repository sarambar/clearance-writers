// Copyright 2026 Sarambar
// SPDX-License-Identifier: Apache-2.0

import { containsDisallowedCharacters, escapeForOutput } from "./codec.js";
import { writerError, type WriterError } from "./errors.js";

/** Clearance rule names start with this exact prefix. Comparison is case-sensitive. */
export const CLEARANCE_RULE_PREFIX = "clearance-";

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

/** Child-writer allowlist. The canonical `clearance-<expiry>-<ulid>` name is a subset of this pattern. */
export const RULE_NAME = /^clearance-[0-9A-Za-z_-]{8,118}$/;

/**
 * Canonical name for one Clearance firewall rule on Azure SQL and PostgreSQL
 * Flexible Server: clearance-<positive unix seconds>-<26-char Crockford Base32 ULID>.
 * Shortest match is 38 characters. Longest match is 50. Both sit inside SQL's
 * 1–128 limit and PostgreSQL Flexible Server's 3–128 limit, and every character
 * is in CLOUD_RULE_NAME_CHARACTERS.
 */
export const CLEARANCE_RULE_NAME = /^clearance-([1-9][0-9]{0,12})-([0-9A-HJKMNP-TV-Z]{26})$/;

/** `clearance-` + 1 expiry digit + hyphen + 26-character ULID. */
export const CLEARANCE_RULE_NAME_MIN_LENGTH = CLEARANCE_RULE_PREFIX.length + 1 + 1 + 26;

/** `clearance-` + 13 expiry digits + hyphen + 26-character ULID. */
export const CLEARANCE_RULE_NAME_MAX_LENGTH = CLEARANCE_RULE_PREFIX.length + 13 + 1 + 26;

export interface ParsedClearanceRuleName {
  ruleName: string;
  expiresAtSeconds: number;
  ulid: string;
}

export function parseClearanceRuleName(
  input: unknown,
): { ok: true; value: ParsedClearanceRuleName } | { ok: false; error: WriterError } {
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
  const match = CLEARANCE_RULE_NAME.exec(input);
  if (match === null) {
    return {
      ok: false,
      error: writerError({
        code: "invalid_rule_name",
        message: "Rule name must match clearance-<expiry>-<ulid>.",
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

export function parseRuleName(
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
  if (reserved || !RULE_NAME.test(input)) {
    return {
      ok: false,
      error: writerError({
        code: "invalid_rule_name",
        message: `Rule name ${escapeForOutput(input)} must match ${CLEARANCE_RULE_PREFIX} plus 8 to 118 letters, digits, underscores, or hyphens.`,
      }),
    };
  }
  return { ok: true, value: input };
}

export function isClearanceRuleName(name: string): boolean {
  return parseRuleName(name).ok;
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
