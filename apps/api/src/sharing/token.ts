/**
 * Share ids: the "unguessable ID" in a public report link.
 *
 * A share link is a capability URL: whoever has it can read the report, so
 * the id itself is the only secret. 32 bytes from the OS CSPRNG is 256 bits;
 * guessing a live id is not a realistic attack at any request rate, so no
 * enumeration defence has to carry the security on its own.
 */
import { randomBytes } from "node:crypto";

export const SHARE_ID_BYTES = 32;
/** base64url of 32 bytes, without padding. */
export const SHARE_ID_LENGTH = 43;
const SHARE_ID_PATTERN = /^[A-Za-z0-9_-]{43}$/;

export function generateShareId(): string {
  return randomBytes(SHARE_ID_BYTES).toString("base64url");
}

/** True for a string that could be a share id; anything else is a 404 without a query. */
export function isShareId(value: string): boolean {
  return SHARE_ID_PATTERN.test(value);
}
