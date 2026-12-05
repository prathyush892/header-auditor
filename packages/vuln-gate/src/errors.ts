/** Bad command-line arguments. */
export class UsageError extends Error {
  override readonly name = "UsageError";
}

/**
 * A scanner report or the exceptions file could not be read or doesn't have
 * the expected shape. The gate fails closed on this: an unreadable report is
 * never treated as "no vulnerabilities".
 */
export class InputError extends Error {
  override readonly name = "InputError";
}
