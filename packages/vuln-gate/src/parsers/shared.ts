import type { z } from "zod";

import { InputError } from "../errors.js";

/** Validate a parsed JSON value, turning schema errors into an InputError. */
export function parseWith<T extends z.ZodType>(schema: T, raw: unknown, label: string): z.infer<T> {
  const result = schema.safeParse(raw);
  if (!result.success) {
    const issue = result.error.issues[0];
    const where =
      issue === undefined || issue.path.length === 0 ? "" : ` at ${issue.path.join(".")}`;
    throw new InputError(
      `not a ${label} JSON report${where}: ${issue?.message ?? "invalid shape"}`,
    );
  }
  return result.data;
}
