import type { ReactNode } from "react";

const TONES = {
  error:
    "border-red-300 bg-red-50 text-red-800 dark:border-red-800 dark:bg-red-950 dark:text-red-200",
  warning:
    "border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-100",
  success:
    "border-emerald-300 bg-emerald-50 text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950 dark:text-emerald-100",
} as const;

export function Alert({
  tone,
  children,
}: {
  readonly tone: keyof typeof TONES;
  readonly children: ReactNode;
}) {
  return (
    <div
      role={tone === "success" ? "status" : "alert"}
      className={`rounded-md border px-3 py-2 text-sm ${tone === "error" ? TONES.error : tone === "warning" ? TONES.warning : TONES.success}`}
    >
      {children}
    </div>
  );
}
