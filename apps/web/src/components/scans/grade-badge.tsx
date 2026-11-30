import type { Grade } from "@/lib/api";
import { type GradeTone, gradeTone } from "@/lib/report";

const TONES: Readonly<Record<GradeTone, string>> = {
  good: "bg-emerald-600 text-white",
  fair: "bg-lime-600 text-white",
  poor: "bg-amber-500 text-slate-950",
  bad: "bg-red-600 text-white",
  none: "bg-slate-200 text-slate-600 dark:bg-slate-800 dark:text-slate-300",
};

const SIZES = {
  lg: "h-20 w-20 text-5xl rounded-2xl",
  sm: "h-8 w-8 text-base rounded-md",
} as const;

/** The letter grade on a coloured tile; "–" before a scan has a grade. */
export function GradeBadge({
  grade,
  size = "lg",
}: {
  readonly grade: Grade | null;
  readonly size?: keyof typeof SIZES;
}) {
  return (
    <span
      role="img"
      aria-label={grade === null ? "No grade yet" : `Grade ${grade}`}
      className={`inline-flex shrink-0 items-center justify-center font-bold ${size === "lg" ? SIZES.lg : SIZES.sm} ${TONES[gradeTone(grade)]}`}
    >
      {grade ?? "–"}
    </span>
  );
}
