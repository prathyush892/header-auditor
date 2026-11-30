"use client";

import { useRouter } from "next/navigation";
import { type SubmitEvent, useId, useState } from "react";

import { Button } from "@/components/button";
import { type Comparison, compareHref, type GradePoint } from "@/lib/history";

function optionLabel(point: GradePoint): string {
  return `${new Date(point.createdAt).toLocaleString()} · ${point.grade} ${String(point.score)}/100`;
}

const SELECT =
  "rounded-md border border-slate-300 bg-white px-2 py-1.5 text-sm dark:border-slate-700 dark:bg-slate-900";

/** Two scan pickers and a Compare button that opens the diff page. */
export function ComparePicker({
  siteId,
  points,
  initial,
}: {
  readonly siteId: string;
  /** Oldest first, as `gradePoints` returns them. */
  readonly points: readonly GradePoint[];
  readonly initial: Comparison;
}) {
  const router = useRouter();
  const [from, setFrom] = useState(initial.from);
  const [to, setTo] = useState(initial.to);
  const fromId = useId();
  const toId = useId();
  const newestFirst = [...points].reverse();

  function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    if (from === to) return;
    router.push(compareHref(siteId, { from, to }));
  }

  return (
    <form onSubmit={submit} className="flex flex-wrap items-end gap-3">
      <div className="flex flex-col gap-1">
        <label htmlFor={fromId} className="text-xs font-medium text-slate-600 dark:text-slate-400">
          From
        </label>
        <select
          id={fromId}
          className={SELECT}
          value={from}
          onChange={(e) => {
            setFrom(e.target.value);
          }}
        >
          {newestFirst.map((point) => (
            <option key={point.scanId} value={point.scanId}>
              {optionLabel(point)}
            </option>
          ))}
        </select>
      </div>
      <div className="flex flex-col gap-1">
        <label htmlFor={toId} className="text-xs font-medium text-slate-600 dark:text-slate-400">
          To
        </label>
        <select
          id={toId}
          className={SELECT}
          value={to}
          onChange={(e) => {
            setTo(e.target.value);
          }}
        >
          {newestFirst.map((point) => (
            <option key={point.scanId} value={point.scanId}>
              {optionLabel(point)}
            </option>
          ))}
        </select>
      </div>
      <Button type="submit" variant="secondary" disabled={from === to}>
        Compare
      </Button>
      {from === to ? (
        <p className="w-full text-xs text-slate-500">Pick two different scans.</p>
      ) : null}
    </form>
  );
}
