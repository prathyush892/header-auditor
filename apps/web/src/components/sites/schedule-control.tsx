"use client";

import { useId, useState } from "react";

import { Alert } from "@/components/alert";
import { type Schedule, SCHEDULES, type Site } from "@/lib/api";
import { useSession } from "@/lib/session";
import { SCHEDULE_LABELS, scheduleErrorMessage } from "@/lib/sites";

function isSchedule(value: string): value is Schedule {
  return (SCHEDULES as readonly string[]).includes(value);
}

/** Scan cadence. Locked to "Manual only" until the domain is verified (the API enforces it). */
export function ScheduleControl({
  site,
  onChange,
}: {
  readonly site: Site;
  readonly onChange: (site: Site) => void;
}) {
  const { api } = useSession();
  const id = useId();
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function save(value: string) {
    if (!isSchedule(value) || value === site.schedule) return;
    setSaving(true);
    setError(null);
    try {
      onChange(await api.updateSite(site.id, { schedule: value }));
    } catch (caught) {
      setError(scheduleErrorMessage(caught));
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="flex flex-col gap-2">
      <label htmlFor={`${id}-schedule`} className="text-sm font-medium">
        Scheduled scans
      </label>
      <select
        id={`${id}-schedule`}
        value={site.schedule}
        disabled={!site.verified || saving}
        aria-describedby={`${id}-schedule-hint`}
        onChange={(event) => void save(event.target.value)}
        className="w-48 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm shadow-sm disabled:cursor-not-allowed disabled:opacity-60 dark:border-slate-700 dark:bg-slate-900"
      >
        {SCHEDULES.map((value) => (
          <option key={value} value={value}>
            {/* eslint-disable-next-line security/detect-object-injection -- value is from SCHEDULES */}
            {SCHEDULE_LABELS[value]}
          </option>
        ))}
      </select>
      <p id={`${id}-schedule-hint`} className="text-xs text-slate-500 dark:text-slate-400">
        {site.verified
          ? site.nextScanAt === null
            ? "No scan is scheduled."
            : `Next scan: ${new Date(site.nextScanAt).toLocaleString()}.`
          : "Available once the domain is verified."}
      </p>
      {error === null ? null : <Alert tone="error">{error}</Alert>}
    </div>
  );
}
