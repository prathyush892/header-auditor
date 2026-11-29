"use client";

import { useState } from "react";

import { Alert } from "@/components/alert";
import { Button } from "@/components/button";
import type { Site, VerificationRecord } from "@/lib/api";
import { useSession } from "@/lib/session";
import {
  digCommand,
  hostFieldHint,
  SUGGESTED_TTL_SECONDS,
  verifyFailure,
  type VerifyOutcome,
  zoneFileLine,
} from "@/lib/verification";

import { CopyButton } from "./copy-button";

function RecordRow({
  label,
  value,
  copyLabel,
}: {
  readonly label: string;
  readonly value: string;
  readonly copyLabel?: string;
}) {
  return (
    <div className="flex flex-col gap-1 sm:flex-row sm:items-center sm:gap-4">
      <dt className="w-16 shrink-0 text-xs font-semibold uppercase tracking-wide text-slate-500">
        {label}
      </dt>
      <dd className="flex min-w-0 flex-1 items-center gap-2">
        <code className="min-w-0 flex-1 break-all rounded bg-slate-100 px-2 py-1 font-mono text-xs dark:bg-slate-800">
          {value}
        </code>
        {copyLabel === undefined ? null : <CopyButton value={value} label={copyLabel} />}
      </dd>
    </div>
  );
}

function Instructions({
  record,
  hostname,
}: {
  readonly record: VerificationRecord;
  readonly hostname: string;
}) {
  const hint = hostFieldHint(record, hostname);
  const zoneLine = zoneFileLine(record);
  const dig = digCommand(record);
  return (
    <ol className="flex list-decimal flex-col gap-4 pl-5 text-sm">
      <li>
        <p>In your DNS provider, add this TXT record:</p>
        <dl className="mt-3 flex flex-col gap-2">
          <RecordRow label="Type" value={record.type} />
          <RecordRow label="Name" value={record.name} copyLabel="record name" />
          <RecordRow label="Value" value={record.value} copyLabel="record value" />
          <RecordRow
            label="TTL"
            value={`${String(SUGGESTED_TTL_SECONDS)} (or your provider's default)`}
          />
        </dl>
        {hint === null ? null : (
          <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
            Many providers add the domain for you. If your zone is <code>{hint.zone}</code>, enter{" "}
            <code>{hint.host}</code> in the Host / Name field.
          </p>
        )}
        <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
          It goes on <code>{hostname}</code> exactly: a record for another host or the parent domain
          won&apos;t count. Your existing records (SPF and others) stay as they are.
        </p>
      </li>
      <li>
        <p>Optional: check that it&apos;s live.</p>
        <div className="mt-2 flex items-center gap-2">
          <code className="min-w-0 flex-1 break-all rounded bg-slate-900 px-2 py-1 font-mono text-xs text-slate-100">
            {dig}
          </code>
          <CopyButton value={dig} label="dig command" />
        </div>
        <details className="mt-2 text-xs text-slate-500 dark:text-slate-400">
          <summary className="cursor-pointer">Zone file line</summary>
          <div className="mt-2 flex items-center gap-2">
            <code className="min-w-0 flex-1 break-all rounded bg-slate-100 px-2 py-1 font-mono dark:bg-slate-800">
              {zoneLine}
            </code>
            <CopyButton value={zoneLine} label="zone file line" />
          </div>
        </details>
      </li>
      <li>Then ask us to check. DNS changes can take a few minutes to show up.</li>
    </ol>
  );
}

const OUTCOME_TONE: Readonly<Record<VerifyOutcome["kind"], "warning" | "error">> = {
  missing: "warning",
  mismatch: "warning",
  "retry-later": "warning",
  unsupported: "error",
  error: "error",
};

/** How to prove ownership of the site's domain, and the "Check now" button. */
export function VerificationPanel({
  site,
  onVerified,
}: {
  readonly site: Site;
  readonly onVerified: (site: Site) => void;
}) {
  const { api } = useSession();
  const [checking, setChecking] = useState(false);
  const [outcome, setOutcome] = useState<VerifyOutcome | null>(null);
  const hostname = new URL(site.url).hostname;

  async function check() {
    setChecking(true);
    setOutcome(null);
    try {
      onVerified(await api.verifySite(site.id));
    } catch (error) {
      setOutcome(verifyFailure(error));
    } finally {
      setChecking(false);
    }
  }

  if (site.verified) {
    return (
      <Alert tone="success">
        You&apos;ve proved you control <strong>{hostname}</strong>
        {site.verifiedAt === null
          ? ""
          : ` (verified ${new Date(site.verifiedAt).toLocaleString()})`}
        . You can remove the TXT record now if you like; scheduled scans keep working.
      </Alert>
    );
  }

  if (site.verificationRecord === null) {
    return (
      <Alert tone="warning">
        <strong>{hostname}</strong> has no DNS name to verify (it&apos;s an IP address or a local
        name), so scheduled scans can&apos;t be turned on for it.
      </Alert>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      <p className="text-sm text-slate-600 dark:text-slate-400">
        Prove you control this domain before we scan it on a schedule. Only someone who can edit its
        DNS can add the record, and the value is unique to this site in your account.
      </p>
      <Instructions record={site.verificationRecord} hostname={hostname} />
      {outcome === null ? null : <Alert tone={OUTCOME_TONE[outcome.kind]}>{outcome.message}</Alert>}
      <div>
        <Button busy={checking} onClick={() => void check()}>
          {checking ? "Checking DNS…" : "Check now"}
        </Button>
      </div>
    </div>
  );
}
