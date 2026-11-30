import { fixFor } from "@/lib/fix-snippets";
import { CATEGORY_LABELS, type IndexedFinding, pointsLost } from "@/lib/report";

import { SnippetTabs } from "./snippet-tabs";

/**
 * One finding. `detail` quotes the scanned site (header values, cookie
 * names), so it is only ever rendered as text: React escapes it, and nothing
 * here uses dangerouslySetInnerHTML.
 */
export function FindingItem({ finding }: { readonly finding: IndexedFinding }) {
  const fix = fixFor(finding);
  const lost = pointsLost(finding);
  return (
    <li className="flex flex-col gap-2 border-t border-slate-200 py-4 first:border-t-0 dark:border-slate-800">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h4 className="font-medium">{finding.check}</h4>
        <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
          <span className="rounded bg-slate-100 px-1.5 py-0.5 dark:bg-slate-800">
            {CATEGORY_LABELS[finding.category]}
          </span>
          {finding.weight > 0 ? (
            <span>{lost === 0 ? `${String(finding.weight)} pts` : `−${String(lost)} pts`}</span>
          ) : null}
        </div>
      </div>
      <p className="whitespace-pre-wrap break-words text-sm text-slate-700 dark:text-slate-300">
        {finding.detail}
      </p>
      {finding.recommendation === "" || finding.status === "pass" ? null : (
        <p className="break-words text-sm">
          <span className="font-medium">Fix: </span>
          {finding.recommendation}
        </p>
      )}
      {fix === null ? null : (
        <details className="group">
          <summary className="cursor-pointer text-sm font-medium text-brand-600 hover:text-brand-700">
            Show config for nginx, Express and Next.js
          </summary>
          <div className="mt-2 flex flex-col gap-2">
            {fix.note === undefined ? null : (
              <p className="text-xs text-slate-600 dark:text-slate-400">{fix.note}</p>
            )}
            <SnippetTabs fixes={[fix]} />
          </div>
        </details>
      )}
    </li>
  );
}
