"use client";

import { type KeyboardEvent, useId, useMemo, useState } from "react";

import { CopyButton } from "@/components/sites/copy-button";
import {
  type Fix,
  type Platform,
  PLATFORM_LABELS,
  PLATFORM_LANGUAGES,
  PLATFORMS,
  snippetsFor,
} from "@/lib/fix-snippets";

/**
 * nginx / Express / Next.js tabs over the config that applies `fixes`.
 * Follows the WAI-ARIA tabs pattern: arrow keys move between tabs.
 */
export function SnippetTabs({ fixes }: { readonly fixes: readonly Fix[] }) {
  const id = useId();
  const [platform, setPlatform] = useState<Platform>("nginx");
  const snippets = useMemo(() => snippetsFor(fixes), [fixes]);
  if (snippets === null) return null;
  // eslint-disable-next-line security/detect-object-injection -- platform is a closed union
  const code = snippets[platform];

  function onKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key !== "ArrowRight" && event.key !== "ArrowLeft") return;
    event.preventDefault();
    const step = event.key === "ArrowRight" ? 1 : PLATFORMS.length - 1;
    const next = PLATFORMS[(PLATFORMS.indexOf(platform) + step) % PLATFORMS.length] ?? "nginx";
    setPlatform(next);
    document.getElementById(`${id}-tab-${next}`)?.focus();
  }

  return (
    <div className="overflow-hidden rounded-lg border border-slate-200 dark:border-slate-800">
      <div className="flex items-center justify-between gap-2 border-b border-slate-200 bg-slate-50 px-2 dark:border-slate-800 dark:bg-slate-900">
        <div role="tablist" aria-label="Server" className="flex" onKeyDown={onKeyDown}>
          {PLATFORMS.map((p) => (
            <button
              key={p}
              id={`${id}-tab-${p}`}
              type="button"
              role="tab"
              aria-selected={p === platform}
              aria-controls={`${id}-panel`}
              tabIndex={p === platform ? 0 : -1}
              onClick={() => {
                setPlatform(p);
              }}
              className={`border-b-2 px-3 py-2 text-xs font-medium focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 ${p === platform ? "border-brand-600 text-slate-900 dark:text-white" : "border-transparent text-slate-500 hover:text-slate-800 dark:hover:text-slate-200"}`}
            >
              {/* eslint-disable-next-line security/detect-object-injection -- p is from PLATFORMS */}
              {PLATFORM_LABELS[p]}
            </button>
          ))}
        </div>
        {/* eslint-disable-next-line security/detect-object-injection -- platform is a closed union */}
        <CopyButton value={code} label={`${PLATFORM_LABELS[platform]} snippet`} />
      </div>
      <div
        id={`${id}-panel`}
        role="tabpanel"
        aria-labelledby={`${id}-tab-${platform}`}
        // eslint-disable-next-line security/detect-object-injection -- platform is a closed union
        data-language={PLATFORM_LANGUAGES[platform]}
      >
        <pre className="overflow-x-auto bg-slate-950 p-4 text-xs leading-relaxed text-slate-100">
          <code>{code}</code>
        </pre>
      </div>
    </div>
  );
}
