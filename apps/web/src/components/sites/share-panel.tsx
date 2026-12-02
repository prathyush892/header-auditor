"use client";

import { useEffect, useState } from "react";

import { Alert } from "@/components/alert";
import { Button } from "@/components/button";
import type { Share, Site } from "@/lib/api";
import { useSession } from "@/lib/session";
import { shareErrorMessage, type ShareLinks, shareLinks } from "@/lib/share";

import { CopyButton } from "./copy-button";

type PanelState =
  | { readonly status: "loading" }
  | { readonly status: "error"; readonly message: string }
  | {
      readonly status: "ready";
      readonly share: Share;
      /**
       * The origin the owner is looking at, which is the one the dashboard is
       * published on; there is no server-side "public URL" setting to drift.
       */
      readonly origin: string;
    };

type Action = "enable" | "rotate" | "disable";

function LinkRow({ label, value }: { readonly label: string; readonly value: string }) {
  return (
    <div className="flex flex-col gap-1">
      <span className="text-xs font-medium text-slate-500 dark:text-slate-400">{label}</span>
      <div className="flex items-start gap-2">
        <code className="min-w-0 flex-1 break-all rounded-md bg-slate-100 px-2 py-1.5 text-xs dark:bg-slate-800">
          {value}
        </code>
        <CopyButton value={value} label={label} />
      </div>
    </div>
  );
}

function SharedLinks({ links }: { readonly links: ShareLinks }) {
  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-3">
        {/* The badge is served by our own API through the /api proxy. */}
        <img src={links.badgeUrl} alt="Security headers grade badge" height={20} />
        <a
          href={links.reportUrl}
          target="_blank"
          rel="noopener noreferrer"
          className="text-sm font-medium text-brand-600 hover:text-brand-700"
        >
          Open public report
        </a>
      </div>
      <LinkRow label="Report link" value={links.reportUrl} />
      <LinkRow label="Badge (Markdown)" value={links.markdown} />
      <LinkRow label="Badge (HTML)" value={links.html} />
    </div>
  );
}

/**
 * Opt-in public report link and badge. Off by default; only a verified site
 * can be shared (the API and a database constraint both enforce it).
 */
export function SharePanel({ site }: { readonly site: Site }) {
  const { api } = useSession();
  const [state, setState] = useState<PanelState>({ status: "loading" });
  const [busy, setBusy] = useState<Action | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    api.getShare(site.id, { signal: controller.signal }).then(
      (share) => {
        if (!controller.signal.aborted) {
          setState({ status: "ready", share, origin: window.location.origin });
        }
      },
      (caught: unknown) => {
        if (!controller.signal.aborted) {
          setState({ status: "error", message: shareErrorMessage(caught) });
        }
      },
    );
    return () => {
      controller.abort();
    };
    // Verifying the site changes what this panel may do, so refetch then.
  }, [api, site.id, site.verified]);

  async function run(action: Action) {
    if (
      action === "rotate" &&
      !window.confirm("Make a new link? The current link and embedded badges stop working.")
    ) {
      return;
    }
    setBusy(action);
    setError(null);
    try {
      if (action === "disable") {
        await api.disableShare(site.id);
        setState((prev) =>
          prev.status === "ready"
            ? { ...prev, share: { ...prev.share, enabled: false, shareId: null, sharedAt: null } }
            : prev,
        );
      } else {
        const share =
          action === "enable" ? await api.enableShare(site.id) : await api.rotateShare(site.id);
        setState((prev) => (prev.status === "ready" ? { ...prev, share } : prev));
      }
    } catch (caught) {
      setError(shareErrorMessage(caught));
    } finally {
      setBusy(null);
    }
  }

  if (state.status === "loading") {
    return (
      <p className="text-sm text-slate-500" aria-busy="true">
        Loading sharing settings…
      </p>
    );
  }
  if (state.status === "error") return <Alert tone="error">{state.message}</Alert>;

  const { share, origin } = state;
  const links = share.shareId === null ? null : shareLinks(origin, share.shareId);

  return (
    <div className="flex flex-col gap-4">
      <p className="text-sm text-slate-600 dark:text-slate-400">
        {share.enabled
          ? "Anyone with the link can see the latest successful scan: the grade, score and findings. They can't see the site's name, its scan history or anything else in your account."
          : "Off. Turn it on to get a public link to the latest report and a grade badge you can embed in a README or status page."}
      </p>
      {!site.verified ? (
        <Alert tone="warning">Verify this domain to share its report.</Alert>
      ) : null}
      {links === null ? null : <SharedLinks links={links} />}
      <div className="flex flex-wrap gap-2">
        {share.enabled ? (
          <>
            <Button variant="secondary" disabled={busy !== null} onClick={() => void run("rotate")}>
              {busy === "rotate" ? "Making a new link…" : "New link"}
            </Button>
            <Button
              variant="secondary"
              disabled={busy !== null}
              onClick={() => void run("disable")}
            >
              {busy === "disable" ? "Turning off…" : "Stop sharing"}
            </Button>
          </>
        ) : (
          <Button disabled={!site.verified || busy !== null} onClick={() => void run("enable")}>
            {busy === "enable" ? "Turning on…" : "Share report"}
          </Button>
        )}
      </div>
      {share.enabled ? (
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Badges embedded elsewhere may be cached for up to 5 minutes after you stop sharing or make
          a new link.
        </p>
      ) : null}
      {error === null ? null : <Alert tone="error">{error}</Alert>}
    </div>
  );
}
