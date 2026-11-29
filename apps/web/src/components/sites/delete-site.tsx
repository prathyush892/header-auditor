"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

import { Alert } from "@/components/alert";
import { Button } from "@/components/button";
import { describeError, type Site } from "@/lib/api";
import { useSession } from "@/lib/session";

/** Two-step delete: the first click asks, the second deletes. */
export function DeleteSite({ site }: { readonly site: Site }) {
  const { api } = useSession();
  const router = useRouter();
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function remove() {
    setBusy(true);
    setError(null);
    try {
      await api.deleteSite(site.id);
      router.replace("/dashboard");
    } catch (caught) {
      setError(describeError(caught));
      setBusy(false);
    }
  }

  if (!confirming) {
    return (
      <Button
        variant="secondary"
        onClick={() => {
          setConfirming(true);
        }}
      >
        Remove site
      </Button>
    );
  }

  return (
    <div className="flex flex-col gap-3">
      <p className="text-sm">
        Remove <strong>{site.name}</strong> and all of its scan history? This can&apos;t be undone.
      </p>
      {error === null ? null : <Alert tone="error">{error}</Alert>}
      <div className="flex gap-3">
        <Button variant="danger" busy={busy} onClick={() => void remove()}>
          {busy ? "Removing…" : "Yes, remove it"}
        </Button>
        <Button
          variant="secondary"
          disabled={busy}
          onClick={() => {
            setConfirming(false);
          }}
        >
          Keep it
        </Button>
      </div>
    </div>
  );
}
