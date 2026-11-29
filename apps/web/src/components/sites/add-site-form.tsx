"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { type SubmitEvent, useEffect, useId, useRef, useState } from "react";

import { Alert } from "@/components/alert";
import { Button } from "@/components/button";
import { Field } from "@/components/field";
import { useSession } from "@/lib/session";
import {
  createSiteErrorMessages,
  prepareNewSite,
  previewSiteUrl,
  SITE_NAME_MAX_LENGTH,
  SITE_URL_MAX_LENGTH,
  type SiteFieldErrors,
} from "@/lib/sites";

export function AddSiteForm() {
  const { api } = useSession();
  const router = useRouter();
  const id = useId();
  const [url, setUrl] = useState("");
  const [errors, setErrors] = useState<SiteFieldErrors>({});
  const [busy, setBusy] = useState(false);
  const formErrorRef = useRef<HTMLDivElement>(null);
  const preview = previewSiteUrl(url);

  useEffect(() => {
    if (errors._form !== undefined) formErrorRef.current?.focus();
  }, [errors._form]);

  async function onSubmit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const data = new FormData(event.currentTarget);
    const name = data.get("name");
    const prepared = prepareNewSite({ name: typeof name === "string" ? name : "", url });
    setErrors(prepared.errors);
    if (prepared.request === undefined) return;

    setBusy(true);
    try {
      const site = await api.createSite(prepared.request);
      // Straight to the verification instructions: that's the next thing to do.
      router.push(`/dashboard/sites/${site.id}`);
    } catch (error) {
      setErrors(createSiteErrorMessages(error));
      setBusy(false);
    }
  }

  return (
    <form
      noValidate
      onSubmit={(event) => void onSubmit(event)}
      className="flex max-w-lg flex-col gap-4"
    >
      {errors._form === undefined ? null : (
        <div ref={formErrorRef} tabIndex={-1}>
          <Alert tone="error">{errors._form}</Alert>
        </div>
      )}
      <Field
        id={`${id}-url`}
        name="url"
        type="url"
        label="Site address"
        placeholder="https://example.com"
        inputMode="url"
        autoCapitalize="none"
        autoComplete="url"
        spellCheck={false}
        required
        maxLength={SITE_URL_MAX_LENGTH}
        value={url}
        onChange={(event) => {
          setUrl(event.target.value);
        }}
        hint={
          preview.ok
            ? `We'll scan ${preview.origin}${preview.droppedPath ? " (the path is ignored: a site is a whole origin)" : ""}.`
            : "The scheme defaults to https://."
        }
        error={errors.url}
      />
      <Field
        id={`${id}-name`}
        name="name"
        type="text"
        label="Name (optional)"
        placeholder={preview.ok ? preview.hostname : "Marketing site"}
        autoComplete="off"
        maxLength={SITE_NAME_MAX_LENGTH}
        hint="Shown in your dashboard. Defaults to the host name."
        error={errors.name}
      />
      <p className="text-sm text-slate-600 dark:text-slate-400">
        Next, you'll add a DNS TXT record to prove you control this domain. Scheduled scans can be
        turned on once it's verified.
      </p>
      <div className="flex items-center gap-3">
        <Button type="submit" busy={busy}>
          {busy ? "Adding…" : "Add site"}
        </Button>
        <Link
          href="/dashboard"
          className="text-sm font-medium text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white"
        >
          Cancel
        </Link>
      </div>
    </form>
  );
}
