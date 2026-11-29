import type { Metadata } from "next";

import { AddSiteForm } from "@/components/sites/add-site-form";

export const metadata: Metadata = { title: "Add a site" };

export default function NewSitePage() {
  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Add a site</h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Enter the address of a site you run.
        </p>
      </div>
      <AddSiteForm />
    </div>
  );
}
