import type { Metadata } from "next";
import Link from "next/link";

import { SiteList } from "@/components/sites/site-list";

import { Greeting } from "./greeting";

export const metadata: Metadata = { title: "Sites" };

export default function DashboardPage() {
  return (
    <div className="flex flex-col gap-8">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <Greeting />
        <Link
          href="/dashboard/sites/new"
          className="inline-flex rounded-md bg-brand-600 px-4 py-2 text-sm font-medium text-white shadow-sm hover:bg-brand-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 focus-visible:ring-offset-2"
        >
          Add site
        </Link>
      </div>
      <section aria-labelledby="sites-heading" className="flex flex-col gap-3">
        <h2 id="sites-heading" className="sr-only">
          Your sites
        </h2>
        <SiteList />
      </section>
    </div>
  );
}
