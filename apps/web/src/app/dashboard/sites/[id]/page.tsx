import type { Metadata } from "next";

import { SiteDetail } from "@/components/sites/site-detail";

export const metadata: Metadata = { title: "Site" };

export default async function SitePage({ params }: { readonly params: Promise<{ id: string }> }) {
  const { id } = await params;
  // `key` resets the component's state when navigating between two sites.
  return <SiteDetail key={id} id={id} />;
}
