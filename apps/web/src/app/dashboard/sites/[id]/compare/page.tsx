import type { Metadata } from "next";

import { ScanCompare } from "@/components/scans/scan-compare";
import { parseCompareParams } from "@/lib/history";

export const metadata: Metadata = { title: "Compare scans" };

export default async function ComparePage({
  params,
  searchParams,
}: {
  readonly params: Promise<{ id: string }>;
  readonly searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { id } = await params;
  const compare = parseCompareParams(await searchParams);
  // `key` resets the component when the picker navigates to another pair.
  const key = `${id}/${compare.from ?? ""}/${compare.to ?? ""}/${String(compare.invalid)}`;
  return <ScanCompare key={key} siteId={id} params={compare} />;
}
