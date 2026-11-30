import type { Metadata } from "next";

import { ScanReport } from "@/components/scans/scan-report";

export const metadata: Metadata = { title: "Scan report" };

export default async function ScanReportPage({
  params,
}: {
  readonly params: Promise<{ id: string; scanId: string }>;
}) {
  const { id, scanId } = await params;
  // `key` resets polling state when navigating from one report to another.
  return <ScanReport key={`${id}/${scanId}`} siteId={id} scanId={scanId} />;
}
