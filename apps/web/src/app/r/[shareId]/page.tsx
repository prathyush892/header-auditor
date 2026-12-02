import type { Metadata } from "next";

import { Logo } from "@/components/logo";
import { PublicReportView } from "@/components/public/public-report";

export const metadata: Metadata = {
  title: "Security report",
  // Unlisted: reachable by link, never offered to search engines.
  robots: { index: false, follow: false },
};

export default async function PublicReportPage({
  params,
}: {
  readonly params: Promise<{ shareId: string }>;
}) {
  const { shareId } = await params;
  return (
    <main className="mx-auto flex min-h-screen w-full max-w-3xl flex-col gap-8 px-4 py-10">
      <header className="flex items-center justify-between gap-4">
        <Logo className="text-lg" />
        <span className="text-xs font-medium uppercase tracking-wide text-slate-500">
          Public report
        </span>
      </header>
      <PublicReportView key={shareId} shareId={shareId} />
    </main>
  );
}
