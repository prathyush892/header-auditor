import type { SiteStatus } from "@/lib/sites";

const STYLES: Readonly<Record<SiteStatus, { label: string; className: string }>> = {
  verified: {
    label: "Verified",
    className:
      "bg-emerald-50 text-emerald-800 ring-emerald-600/20 dark:bg-emerald-950 dark:text-emerald-200",
  },
  pending: {
    label: "Not verified",
    className: "bg-amber-50 text-amber-800 ring-amber-600/20 dark:bg-amber-950 dark:text-amber-200",
  },
  unsupported: {
    label: "Can't verify",
    className:
      "bg-slate-100 text-slate-700 ring-slate-500/20 dark:bg-slate-800 dark:text-slate-300",
  },
};

export function StatusBadge({ status }: { readonly status: SiteStatus }) {
  // eslint-disable-next-line security/detect-object-injection -- status is a closed union
  const style = STYLES[status];
  return (
    <span
      className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium ring-1 ring-inset ${style.className}`}
    >
      {style.label}
    </span>
  );
}
