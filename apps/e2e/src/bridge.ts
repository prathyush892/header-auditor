/**
 * The worker's store interface, implemented over the API's in-memory scan
 * store.
 *
 * In production the API and the worker share Postgres: the API inserts a
 * QUEUED row, the worker claims it and writes the result. The E2E stack has
 * no database, so this class gives the real worker code (`createScanProcessor`)
 * the same view of the API's `MemoryScanStore` that `createPrismaWorkerStore`
 * gives it of Postgres, including the `startedAt` lease (fencing token).
 */
import type { FindingRecord, MemoryScanStore, ScanDetail } from "@header-auditor/api";
import type { ClaimedScan, ScanLease, ScanSuccess, WorkerScanStore } from "@header-auditor/worker";

export class MemoryScanBridge implements WorkerScanStore {
  constructor(private readonly scans: MemoryScanStore) {}

  claimScan(scanId: string, now: Date, staleBefore: Date): Promise<ClaimedScan | null> {
    const scan = this.find(scanId);
    const claimable =
      scan !== undefined &&
      (scan.status === "QUEUED" ||
        (scan.status === "RUNNING" &&
          scan.startedAt !== null &&
          scan.startedAt.getTime() < staleBefore.getTime()));
    if (!claimable) return Promise.resolve(null);
    this.scans.complete(scanId, { status: "RUNNING", startedAt: now, error: null });
    return Promise.resolve({
      scanId,
      startedAt: now,
      siteId: scan.siteId,
      requestedUrl: scan.requestedUrl,
      // The API's scan rows don't carry the site's first-party hosts; the
      // mock target loads no third-party resources, so none are needed.
      firstPartyHosts: [],
    });
  }

  completeScan(lease: ScanLease, result: ScanSuccess, finishedAt: Date): Promise<boolean> {
    if (!this.holds(lease)) return Promise.resolve(false);
    const findings: FindingRecord[] = result.findings.map((row) => ({ ...row }));
    this.scans.complete(lease.scanId, {
      status: "SUCCEEDED",
      finalUrl: result.finalUrl,
      httpStatus: result.httpStatus,
      score: result.score,
      grade: result.grade,
      engineVersion: result.engineVersion,
      report: result.report,
      findings,
      error: null,
      finishedAt,
    });
    return Promise.resolve(true);
  }

  failScan(lease: ScanLease, error: string, finishedAt: Date): Promise<boolean> {
    if (!this.holds(lease)) return Promise.resolve(false);
    this.scans.complete(lease.scanId, { status: "FAILED", error, finishedAt });
    return Promise.resolve(true);
  }

  releaseScan(lease: ScanLease): Promise<boolean> {
    if (!this.holds(lease)) return Promise.resolve(false);
    this.scans.complete(lease.scanId, { status: "QUEUED", startedAt: null });
    return Promise.resolve(true);
  }

  abandonScan(scanId: string, error: string, finishedAt: Date): Promise<boolean> {
    const scan = this.find(scanId);
    if (scan === undefined || (scan.status !== "QUEUED" && scan.status !== "RUNNING")) {
      return Promise.resolve(false);
    }
    this.scans.complete(scanId, { status: "FAILED", error, finishedAt });
    return Promise.resolve(true);
  }

  private find(scanId: string): ScanDetail | undefined {
    return this.scans.all().find((scan) => scan.id === scanId);
  }

  /** The scan is still RUNNING under this exact claim. */
  private holds(lease: ScanLease): boolean {
    const scan = this.find(lease.scanId);
    return scan?.status === "RUNNING" && scan.startedAt?.getTime() === lease.startedAt.getTime();
  }
}
