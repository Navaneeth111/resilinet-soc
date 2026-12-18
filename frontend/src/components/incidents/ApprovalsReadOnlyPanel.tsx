import { Lock, Shield } from "lucide-react";
import type { LiveIncidentApprovalView } from "@/adapters";
import { EmptyState } from "@/components/common/EmptyState";
import { ErrorBanner } from "@/components/common/ErrorBanner";
import { SeverityBadge } from "@/components/common/SeverityBadge";
import { Badge } from "@/components/ui/badge";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { formatSocTime } from "@/lib/utils";
import type { ApiClientError } from "@/services";

interface ApprovalsReadOnlyPanelProps {
  approvals: LiveIncidentApprovalView[];
  isLoading: boolean;
  error: ApiClientError | null;
  onRetry?: () => void;
}

function getApprovalBadgeClass(state: string): string {
  const normalized = state.trim().toLowerCase();
  if (normalized === "approved") {
    return "border-emerald-500/35 bg-emerald-500/15 text-emerald-300";
  }
  if (normalized === "rejected" || normalized === "expired") {
    return "border-red-500/35 bg-red-500/15 text-red-300";
  }
  if (normalized === "pending") {
    return "border-amber-500/35 bg-amber-500/15 text-amber-200";
  }
  return "border-dashed border-zinc-600 bg-zinc-900 text-zinc-300";
}

/**
 * Strictly read-only containment approval view matching M5A/M6A contracts.
 * Intentionally omits approve, reject, execute, and revoke mutations.
 */
export function ApprovalsReadOnlyPanel({
  approvals,
  isLoading,
  error,
  onRetry,
}: ApprovalsReadOnlyPanelProps) {
  return (
    <Card data-testid="approvals-readonly-panel">
      <CardHeader className="border-b border-zinc-800/70 pb-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <CardTitle className="flex items-center gap-2">
              <Shield className="h-4 w-4 text-zinc-300" />
              Containment Approval Status
            </CardTitle>
            <CardDescription className="mt-1">
              Deterministic M5A containment policy evaluations and human-in-the-loop
              approval state
            </CardDescription>
          </div>
          <Badge
            variant="outline"
            className="gap-1 border-zinc-700 bg-zinc-900 font-mono text-[10px] text-zinc-300"
          >
            <Lock className="h-3 w-3" />
            Read-Only View
          </Badge>
        </div>
      </CardHeader>

      <CardContent className="space-y-3 pt-4">
        {isLoading ? (
          <div className="space-y-2.5">
            <Skeleton className="h-20 w-full" />
            <Skeleton className="h-20 w-full" />
          </div>
        ) : error ? (
          <ErrorBanner
            error={error}
            title="Unable to Load Approval Status"
            onRetry={onRetry}
          />
        ) : approvals.length === 0 ? (
          <EmptyState
            title="No Containment Approvals Recorded"
            description="No containment action or approval requests exist for this incident."
          />
        ) : (
          approvals.map((item) => (
            <div
              key={item.actionId}
              data-testid={`approval-record-${item.actionId}`}
              className="rounded-lg border border-zinc-800/80 bg-[#08080A] p-3.5 text-xs"
            >
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono font-semibold text-zinc-100">
                    {item.actionType}
                  </span>
                  <SeverityBadge severity={item.riskTier} />
                  <Badge variant="outline" className="font-mono text-[10px]">
                    {item.status}
                  </Badge>
                </div>

                <Badge
                  variant="outline"
                  className={getApprovalBadgeClass(item.approvalState)}
                >
                  Approval: {item.approvalState}
                </Badge>
              </div>

              <div className="mt-2.5 grid grid-cols-1 gap-2 text-[11px] text-zinc-300 sm:grid-cols-3">
                <div>
                  <span className="text-zinc-500">Target Asset: </span>
                  <span className="font-mono text-zinc-100">
                    {item.targetAssetId}
                  </span>
                </div>
                <div>
                  <span className="text-zinc-500">Blast-Radius Risk: </span>
                  <span className="font-mono text-zinc-100 tabular-nums">
                    {item.riskScore.toFixed(1)} / 100 ({item.riskTier})
                  </span>
                </div>
                <div>
                  <span className="text-zinc-500">HITL Required: </span>
                  <span className="font-mono text-zinc-100">
                    {item.requiresHumanApproval ? "Yes" : "No"}
                  </span>
                </div>
              </div>

              <div className="mt-2 flex flex-wrap items-center justify-between gap-2 border-t border-zinc-800/70 pt-2 font-mono text-[10px] text-zinc-500">
                <span>
                  Requested by {item.requestedBy} at{" "}
                  {formatSocTime(item.requestedAt)}
                </span>
                {item.approverId && (
                  <span className="text-zinc-400">
                    Approver: {item.approverId}
                    {item.decidedAt ? ` (${formatSocTime(item.decidedAt)})` : ""}
                  </span>
                )}
              </div>

              {item.decisionRationale && (
                <p className="mt-2 rounded border border-zinc-800/70 bg-zinc-950/60 px-2.5 py-1.5 text-[11px] text-zinc-300">
                  Rationale: {item.decisionRationale}
                </p>
              )}
            </div>
          ))
        )}
      </CardContent>
    </Card>
  );
}
