import { SectionHeader } from "@/components/common/SectionHeader";
import { Badge } from "@/components/ui/badge";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import type { SocOverviewState } from "@/hooks/use-soc-data";
import { formatSocTime } from "@/lib/utils";

interface ReportsAuditPageProps {
  socState: SocOverviewState;
}

export function ReportsAuditPage({ socState }: ReportsAuditPageProps) {
  return (
    <div className="space-y-6">
      <SectionHeader
        title="Reports & Audit Logs"
        description="Immutable ledger of autonomous agent decisions and SOC analyst actions"
      />

      <Card>
        <CardHeader className="border-b border-zinc-800/70">
          <CardTitle>Recent Audit Trail</CardTitle>
          <CardDescription>
            Recorded containment proposals, escalations, and rule updates
          </CardDescription>
        </CardHeader>
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead>Event ID</TableHead>
                <TableHead>Timestamp</TableHead>
                <TableHead>Actor</TableHead>
                <TableHead>Action</TableHead>
                <TableHead>Target</TableHead>
                <TableHead>Outcome</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {socState.auditLogs.map((entry) => (
                <TableRow key={entry.id}>
                  <TableCell className="font-mono text-xs font-semibold text-zinc-100">
                    {entry.id}
                  </TableCell>
                  <TableCell className="font-mono text-xs text-zinc-400 tabular-nums">
                    {formatSocTime(entry.timestamp)}
                  </TableCell>
                  <TableCell className="text-xs font-medium text-zinc-200">
                    {entry.actor}
                  </TableCell>
                  <TableCell className="text-xs text-zinc-300">
                    {entry.action}
                  </TableCell>
                  <TableCell className="font-mono text-xs text-zinc-400">
                    {entry.target}
                  </TableCell>
                  <TableCell>
                    <Badge
                      variant={
                        entry.outcome === "blocked"
                          ? "destructive"
                          : entry.outcome === "warning"
                          ? "secondary"
                          : "default"
                      }
                      className="capitalize"
                    >
                      {entry.outcome}
                    </Badge>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}
