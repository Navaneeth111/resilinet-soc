import { useMemo, useState } from "react";
import {
  flexRender,
  getCoreRowModel,
  getFilteredRowModel,
  getPaginationRowModel,
  getSortedRowModel,
  useReactTable,
  type ColumnDef,
  type SortingState,
} from "@tanstack/react-table";
import {
  ArrowUpDown,
  ChevronLeft,
  ChevronRight,
  FilterX,
  Search,
} from "lucide-react";
import { EmptyState } from "@/components/common/EmptyState";
import { SeverityBadge } from "@/components/common/SeverityBadge";
import { StatusBadge } from "@/components/common/StatusBadge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { getSeverityRank } from "@/lib/severity";
import { formatSocTime } from "@/lib/utils";
import type { AlertStatus, SecurityAlert, ThreatSeverity } from "@/types";

interface AlertsDataTableProps {
  alerts: SecurityAlert[];
  isLoading?: boolean;
  pageSize?: number;
  title?: string;
  description?: string;
}

export function AlertsDataTable({
  alerts,
  isLoading = false,
  pageSize = 6,
  title = "Recent Security Alerts",
  description = "Live prioritized detections triaged by autonomous multi-agent sensors",
}: AlertsDataTableProps) {
  const [sorting, setSorting] = useState<SortingState>([
    { id: "timestamp", desc: true },
  ]);
  const [searchTerm, setSearchTerm] = useState("");
  const [severityFilter, setSeverityFilter] = useState<ThreatSeverity | "all">(
    "all"
  );
  const [statusFilter, setStatusFilter] = useState<AlertStatus | "all">("all");

  const filteredAlerts = useMemo(() => {
    const query = searchTerm.trim().toLowerCase();
    return alerts.filter((alert) => {
      const matchesSeverity =
        severityFilter === "all" || alert.severity === severityFilter;
      const matchesStatus =
        statusFilter === "all" || alert.status === statusFilter;
      const matchesQuery =
        !query ||
        alert.id.toLowerCase().includes(query) ||
        alert.sourceIp.toLowerCase().includes(query) ||
        alert.destinationIp.toLowerCase().includes(query) ||
        alert.threatType.toLowerCase().includes(query) ||
        alert.sensor.toLowerCase().includes(query);

      return matchesSeverity && matchesStatus && matchesQuery;
    });
  }, [alerts, searchTerm, severityFilter, statusFilter]);

  const columns = useMemo<ColumnDef<SecurityAlert>[]>(
    () => [
      {
        accessorKey: "id",
        header: ({ column }) => (
          <button
            type="button"
            className="inline-flex items-center gap-1 hover:text-zinc-200"
            onClick={() => column.toggleSorting(column.getIsSorted() === "asc")}
          >
            Alert ID
            <ArrowUpDown className="h-3 w-3" />
          </button>
        ),
        cell: ({ row }) => (
          <span className="font-mono text-xs font-semibold text-zinc-100">
            {row.original.id}
          </span>
        ),
      },
      {
        accessorKey: "timestamp",
        header: ({ column }) => (
          <button
            type="button"
            className="inline-flex items-center gap-1 hover:text-zinc-200"
            onClick={() => column.toggleSorting(column.getIsSorted() === "asc")}
          >
            Timestamp
            <ArrowUpDown className="h-3 w-3" />
          </button>
        ),
        cell: ({ row }) => (
          <span className="whitespace-nowrap font-mono text-xs text-zinc-400 tabular-nums">
            {formatSocTime(row.original.timestamp)}
          </span>
        ),
      },
      {
        accessorKey: "sourceIp",
        header: "Source IP",
        cell: ({ row }) => (
          <span className="font-mono text-xs text-zinc-200 tabular-nums">
            {row.original.sourceIp}
          </span>
        ),
      },
      {
        accessorKey: "destinationIp",
        header: "Destination IP",
        cell: ({ row }) => (
          <span className="font-mono text-xs text-zinc-300 tabular-nums">
            {row.original.destinationIp}
            <span className="text-zinc-500">:{row.original.destinationPort}</span>
          </span>
        ),
      },
      {
        accessorKey: "threatType",
        header: ({ column }) => (
          <button
            type="button"
            className="inline-flex items-center gap-1 hover:text-zinc-200"
            onClick={() => column.toggleSorting(column.getIsSorted() === "asc")}
          >
            Threat Type
            <ArrowUpDown className="h-3 w-3" />
          </button>
        ),
        cell: ({ row }) => (
          <div>
            <p className="text-xs font-medium text-zinc-100">
              {row.original.threatType}
            </p>
            <p className="font-mono text-[11px] text-zinc-500">
              {row.original.protocol} · {row.original.sensor}
            </p>
          </div>
        ),
      },
      {
        accessorKey: "severity",
        sortingFn: (rowA, rowB) =>
          getSeverityRank(rowA.original.severity) -
          getSeverityRank(rowB.original.severity),
        header: ({ column }) => (
          <button
            type="button"
            className="inline-flex items-center gap-1 hover:text-zinc-200"
            onClick={() => column.toggleSorting(column.getIsSorted() === "asc")}
          >
            Severity
            <ArrowUpDown className="h-3 w-3" />
          </button>
        ),
        cell: ({ row }) => <SeverityBadge severity={row.original.severity} />,
      },
      {
        accessorKey: "status",
        header: ({ column }) => (
          <button
            type="button"
            className="inline-flex items-center gap-1 hover:text-zinc-200"
            onClick={() => column.toggleSorting(column.getIsSorted() === "asc")}
          >
            Status
            <ArrowUpDown className="h-3 w-3" />
          </button>
        ),
        cell: ({ row }) => (
          <StatusBadge kind="alert" status={row.original.status} />
        ),
      },
    ],
    []
  );

  const table = useReactTable({
    data: filteredAlerts,
    columns,
    state: { sorting },
    onSortingChange: setSorting,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    getFilteredRowModel: getFilteredRowModel(),
    getPaginationRowModel: getPaginationRowModel(),
    initialState: {
      pagination: {
        pageSize,
      },
    },
  });

  const hasActiveFilters =
    searchTerm.trim().length > 0 ||
    severityFilter !== "all" ||
    statusFilter !== "all";

  const resetFilters = () => {
    setSearchTerm("");
    setSeverityFilter("all");
    setStatusFilter("all");
  };

  return (
    <Card>
      <CardHeader className="border-b border-zinc-800/70 pb-4">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <CardTitle>{title}</CardTitle>
            <CardDescription className="mt-1">{description}</CardDescription>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative w-full sm:w-56">
              <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-zinc-500" />
              <Input
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="Filter IP, ID, or threat..."
                className="h-8 pl-8 text-xs"
                aria-label="Filter security alerts"
              />
            </div>

            <Select
              value={severityFilter}
              onValueChange={(value) =>
                setSeverityFilter(value as ThreatSeverity | "all")
              }
            >
              <SelectTrigger className="h-8 w-[130px]" aria-label="Filter by severity">
                <SelectValue placeholder="Severity" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Severities</SelectItem>
                <SelectItem value="critical">Critical</SelectItem>
                <SelectItem value="high">High</SelectItem>
                <SelectItem value="medium">Medium</SelectItem>
                <SelectItem value="low">Low</SelectItem>
                <SelectItem value="info">Info</SelectItem>
              </SelectContent>
            </Select>

            <Select
              value={statusFilter}
              onValueChange={(value) =>
                setStatusFilter(value as AlertStatus | "all")
              }
            >
              <SelectTrigger className="h-8 w-[125px]" aria-label="Filter by status">
                <SelectValue placeholder="Status" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Statuses</SelectItem>
                <SelectItem value="open">Open</SelectItem>
                <SelectItem value="triaging">Triaging</SelectItem>
                <SelectItem value="contained">Contained</SelectItem>
                <SelectItem value="resolved">Resolved</SelectItem>
              </SelectContent>
            </Select>

            {hasActiveFilters && (
              <Button
                variant="ghost"
                size="sm"
                onClick={resetFilters}
                className="h-8 px-2 text-xs text-zinc-400 hover:text-zinc-100"
              >
                <FilterX className="h-3.5 w-3.5" />
                Reset
              </Button>
            )}
          </div>
        </div>
      </CardHeader>

      <CardContent className="p-0">
        {isLoading ? (
          <div className="space-y-2.5 p-5">
            {Array.from({ length: pageSize }).map((_, idx) => (
              <Skeleton key={idx} className="h-11 w-full" />
            ))}
          </div>
        ) : filteredAlerts.length === 0 ? (
          <div className="p-5">
            <EmptyState
              title="No matching security alerts"
              description="No telemetry records match your current IP, severity, or status filters."
              action={
                hasActiveFilters ? (
                  <Button variant="outline" size="sm" onClick={resetFilters}>
                    Clear active filters
                  </Button>
                ) : undefined
              }
            />
          </div>
        ) : (
          <>
            <Table>
              <TableHeader>
                {table.getHeaderGroups().map((headerGroup) => (
                  <TableRow key={headerGroup.id} className="hover:bg-transparent">
                    {headerGroup.headers.map((header) => (
                      <TableHead key={header.id}>
                        {header.isPlaceholder
                          ? null
                          : flexRender(
                              header.column.columnDef.header,
                              header.getContext()
                            )}
                      </TableHead>
                    ))}
                  </TableRow>
                ))}
              </TableHeader>
              <TableBody>
                {table.getRowModel().rows.map((row) => (
                  <TableRow key={row.id}>
                    {row.getVisibleCells().map((cell) => (
                      <TableCell key={cell.id}>
                        {flexRender(
                          cell.column.columnDef.cell,
                          cell.getContext()
                        )}
                      </TableCell>
                    ))}
                  </TableRow>
                ))}
              </TableBody>
            </Table>

            <div className="flex flex-col gap-2 border-t border-zinc-800/70 px-4 py-3 text-xs text-zinc-400 sm:flex-row sm:items-center sm:justify-between">
              <span className="font-mono tabular-nums">
                Showing {table.getRowModel().rows.length} of{" "}
                {filteredAlerts.length} alerts
              </span>

              <div className="flex items-center gap-2">
                <span className="font-mono text-[11px] text-zinc-400 tabular-nums">
                  Page {table.getState().pagination.pageIndex + 1} of{" "}
                  {Math.max(table.getPageCount(), 1)}
                </span>
                <Button
                  variant="outline"
                  size="icon"
                  className="h-7 w-7"
                  onClick={() => table.previousPage()}
                  disabled={!table.getCanPreviousPage()}
                  aria-label="Previous alerts page"
                >
                  <ChevronLeft className="h-3.5 w-3.5" />
                </Button>
                <Button
                  variant="outline"
                  size="icon"
                  className="h-7 w-7"
                  onClick={() => table.nextPage()}
                  disabled={!table.getCanNextPage()}
                  aria-label="Next alerts page"
                >
                  <ChevronRight className="h-3.5 w-3.5" />
                </Button>
              </div>
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
