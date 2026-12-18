import { useState } from "react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { cn, formatCount } from "@/lib/utils";
import type { SecurityEventPoint, TimeRangeOption } from "@/types";

interface SecurityEventsChartProps {
  data: SecurityEventPoint[];
  timeRange: TimeRangeOption;
  onTimeRangeChange: (range: TimeRangeOption) => void;
  isLoading?: boolean;
}

const TIME_RANGES: TimeRangeOption[] = ["1H", "6H", "24H", "7D"];

interface CustomTooltipPayloadItem {
  name: string;
  value: number;
  color: string;
  dataKey: string;
}

interface CustomTooltipProps {
  active?: boolean;
  payload?: CustomTooltipPayloadItem[];
  label?: string;
}

function EventsTooltip({ active, payload, label }: CustomTooltipProps) {
  if (!active || !payload || payload.length === 0) {
    return null;
  }

  return (
    <div className="rounded-lg border border-zinc-800 bg-[#08080A]/95 px-3 py-2.5 shadow-xl backdrop-blur-sm">
      <p className="mb-1.5 font-mono text-[11px] font-semibold text-zinc-300">
        Window: {label}
      </p>
      <div className="space-y-1">
        {payload.map((entry) => (
          <div
            key={entry.dataKey}
            className="flex items-center justify-between gap-4 text-xs"
          >
            <div className="flex items-center gap-1.5 text-zinc-300">
              <span
                className="h-2 w-2 rounded-full"
                style={{ backgroundColor: entry.color }}
              />
              <span>{entry.name}</span>
            </div>
            <span className="font-mono font-medium text-zinc-100 tabular-nums">
              {formatCount(entry.value)}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

export function SecurityEventsChart({
  data,
  timeRange,
  onTimeRangeChange,
  isLoading = false,
}: SecurityEventsChartProps) {
  const [showSuspiciousOnly, setShowSuspiciousOnly] = useState(false);

  return (
    <Card className="flex flex-col">
      <CardHeader className="flex flex-col gap-3 border-b border-zinc-800/70 pb-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <CardTitle>Security Events Over Time</CardTitle>
          <CardDescription className="mt-1">
            Telemetry ingestion volume, suspicious anomalies, and automated blocks
          </CardDescription>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setShowSuspiciousOnly((prev) => !prev)}
            className={cn(
              "rounded-md border px-2.5 py-1 text-[11px] font-medium transition-colors",
              showSuspiciousOnly
                ? "border-orange-500/40 bg-orange-500/15 text-orange-300"
                : "border-zinc-800 bg-[#08080A] text-zinc-400 hover:text-zinc-200"
            )}
          >
            {showSuspiciousOnly ? "Threats Focus" : "All Telemetry"}
          </button>

          <div
            className="inline-flex rounded-md border border-zinc-800 bg-[#08080A] p-0.5"
            role="group"
            aria-label="Chart time range"
          >
            {TIME_RANGES.map((range) => (
              <button
                key={range}
                type="button"
                onClick={() => onTimeRangeChange(range)}
                className={cn(
                  "rounded px-2 py-1 font-mono text-[11px] font-medium transition-colors",
                  timeRange === range
                    ? "bg-zinc-100 text-zinc-950"
                    : "text-zinc-400 hover:text-zinc-200"
                )}
              >
                {range}
              </button>
            ))}
          </div>
        </div>
      </CardHeader>

      <CardContent className="flex-1 pt-5">
        {isLoading ? (
          <div className="space-y-3">
            <Skeleton className="h-[250px] w-full" />
          </div>
        ) : (
          <>
            <div className="h-[250px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart
                  data={data}
                  margin={{ top: 6, right: 8, left: -12, bottom: 0 }}
                >
                  <defs>
                    <linearGradient id="totalEventsGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#D4D4D8" stopOpacity={0.28} />
                      <stop offset="95%" stopColor="#D4D4D8" stopOpacity={0.0} />
                    </linearGradient>
                    <linearGradient
                      id="suspiciousEventsGrad"
                      x1="0"
                      y1="0"
                      x2="0"
                      y2="1"
                    >
                      <stop offset="5%" stopColor="#F97316" stopOpacity={0.34} />
                      <stop offset="95%" stopColor="#F97316" stopOpacity={0.0} />
                    </linearGradient>
                    <linearGradient id="blockedEventsGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#22C55E" stopOpacity={0.25} />
                      <stop offset="95%" stopColor="#22C55E" stopOpacity={0.0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid
                    strokeDasharray="3 3"
                    stroke="#27272A"
                    vertical={false}
                  />
                  <XAxis
                    dataKey="timeLabel"
                    stroke="#71717A"
                    fontSize={11}
                    tickLine={false}
                    axisLine={false}
                  />
                  <YAxis
                    stroke="#71717A"
                    fontSize={11}
                    tickLine={false}
                    axisLine={false}
                    tickFormatter={(val: number) =>
                      val >= 1000 ? `${(val / 1000).toFixed(0)}k` : String(val)
                    }
                  />
                  <Tooltip content={<EventsTooltip />} />
                  {!showSuspiciousOnly && (
                    <Area
                      type="monotone"
                      dataKey="totalEvents"
                      name="Total Events"
                      stroke="#E4E4E7"
                      strokeWidth={2}
                      fillOpacity={1}
                      fill="url(#totalEventsGrad)"
                    />
                  )}
                  <Area
                    type="monotone"
                    dataKey="suspiciousEvents"
                    name="Suspicious Flows"
                    stroke="#F97316"
                    strokeWidth={2}
                    fillOpacity={1}
                    fill="url(#suspiciousEventsGrad)"
                  />
                  <Area
                    type="monotone"
                    dataKey="blockedEvents"
                    name="Auto-Blocked"
                    stroke="#22C55E"
                    strokeWidth={1.75}
                    fillOpacity={1}
                    fill="url(#blockedEventsGrad)"
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>

            <div className="mt-3 flex flex-wrap items-center justify-end gap-5 border-t border-zinc-800/70 pt-3 text-xs text-zinc-400">
              {!showSuspiciousOnly && (
                <div className="flex items-center gap-1.5">
                  <span className="h-2 w-2 rounded-full bg-zinc-200" />
                  <span>Total Events</span>
                </div>
              )}
              <div className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-orange-500" />
                <span>Suspicious Flows</span>
              </div>
              <div className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-emerald-500" />
                <span>Auto-Blocked</span>
              </div>
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
