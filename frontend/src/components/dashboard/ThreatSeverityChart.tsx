import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from "recharts";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import type { SeverityDistributionItem } from "@/types";

interface ThreatSeverityChartProps {
  data: SeverityDistributionItem[];
  isLoading?: boolean;
}

interface SeverityTooltipPayload {
  payload: SeverityDistributionItem;
}

interface SeverityTooltipProps {
  active?: boolean;
  payload?: SeverityTooltipPayload[];
}

function SeverityTooltip({ active, payload }: SeverityTooltipProps) {
  if (!active || !payload || payload.length === 0) {
    return null;
  }

  const item = payload[0].payload;

  return (
    <div className="rounded-lg border border-zinc-800 bg-[#08080A]/95 px-3 py-2 shadow-xl">
      <div className="flex items-center gap-2 text-xs font-semibold text-zinc-100">
        <span
          className="h-2.5 w-2.5 rounded-full"
          style={{ backgroundColor: item.color }}
        />
        <span>{item.label} Severity</span>
      </div>
      <div className="mt-1 flex items-center gap-3 font-mono text-xs text-zinc-300 tabular-nums">
        <span>{item.count} alerts</span>
        <span className="text-zinc-500">({item.percentage}%)</span>
      </div>
    </div>
  );
}

export function ThreatSeverityChart({
  data,
  isLoading = false,
}: ThreatSeverityChartProps) {
  const totalCount = data.reduce((sum, item) => sum + item.count, 0);

  return (
    <Card className="flex flex-col">
      <CardHeader className="border-b border-zinc-800/70 pb-4">
        <CardTitle>Threat Severity Distribution</CardTitle>
        <CardDescription className="mt-1">
          Active 24h alert breakdown across risk tiers
        </CardDescription>
      </CardHeader>

      <CardContent className="flex flex-1 flex-col justify-between pt-5">
        {isLoading ? (
          <Skeleton className="h-[250px] w-full" />
        ) : (
          <>
            <div className="relative h-[200px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={data}
                    dataKey="count"
                    nameKey="label"
                    cx="50%"
                    cy="50%"
                    innerRadius={58}
                    outerRadius={82}
                    paddingAngle={3}
                    stroke="#0E0E11"
                    strokeWidth={2}
                  >
                    {data.map((entry) => (
                      <Cell key={entry.severity} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip content={<SeverityTooltip />} />
                </PieChart>
              </ResponsiveContainer>

              <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                <span className="font-mono text-2xl font-semibold text-zinc-50 tabular-nums">
                  {totalCount}
                </span>
                <span className="text-[10px] font-medium uppercase tracking-wider text-zinc-400">
                  Classified
                </span>
              </div>
            </div>

            <div className="mt-4 grid grid-cols-2 gap-2.5 border-t border-zinc-800/70 pt-3.5">
              {data.map((item) => (
                <div
                  key={item.severity}
                  className="flex items-center justify-between rounded-md border border-zinc-800/70 bg-[#08080A]/80 px-2.5 py-1.5 text-xs"
                >
                  <div className="flex items-center gap-2">
                    <span
                      className="h-2 w-2 rounded-full"
                      style={{ backgroundColor: item.color }}
                    />
                    <span className="text-zinc-300">{item.label}</span>
                  </div>
                  <div className="font-mono text-[11px] text-zinc-200 tabular-nums">
                    {item.count}{" "}
                    <span className="text-zinc-500">({item.percentage}%)</span>
                  </div>
                </div>
              ))}
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
