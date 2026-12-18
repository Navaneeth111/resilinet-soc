import {
  Activity,
  ArrowDownRight,
  ArrowUpRight,
  Minus,
  Radar,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { Card, CardContent } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";
import type { KpiIconType, KpiMetric } from "@/types";

interface MetricCardProps {
  metric: KpiMetric;
  isLoading?: boolean;
}

const ICON_MAP: Record<KpiIconType, typeof Activity> = {
  activity: Activity,
  radar: Radar,
  "shield-alert": ShieldAlert,
  "shield-check": ShieldCheck,
};

const ICON_ACCENT_MAP: Record<KpiIconType, string> = {
  activity: "border-zinc-700 bg-zinc-900 text-zinc-200",
  radar: "border-orange-500/30 bg-orange-500/10 text-orange-400",
  "shield-alert": "border-red-500/30 bg-red-500/10 text-red-400",
  "shield-check": "border-emerald-500/30 bg-emerald-500/10 text-emerald-400",
};

const TREND_TONE_MAP: Record<KpiMetric["trendTone"], string> = {
  good: "border-emerald-500/30 bg-emerald-500/10 text-emerald-400",
  bad: "border-red-500/30 bg-red-500/10 text-red-400",
  warn: "border-amber-500/30 bg-amber-500/10 text-amber-400",
  info: "border-zinc-700 bg-zinc-900 text-zinc-300",
};

export function MetricCard({ metric, isLoading = false }: MetricCardProps) {
  if (isLoading) {
    return (
      <Card>
        <CardContent className="p-5">
          <div className="flex items-start justify-between">
            <Skeleton className="h-3.5 w-32" />
            <Skeleton className="h-9 w-9 rounded-md" />
          </div>
          <Skeleton className="mt-4 h-8 w-24" />
          <Skeleton className="mt-3 h-4 w-40" />
        </CardContent>
      </Card>
    );
  }

  const Icon = ICON_MAP[metric.icon];
  const TrendIcon =
    metric.trendDirection === "up"
      ? ArrowUpRight
      : metric.trendDirection === "down"
      ? ArrowDownRight
      : Minus;

  return (
    <Card className="transition-colors hover:border-zinc-700/90">
      <CardContent className="p-5">
        <div className="flex items-start justify-between gap-3">
          <div>
            <p className="text-xs font-medium uppercase tracking-wider text-zinc-400">
              {metric.label}
            </p>
            <p className="mt-2.5 font-mono text-2xl font-semibold tracking-tight text-zinc-50 tabular-nums">
              {metric.formattedValue}
            </p>
          </div>
          <div
            className={cn(
              "flex h-9 w-9 shrink-0 items-center justify-center rounded-md border",
              ICON_ACCENT_MAP[metric.icon]
            )}
          >
            <Icon className="h-4 w-4" />
          </div>
        </div>

        <div className="mt-3.5 flex items-center gap-2 text-xs">
          <span
            className={cn(
              "inline-flex items-center gap-0.5 rounded border px-1.5 py-0.5 font-mono text-[11px] font-medium tabular-nums",
              TREND_TONE_MAP[metric.trendTone]
            )}
          >
            <TrendIcon className="h-3 w-3" />
            {metric.trendDelta}
          </span>
          <span className="truncate text-zinc-400">{metric.trendContext}</span>
        </div>
      </CardContent>
    </Card>
  );
}
