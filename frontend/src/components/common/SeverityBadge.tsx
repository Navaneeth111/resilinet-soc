import { Badge } from "@/components/ui/badge";
import { getSeverityMeta } from "@/lib/severity";
import { cn } from "@/lib/utils";
import type { ThreatSeverity } from "@/types";

interface SeverityBadgeProps {
  severity: ThreatSeverity | (string & {});
  className?: string;
  showDot?: boolean;
}

export function SeverityBadge({
  severity,
  className,
  showDot = true,
}: SeverityBadgeProps) {
  const meta = getSeverityMeta(severity);

  return (
    <Badge
      variant="outline"
      className={cn("font-medium tracking-wide", meta.badgeClass, className)}
    >
      {showDot && (
        <span
          className={cn("h-1.5 w-1.5 rounded-full shrink-0", meta.dotClass)}
          aria-hidden="true"
        />
      )}
      <span>{meta.label}</span>
    </Badge>
  );
}
