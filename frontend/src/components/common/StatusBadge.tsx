import { Badge } from "@/components/ui/badge";
import {
  getAgentStatusMeta,
  getAlertStatusMeta,
  getIncidentStatusMeta,
  getNodeStateMeta,
} from "@/lib/severity";
import { cn } from "@/lib/utils";
import type {
  AgentOperationalStatus,
  AlertStatus,
  IncidentStatus,
  NetworkNodeState,
} from "@/types";

type StatusBadgeProps =
  | { kind: "alert"; status: AlertStatus | (string & {}); className?: string }
  | { kind: "incident"; status: IncidentStatus | (string & {}); className?: string }
  | { kind: "agent"; status: AgentOperationalStatus | (string & {}); className?: string }
  | { kind: "node"; status: NetworkNodeState | (string & {}); className?: string };

export function StatusBadge(props: StatusBadgeProps) {
  let label = "";
  let badgeClass = "";
  let dotClass = "";
  let pulse = false;

  switch (props.kind) {
    case "alert": {
      const meta = getAlertStatusMeta(props.status);
      label = meta.label;
      badgeClass = meta.badgeClass;
      dotClass = meta.dotClass;
      break;
    }
    case "incident": {
      const meta = getIncidentStatusMeta(props.status);
      label = meta.label;
      badgeClass = meta.badgeClass;
      dotClass = meta.dotClass;
      break;
    }
    case "agent": {
      const meta = getAgentStatusMeta(props.status);
      label = meta.label;
      badgeClass = meta.badgeClass;
      dotClass = meta.dotClass;
      pulse = meta.pulse;
      break;
    }
    case "node": {
      const meta = getNodeStateMeta(props.status);
      label = meta.label;
      badgeClass = meta.badgeClass;
      dotClass = meta.dotClass;
      break;
    }
  }

  return (
    <Badge
      variant="outline"
      className={cn("font-medium", badgeClass, props.className)}
    >
      <span
        className={cn(
          "h-1.5 w-1.5 rounded-full shrink-0",
          dotClass,
          pulse && "animate-pulse"
        )}
        aria-hidden="true"
      />
      <span>{label}</span>
    </Badge>
  );
}
