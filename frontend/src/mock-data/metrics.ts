import type {
  KpiMetric,
  SecurityEventPoint,
  SeverityDistributionItem,
  TimeRangeOption,
} from "@/types";

export const MOCK_KPI_METRICS: KpiMetric[] = [
  {
    id: "total-events",
    label: "Total Security Events",
    value: 148920,
    formattedValue: "148,920",
    trendDirection: "up",
    trendDelta: "+12.4%",
    trendContext: "vs prior 24h window",
    trendTone: "info",
    icon: "activity",
  },
  {
    id: "active-threats",
    label: "Active Threats",
    value: 27,
    formattedValue: "27",
    trendDirection: "down",
    trendDelta: "-14.2%",
    trendContext: "triage queue shrinking",
    trendTone: "good",
    icon: "radar",
  },
  {
    id: "critical-incidents",
    label: "Critical Incidents",
    value: 4,
    formattedValue: "4",
    trendDirection: "up",
    trendDelta: "+1",
    trendContext: "escalated in last 2h",
    trendTone: "bad",
    icon: "shield-alert",
  },
  {
    id: "resolved-incidents",
    label: "Resolved Incidents",
    value: 164,
    formattedValue: "164",
    trendDirection: "up",
    trendDelta: "+18.6%",
    trendContext: "avg MTTR 11m 24s",
    trendTone: "good",
    icon: "shield-check",
  },
];

export const MOCK_SECURITY_EVENTS_BY_RANGE: Record<
  TimeRangeOption,
  SecurityEventPoint[]
> = {
  "1H": [
    { timeLabel: "14:00", totalEvents: 1840, suspiciousEvents: 64, blockedEvents: 52 },
    { timeLabel: "14:10", totalEvents: 2110, suspiciousEvents: 78, blockedEvents: 63 },
    { timeLabel: "14:20", totalEvents: 2650, suspiciousEvents: 112, blockedEvents: 94 },
    { timeLabel: "14:30", totalEvents: 2490, suspiciousEvents: 96, blockedEvents: 81 },
    { timeLabel: "14:40", totalEvents: 3120, suspiciousEvents: 148, blockedEvents: 129 },
    { timeLabel: "14:50", totalEvents: 2880, suspiciousEvents: 109, blockedEvents: 97 },
  ],
  "6H": [
    { timeLabel: "09:00", totalEvents: 10400, suspiciousEvents: 310, blockedEvents: 274 },
    { timeLabel: "10:00", totalEvents: 11850, suspiciousEvents: 385, blockedEvents: 342 },
    { timeLabel: "11:00", totalEvents: 14200, suspiciousEvents: 520, blockedEvents: 465 },
    { timeLabel: "12:00", totalEvents: 13600, suspiciousEvents: 470, blockedEvents: 418 },
    { timeLabel: "13:00", totalEvents: 15900, suspiciousEvents: 640, blockedEvents: 580 },
    { timeLabel: "14:00", totalEvents: 15100, suspiciousEvents: 590, blockedEvents: 536 },
  ],
  "24H": [
    { timeLabel: "00:00", totalEvents: 4210, suspiciousEvents: 118, blockedEvents: 98 },
    { timeLabel: "02:00", totalEvents: 3890, suspiciousEvents: 94, blockedEvents: 83 },
    { timeLabel: "04:00", totalEvents: 3560, suspiciousEvents: 88, blockedEvents: 76 },
    { timeLabel: "06:00", totalEvents: 4920, suspiciousEvents: 142, blockedEvents: 125 },
    { timeLabel: "08:00", totalEvents: 7840, suspiciousEvents: 268, blockedEvents: 231 },
    { timeLabel: "10:00", totalEvents: 9650, suspiciousEvents: 354, blockedEvents: 310 },
    { timeLabel: "12:00", totalEvents: 11240, suspiciousEvents: 412, blockedEvents: 368 },
    { timeLabel: "14:00", totalEvents: 12890, suspiciousEvents: 486, blockedEvents: 432 },
    { timeLabel: "16:00", totalEvents: 11750, suspiciousEvents: 398, blockedEvents: 356 },
    { timeLabel: "18:00", totalEvents: 10430, suspiciousEvents: 342, blockedEvents: 304 },
    { timeLabel: "20:00", totalEvents: 8920, suspiciousEvents: 274, blockedEvents: 244 },
    { timeLabel: "22:00", totalEvents: 6780, suspiciousEvents: 196, blockedEvents: 171 },
  ],
  "7D": [
    { timeLabel: "Mon", totalEvents: 112400, suspiciousEvents: 3120, blockedEvents: 2790 },
    { timeLabel: "Tue", totalEvents: 124800, suspiciousEvents: 3490, blockedEvents: 3140 },
    { timeLabel: "Wed", totalEvents: 138600, suspiciousEvents: 4210, blockedEvents: 3820 },
    { timeLabel: "Thu", totalEvents: 129300, suspiciousEvents: 3780, blockedEvents: 3410 },
    { timeLabel: "Fri", totalEvents: 146200, suspiciousEvents: 4650, blockedEvents: 4240 },
    { timeLabel: "Sat", totalEvents: 98400, suspiciousEvents: 2480, blockedEvents: 2210 },
    { timeLabel: "Sun", totalEvents: 104900, suspiciousEvents: 2710, blockedEvents: 2450 },
  ],
};

export const MOCK_SEVERITY_DISTRIBUTION: SeverityDistributionItem[] = [
  {
    severity: "critical",
    label: "Critical",
    count: 14,
    percentage: 8.4,
    color: "#EF4444",
  },
  {
    severity: "high",
    label: "High",
    count: 39,
    percentage: 23.5,
    color: "#F97316",
  },
  {
    severity: "medium",
    label: "Medium",
    count: 68,
    percentage: 41.0,
    color: "#EAB308",
  },
  {
    severity: "low",
    label: "Low",
    count: 45,
    percentage: 27.1,
    color: "#22C55E",
  },
];
