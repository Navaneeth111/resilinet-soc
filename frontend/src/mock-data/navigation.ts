import type { NavItemConfig } from "@/types";

export const SIDEBAR_NAVIGATION: NavItemConfig[] = [
  {
    id: "overview",
    label: "Overview",
    path: "/",
    icon: "layout-dashboard",
  },
  {
    id: "alerts",
    label: "Security Alerts",
    path: "/alerts",
    icon: "shield-alert",
    badge: 27,
  },
  {
    id: "incidents",
    label: "Incidents",
    path: "/incidents",
    icon: "siren",
    badge: 4,
  },
  {
    id: "investigation",
    label: "Threat Investigation",
    path: "/investigation",
    icon: "search-code",
  },
  {
    id: "agents",
    label: "AI Agents",
    path: "/agents",
    icon: "bot",
  },
  {
    id: "topology",
    label: "Network Topology",
    path: "/topology",
    icon: "network",
  },
  {
    id: "reports",
    label: "Reports & Audit Logs",
    path: "/reports",
    icon: "file-text",
  },
  {
    id: "settings",
    label: "Settings",
    path: "/settings",
    icon: "settings",
  },
];
