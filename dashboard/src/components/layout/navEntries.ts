// The sidebar's navigation structure — the single source of truth.
//
// AppSidebar renders it as the rail; TopNav reads `sidebarSectionFor` to put
// every page under its group in the breadcrumb line. One array, two
// consumers, no drift. Detail routes that are not sidebar links get their own
// arm in `sidebarSectionFor` the day they exist.
import {
  AppWindow,
  Blocks,
  BookUser,
  History,
  KeyRound,
  LayoutDashboard,
  Link2,
  MonitorSmartphone,
  ScrollText,
  Send,
  Settings,
  UserRound,
  Waypoints,
} from "@lucide/vue";

export type NavLink = {
  kind: "link";
  /** The router route name — the join key for the breadcrumb mapping. */
  name: string;
  label: string;
  icon: typeof UserRound;
  to: string;
  staffOnly?: boolean;
  adminOnly?: boolean;
};

export type NavSection = {
  kind: "section";
  label: string;
  staffOnly?: boolean;
  adminOnly?: boolean;
};

export type NavEntry = NavLink | NavSection;

export const navEntries: NavEntry[] = [
  {
    kind: "link",
    name: "overview",
    label: "Overview",
    icon: LayoutDashboard,
    to: "/overview",
    staffOnly: true,
  },
  { kind: "section", label: "Access", staffOnly: true },
  {
    kind: "link",
    name: "directory",
    label: "Directory",
    icon: BookUser,
    to: "/directory",
    staffOnly: true,
  },
  { kind: "section", label: "Identity", staffOnly: true },
  {
    // Naming convention (deliberate, matches 0.6.11): user-visible strings
    // say "Applications", everything protocol-shaped — the route, the API
    // (`/api/v1/admin/clients`), `client_id`, `api/clients.ts` — stays
    // "client". Same split as Auth0/GitHub: don't "fix" either side.
    kind: "link",
    name: "clients",
    label: "Applications",
    icon: AppWindow,
    to: "/clients",
    staffOnly: true,
  },
  {
    kind: "link",
    name: "providers",
    label: "Providers",
    icon: Link2,
    to: "/providers",
    adminOnly: true,
  },
  {
    kind: "link",
    name: "devices",
    label: "Devices",
    icon: MonitorSmartphone,
    to: "/devices",
    staffOnly: true,
  },
  {
    kind: "link",
    name: "consents",
    label: "Consents",
    icon: KeyRound,
    to: "/consents",
    staffOnly: true,
  },
  { kind: "section", label: "Observability", staffOnly: true },
  {
    kind: "link",
    name: "audit-logs",
    label: "Audit logs",
    icon: ScrollText,
    to: "/audit-logs",
    staffOnly: true,
  },
  {
    // The outbound side of the same trail: the delivery fan-out for audit
    // events. Admin-only because a webhook carries every event, including
    // the deletion rows a staff reader cannot see.
    kind: "link",
    name: "webhooks",
    label: "Webhooks",
    icon: Send,
    to: "/webhooks",
    adminOnly: true,
  },
  { kind: "section", label: "System" },
  {
    kind: "link",
    name: "my-apps",
    label: "My apps",
    icon: Blocks,
    to: "/my-apps",
  },
  {
    kind: "link",
    name: "activity",
    label: "My security",
    icon: History,
    to: "/activity",
  },
  {
    kind: "link",
    name: "settings",
    label: "Settings",
    icon: Settings,
    to: "/settings",
    adminOnly: true,
  },
  {
    kind: "link",
    // The router name for /directory-sync; it used to repeat "directory",
    // which made :key collide and lit both entries on /directory.
    name: "directory-sync",
    label: "Directory sync",
    icon: Waypoints,
    to: "/directory-sync",
    adminOnly: true,
  },
];

const sectionByRouteName: Map<string, string> = (() => {
  const map = new Map<string, string>();
  let current = "";
  for (const entry of navEntries) {
    if (entry.kind === "section") {
      current = entry.label;
      continue;
    }
    map.set(entry.name, current);
  }
  return map;
})();

/**
 * The sidebar group a route belongs to, by route name. Empty string means no
 * group (a standalone page such as Overview, or a route outside the rail) —
 * the breadcrumb then shows the page name alone.
 */
export function sidebarSectionFor(routeName: unknown): string {
  return sectionByRouteName.get(String(routeName)) ?? "";
}
