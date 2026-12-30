import { parseJson } from "./http";

// ── Groups / departments ─────────────────────────────────────────────────

export type GroupKind = "group" | "department";
export type GroupSource = "local" | "scim" | "directory";

export type AdminGroup = {
  id: string;
  display_name: string;
  parent_id: string | null;
  kind: GroupKind;
  /** Who owns the node: only `local` nodes are editable in the dashboard. */
  source: GroupSource;
  member_count: number;
  created_at: string;
  updated_at: string;
};

export type GroupMember = {
  id: string;
  email: string;
  display_name: string;
  status: string;
};

export async function listGroups() {
  const res = await fetch("/api/v1/admin/groups", { credentials: "include" });
  return parseJson<AdminGroup[]>(res);
}

export async function createGroup(body: {
  name: string;
  kind?: GroupKind;
  parent_id?: string | null;
}) {
  const res = await fetch("/api/v1/admin/groups", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<AdminGroup>(res);
}

export async function updateGroup(
  id: string,
  body: {
    name?: string;
    kind?: GroupKind;
    parent_id?: string | null;
    /** Required to move to the root; an absent `parent_id` means "keep". */
    clear_parent?: boolean;
  },
) {
  const res = await fetch(`/api/v1/admin/groups/${id}`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<AdminGroup>(res);
}

export async function deleteGroup(id: string) {
  const res = await fetch(`/api/v1/admin/groups/${id}`, {
    method: "DELETE",
    credentials: "include",
  });
  return parseJson<{ ok: boolean; released_members: number; children_moved_up: number }>(res);
}

export async function listGroupMembers(
  id: string,
  params: { q?: string; limit?: number; offset?: number } = {},
) {
  const qs = new URLSearchParams();
  if (params.q) qs.set("q", params.q);
  if (params.limit !== undefined) qs.set("limit", String(params.limit));
  if (params.offset !== undefined) qs.set("offset", String(params.offset));
  const suffix = qs.toString();
  const res = await fetch(
    `/api/v1/admin/groups/${id}/members${suffix ? `?${suffix}` : ""}`,
    { credentials: "include" },
  );
  return parseJson<{
    members: GroupMember[];
    total: number;
    limit: number;
    offset: number;
    source: GroupSource;
  }>(res);
}

export async function addGroupMembers(id: string, userIds: string[]) {
  const res = await fetch(`/api/v1/admin/groups/${id}/members`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify({ user_ids: userIds }),
  });
  return parseJson<{ ok: boolean; updated: number; total: number }>(res);
}

export async function removeGroupMember(id: string, userId: string) {
  const res = await fetch(`/api/v1/admin/groups/${id}/members/${userId}`, {
    method: "DELETE",
    credentials: "include",
  });
  return parseJson<{ ok: boolean; removed: number; total: number }>(res);
}
