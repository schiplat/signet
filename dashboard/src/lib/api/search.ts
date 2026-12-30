import { parseJson } from "./http";

/** One hit of the top-bar global search. `id` is the entity's natural key
 *  (uuid, client_id, provider code); the panel maps the hit to a list-page
 *  deep link — signet has no detail routes. */
export type SearchResult = {
  type: string;
  id: string;
  label: string;
  sub: string;
};

export type GlobalSearchResponse = {
  /** The types actually searched — permission-filtered. The panel renders
   *  its scope chips from this, so a missing type reads as "no permission",
   *  never as an error. */
  searched: string[];
  results: SearchResult[];
};

/** `GET /api/v1/search` — names, IDs and emails only, minimum 2 characters
 *  enforced server-side (the panel debounces and never sends less). */
export async function globalSearch(q: string, types?: string[]) {
  const qs = new URLSearchParams({ q });
  if (types?.length) qs.set("types", types.join(","));
  const res = await fetch(`/api/v1/search?${qs.toString()}`, {
    credentials: "include",
  });
  return parseJson<GlobalSearchResponse>(res);
}
