import { watch, type Ref } from "vue";
import { useRoute } from "vue-router";

/**
 * Seeds a search ref from `?q=` and follows later deep links.
 *
 * One-way: the box's own edits never write back to the URL. The global search
 * is the only writer, so a jump lands on the filtered list, refresh keeps it,
 * and in-page typing stays local view state — the same split Audit logs'
 * `?action=` already uses.
 */
export function useQuerySeed(target: Ref<string>, onChange?: () => void) {
  const route = useRoute();
  const seed = () => {
    if (typeof route.query.q === "string") target.value = route.query.q;
  };
  seed();
  watch(
    () => route.query.q,
    () => {
      seed();
      onChange?.();
    },
  );
}
