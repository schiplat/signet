<script setup lang="ts">
import { computed } from "vue";

/*
 * Renders `text` with every case-insensitive occurrence of `query` wrapped in
 * an inline mark. List pages use it to spotlight what a global-search jump
 * matched (`?q=`), so the row's matching field reads at a glance.
 */
const props = withDefaults(
  defineProps<{
    text: string;
    query?: string;
  }>(),
  { query: "" },
);

const parts = computed<{ text: string; hit: boolean }[]>(() => {
  const needle = props.query.trim();
  if (!needle) return [{ text: props.text, hit: false }];
  const lower = props.text.toLowerCase();
  const needleLower = needle.toLowerCase();
  const out: { text: string; hit: boolean }[] = [];
  let start = 0;
  let idx = lower.indexOf(needleLower, start);
  while (idx !== -1) {
    if (idx > start) out.push({ text: props.text.slice(start, idx), hit: false });
    out.push({ text: props.text.slice(idx, idx + needle.length), hit: true });
    start = idx + needle.length;
    idx = lower.indexOf(needleLower, start);
  }
  if (start < props.text.length) out.push({ text: props.text.slice(start), hit: false });
  return out;
});
</script>

<template>
  <template v-for="(p, i) in parts" :key="i">
    <mark
      v-if="p.hit"
      class="rounded-lg bg-amber-500/10 px-0.5 font-semibold text-amber-700"
    >{{ p.text }}</mark>
    <template v-else>{{ p.text }}</template>
  </template>
</template>
