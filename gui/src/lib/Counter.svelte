<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import { formatCount } from './formatters';
  let { value = 0 }: { value?: number } = $props();
  const initial = untrack(() => value);
  let display = $state(initial);
  let mounted = $state(false);
  let reduced = false;
  let frame = 0;
  let target = initial;
  onMount(() => {
    const media = matchMedia('(prefers-reduced-motion: reduce)');
    const change = () => { reduced = media.matches; if (reduced) { cancelAnimationFrame(frame); display = target; } };
    change();
    media.addEventListener('change', change);
    mounted = true;
    return () => { media.removeEventListener('change', change); cancelAnimationFrame(frame); };
  });
  function tween(next: number) {
    target = next;
    cancelAnimationFrame(frame);
    if (reduced) { display = next; return; }
    const from = display;
    const start = performance.now();
    function step(now: number) {
      const t = Math.min(1, (now - start) / 220);
      display = Math.round(from + (next - from) * (1 - (1-t)**3));
      if (t < 1) frame = requestAnimationFrame(step);
    }
    frame = requestAnimationFrame(step);
  }
  $effect(() => {
    const next = value;
    if (mounted && next !== target) untrack(() => tween(next));
  });
</script>
<span aria-label={formatCount(value)}>{formatCount(display)}</span>
