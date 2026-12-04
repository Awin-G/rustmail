<script>
  // 纯 SVG 迷你趋势图（无第三方图表库）：面积 + 折线，可叠加第二条曲线。
  let {
    points = [],
    secondary = null,
    height = 148,
    color = 'var(--accent)',
    secondaryColor = 'var(--success)',
    formatValue = (v) => String(v),
    startLabel = '',
    endLabel = ''
  } = $props();

  const W = 640;
  const padding = { top: 10, bottom: 6 };

  const stats = $derived.by(() => {
    const primary = points.filter((v) => Number.isFinite(v));
    const extra = (secondary || []).filter((v) => Number.isFinite(v));
    const all = primary.concat(extra);
    if (all.length === 0) return null;
    const min = Math.min(...all);
    const max = Math.max(...all);
    return { min, max, span: max - min || 1 };
  });

  function xFor(index, length) {
    if (length <= 1) return W / 2;
    return (index / (length - 1)) * W;
  }

  function yFor(value) {
    if (!stats) return height / 2;
    const ratio = (value - stats.min) / stats.span;
    return padding.top + (1 - ratio) * (height - padding.top - padding.bottom);
  }

  function linePath(values) {
    if (!values || values.length === 0) return '';
    return values
      .map((value, index) => `${index === 0 ? 'M' : 'L'}${xFor(index, values.length).toFixed(1)},${yFor(value).toFixed(1)}`)
      .join(' ');
  }

  function areaPath(values) {
    if (!values || values.length === 0) return '';
    const baseline = height;
    const body = values
      .map((value, index) => `${index === 0 ? 'M' : 'L'}${xFor(index, values.length).toFixed(1)},${yFor(value).toFixed(1)}`)
      .join(' ');
    return `${body} L${W},${baseline} L0,${baseline} Z`;
  }

  const gridLines = $derived([0.25, 0.5, 0.75, 1].map((r) => padding.top + r * (height - padding.top - padding.bottom)));
</script>

<div class="chart-wrap">
  <div class="chart-top mono tiny muted">
    <span>{formatValue(stats ? stats.max : 0)}</span>
    <span>{formatValue(stats ? stats.min : 0)}</span>
  </div>
  <svg class="chart" viewBox={`0 0 ${W} ${height}`} preserveAspectRatio="none" role="img" aria-label="趋势图">
    {#each gridLines as y}
      <line class="grid-line" x1="0" y1={y} x2={W} y2={y} vector-effect="non-scaling-stroke" />
    {/each}
    {#if points.length > 1}
      <path d={areaPath(points)} fill={color} opacity="0.1" stroke="none" />
      <path class="series" d={linePath(points)} stroke={color} vector-effect="non-scaling-stroke" />
    {/if}
    {#if secondary && secondary.length > 1}
      <path
        class="series"
        d={linePath(secondary)}
        stroke={secondaryColor}
        stroke-dasharray="4 3"
        opacity="0.85"
        vector-effect="non-scaling-stroke"
      />
    {/if}
  </svg>
  <div class="chart-axis mono tiny muted">
    <span>{startLabel}</span>
    <span>{endLabel}</span>
  </div>
</div>

<style>
  .chart-wrap { display: flex; flex-direction: column; gap: 4px; }
  .chart-top { display: flex; justify-content: space-between; }
  .chart-axis { display: flex; justify-content: space-between; }
</style>
