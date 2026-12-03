<script>
  // 纯 SVG 环形图：连接数构成等占比展示。
  let { segments = [], size = 132, thickness = 12, centerValue = '', centerLabel = '' } = $props();

  const radius = $derived((size - thickness) / 2);
  const circumference = $derived(2 * Math.PI * radius);
  const total = $derived(segments.reduce((sum, segment) => sum + Math.max(0, segment.value), 0));

  const arcs = $derived.by(() => {
    if (total <= 0) return [];
    let offset = 0;
    return segments
      .filter((segment) => segment.value > 0)
      .map((segment) => {
        const fraction = segment.value / total;
        const arc = {
          color: segment.color,
          dash: `${(fraction * circumference).toFixed(2)} ${(circumference - fraction * circumference).toFixed(2)}`,
          offset: (-offset * circumference).toFixed(2)
        };
        offset += fraction;
        return arc;
      });
  });
</script>

<div class="donut">
  <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} role="img" aria-label="占比图">
    <g transform={`rotate(-90 ${size / 2} ${size / 2})`}>
      <circle
        cx={size / 2}
        cy={size / 2}
        r={radius}
        fill="none"
        stroke="var(--border)"
        stroke-width={thickness}
        opacity="0.5"
      />
      {#each arcs as arc}
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={arc.color}
          stroke-width={thickness}
          stroke-dasharray={arc.dash}
          stroke-dashoffset={arc.offset}
          stroke-linecap="butt"
        />
      {/each}
    </g>
    {#if centerValue}
      <text
        x={size / 2}
        y={size / 2 - 2}
        text-anchor="middle"
        dominant-baseline="middle"
        fill="var(--text)"
        font-size="20"
        font-weight="650"
      >
        {centerValue}
      </text>
      <text
        x={size / 2}
        y={size / 2 + 17}
        text-anchor="middle"
        fill="var(--muted)"
        font-size="10"
      >
        {centerLabel}
      </text>
    {/if}
  </svg>
  <div class="legend">
    {#each segments as segment}
      <div class="legend-item">
        <span class="legend-dot" style={`background:${segment.color}`}></span>
        <span class="ellipsis">{segment.label}</span>
        <span class="legend-value">{segment.value}</span>
      </div>
    {/each}
  </div>
</div>
