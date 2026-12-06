/* ==========================================================================
   ScamShield AI — Custom SVG Visualizations (Risk Gauge & 6-Axis Radar)
   Pure vanilla ES6 + SVG DOM creation (zero third-party chart dependencies).
   ========================================================================== */

(function (global) {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";

  const TIER_COLORS = {
    safe: "var(--tier-safe)",
    caution: "var(--tier-caution)",
    high_risk: "var(--tier-high-risk)",
    critical: "var(--tier-critical)"
  };

  const TACTIC_AXES = [
    { key: "urgency_pressure", label: "Urgency" },
    { key: "authority_impersonation", label: "Authority" },
    { key: "fear_coercion", label: "Fear" },
    { key: "lure_greed", label: "Lure / Greed" },
    { key: "secrecy_isolation", label: "Secrecy" },
    { key: "credential_payment_harvest", label: "Cred / Pay" }
  ];

  function createSvgElement(tag, attrs) {
    const el = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      for (const [key, val] of Object.entries(attrs)) {
        el.setAttribute(key, String(val));
      }
    }
    return el;
  }

  function clampNumber(value, min, max) {
    const num = Number(value);
    if (!Number.isFinite(num)) return min;
    return Math.max(min, Math.min(max, num));
  }

  function polarToCartesian(cx, cy, radius, angleDeg) {
    const rad = ((angleDeg - 90) * Math.PI) / 180;
    return {
      x: cx + radius * Math.cos(rad),
      y: cy + radius * Math.sin(rad)
    };
  }

  function describeArc(cx, cy, radius, startAngle, endAngle) {
    const start = polarToCartesian(cx, cy, radius, endAngle);
    const end = polarToCartesian(cx, cy, radius, startAngle);
    const largeArcFlag = endAngle - startAngle <= 180 ? "0" : "1";
    return [
      "M",
      start.x.toFixed(2),
      start.y.toFixed(2),
      "A",
      radius.toFixed(2),
      radius.toFixed(2),
      0,
      largeArcFlag,
      0,
      end.x.toFixed(2),
      end.y.toFixed(2)
    ].join(" ");
  }

  /**
   * Render custom SVG radial risk gauge (0-100).
   */
  function renderRiskGauge(container, score, verdictTier) {
    if (!container) return;
    container.replaceChildren();

    const safeScore = Math.round(clampNumber(score, 0, 100));
    const color = TIER_COLORS[verdictTier] || TIER_COLORS.caution;

    const svg = createSvgElement("svg", {
      viewBox: "0 0 200 160",
      width: "100%",
      height: "100%",
      role: "img",
      "aria-label": "Risk score " + safeScore + " out of 100"
    });

    const cx = 100;
    const cy = 96;
    const radius = 68;
    const startAngle = -125;
    const endAngle = 125;
    const sweepSpan = endAngle - startAngle; // 250 degrees

    // Background arc track
    svg.appendChild(
      createSvgElement("path", {
        d: describeArc(cx, cy, radius, startAngle, endAngle),
        fill: "none",
        stroke: "var(--chart-track)",
        "stroke-width": "14",
        "stroke-linecap": "round"
      })
    );

    // Subtle tick markers at 0, 25, 50, 75, 100
    [0, 25, 50, 75, 100].forEach(function (tickVal) {
      const angle = startAngle + (tickVal / 100) * sweepSpan;
      const inner = polarToCartesian(cx, cy, radius - 13, angle);
      const outer = polarToCartesian(cx, cy, radius - 9, angle);
      svg.appendChild(
        createSvgElement("line", {
          x1: inner.x.toFixed(2),
          y1: inner.y.toFixed(2),
          x2: outer.x.toFixed(2),
          y2: outer.y.toFixed(2),
          stroke: "var(--border-strong)",
          "stroke-width": "1.6",
          "stroke-linecap": "round"
        })
      );
    });

    // Active risk value arc
    if (safeScore > 0) {
      const valueEndAngle = startAngle + (safeScore / 100) * sweepSpan;
      const activePath = createSvgElement("path", {
        d: describeArc(cx, cy, radius, startAngle, valueEndAngle),
        fill: "none",
        stroke: color,
        "stroke-width": "14",
        "stroke-linecap": "round"
      });
      svg.appendChild(activePath);
    }

    // Center numeric readout
    const scoreText = createSvgElement("text", {
      x: String(cx),
      y: String(cy + 4),
      "text-anchor": "middle",
      "font-family": "var(--font-mono)",
      "font-size": "38",
      "font-weight": "800",
      fill: "var(--text-primary)"
    });
    scoreText.textContent = String(safeScore);
    svg.appendChild(scoreText);

    const subText = createSvgElement("text", {
      x: String(cx),
      y: String(cy + 25),
      "text-anchor": "middle",
      "font-family": "var(--font-mono)",
      "font-size": "11",
      "font-weight": "600",
      fill: "var(--text-muted)"
    });
    subText.textContent = "RISK / 100";
    svg.appendChild(subText);

    // Min / Max anchors
    const zeroPos = polarToCartesian(cx, cy, radius + 16, startAngle);
    const maxPos = polarToCartesian(cx, cy, radius + 16, endAngle);

    const minLabel = createSvgElement("text", {
      x: zeroPos.x.toFixed(1),
      y: (zeroPos.y + 4).toFixed(1),
      "text-anchor": "middle",
      "font-family": "var(--font-mono)",
      "font-size": "10",
      fill: "var(--text-muted)"
    });
    minLabel.textContent = "0";
    svg.appendChild(minLabel);

    const maxLabel = createSvgElement("text", {
      x: maxPos.x.toFixed(1),
      y: (maxPos.y + 4).toFixed(1),
      "text-anchor": "middle",
      "font-family": "var(--font-mono)",
      "font-size": "10",
      fill: "var(--text-muted)"
    });
    maxLabel.textContent = "100";
    svg.appendChild(maxLabel);

    container.appendChild(svg);
  }

  /**
   * Render custom SVG 6-axis psychological manipulation radar chart.
   */
  function renderTacticsRadar(container, tacticsRadar) {
    if (!container) return;
    container.replaceChildren();

    const data = tacticsRadar && typeof tacticsRadar === "object" ? tacticsRadar : {};
    const svg = createSvgElement("svg", {
      viewBox: "0 0 360 270",
      width: "100%",
      height: "255",
      role: "img",
      "aria-label": "6-axis psychological manipulation radar chart"
    });

    const cx = 180;
    const cy = 136;
    const maxRadius = 86;
    const count = TACTIC_AXES.length;
    const ringLevels = [25, 50, 75, 100];

    // Concentric polygon grid rings
    ringLevels.forEach(function (level) {
      const r = (level / 100) * maxRadius;
      const pts = [];
      for (let i = 0; i < count; i += 1) {
        const angle = (360 / count) * i;
        const p = polarToCartesian(cx, cy, r, angle);
        pts.push(p.x.toFixed(2) + "," + p.y.toFixed(2));
      }
      svg.appendChild(
        createSvgElement("polygon", {
          points: pts.join(" "),
          fill: "none",
          stroke: "var(--chart-grid)",
          "stroke-width": level === 100 ? "1.3" : "1",
          "stroke-dasharray": level === 100 ? "none" : "3 3"
        })
      );
    });

    // Spokes and axis labels
    TACTIC_AXES.forEach(function (axis, idx) {
      const angle = (360 / count) * idx;
      const edge = polarToCartesian(cx, cy, maxRadius, angle);
      svg.appendChild(
        createSvgElement("line", {
          x1: String(cx),
          y1: String(cy),
          x2: edge.x.toFixed(2),
          y2: edge.y.toFixed(2),
          stroke: "var(--chart-grid)",
          "stroke-width": "1"
        })
      );

      const labelPos = polarToCartesian(cx, cy, maxRadius + 24, angle);
      let anchor = "middle";
      if (labelPos.x > cx + 14) anchor = "start";
      else if (labelPos.x < cx - 14) anchor = "end";

      const val = Math.round(clampNumber(data[axis.key], 0, 100));
      const labelEl = createSvgElement("text", {
        x: labelPos.x.toFixed(1),
        y: (labelPos.y + 3).toFixed(1),
        "text-anchor": anchor,
        "font-family": "var(--font-sans)",
        "font-size": "11",
        "font-weight": "600",
        fill: "var(--chart-label)"
      });
      labelEl.textContent = axis.label + " (" + val + ")";
      svg.appendChild(labelEl);
    });

    // Data polygon
    const dataPoints = [];
    const coords = [];
    TACTIC_AXES.forEach(function (axis, idx) {
      const val = clampNumber(data[axis.key], 0, 100);
      const r = (val / 100) * maxRadius;
      const angle = (360 / count) * idx;
      const p = polarToCartesian(cx, cy, r, angle);
      dataPoints.push(p.x.toFixed(2) + "," + p.y.toFixed(2));
      coords.push({ x: p.x, y: p.y, val: val });
    });

    svg.appendChild(
      createSvgElement("polygon", {
        points: dataPoints.join(" "),
        fill: "var(--chart-radar-fill)",
        stroke: "var(--chart-radar-stroke)",
        "stroke-width": "2.2",
        "stroke-linejoin": "round"
      })
    );

    // Data vertex dots
    coords.forEach(function (pt) {
      svg.appendChild(
        createSvgElement("circle", {
          cx: pt.x.toFixed(2),
          cy: pt.y.toFixed(2),
          r: pt.val > 0 ? "4" : "2.5",
          fill: pt.val >= 65 ? "var(--tier-critical)" : "var(--chart-radar-stroke)",
          stroke: "var(--bg-surface)",
          "stroke-width": "1.5"
        })
      );
    });

    container.appendChild(svg);
  }

  global.ScamShieldCharts = {
    renderRiskGauge: renderRiskGauge,
    renderTacticsRadar: renderTacticsRadar,
    TACTIC_AXES: TACTIC_AXES
  };
})(window);
