import { useId, useMemo } from "react";

import type { Grade } from "@/lib/api";
import { CHART_PADDING, chartGeometry, type GradePoint } from "@/lib/history";

const WIDTH = 640;
const HEIGHT = 200;

/** Band fills, faint so the line stays the thing you read. */
const BAND_FILL: Readonly<Record<Grade, string>> = {
  A: "fill-emerald-500/10",
  B: "fill-lime-500/10",
  C: "fill-amber-500/10",
  D: "fill-red-500/10",
  F: "fill-red-500/15",
};

function shortDate(iso: string): string {
  return new Date(iso).toLocaleDateString(undefined, { month: "short", day: "numeric" });
}

/**
 * Score over time, with the grade bands behind it. Drawn as inline SVG from
 * the numbers `chartGeometry` computes: no chart library, nothing to inject.
 * Screen readers get the same data as a table.
 */
export function GradeChart({ points }: { readonly points: readonly GradePoint[] }) {
  const geometry = useMemo(() => chartGeometry(points, { width: WIDTH, height: HEIGHT }), [points]);
  const titleId = useId();
  const first = geometry.dots[0];
  const last = geometry.dots.at(-1);

  return (
    <figure className="flex flex-col gap-2">
      <svg
        viewBox={`0 0 ${String(WIDTH)} ${String(HEIGHT)}`}
        className="h-auto w-full text-slate-400"
        role="img"
        aria-labelledby={titleId}
      >
        <title id={titleId}>
          {last === undefined
            ? "No scores yet"
            : `Score history: ${String(points.length)} scans, latest ${String(last.score)}/100 (grade ${last.grade})`}
        </title>
        {geometry.bands.map((band) => (
          <g key={band.grade}>
            <rect
              x={0}
              y={band.y0}
              width={WIDTH}
              height={Math.max(0, band.y1 - band.y0)}
              className={BAND_FILL[band.grade]}
            />
            <text
              x={WIDTH - 4}
              y={band.y0 + 12}
              textAnchor="end"
              className="fill-current text-[10px] font-semibold"
            >
              {band.grade}
            </text>
          </g>
        ))}
        {geometry.ticks.map((tick) => (
          <g key={tick.score}>
            <line
              x1={CHART_PADDING.left}
              x2={WIDTH - CHART_PADDING.right}
              y1={tick.y}
              y2={tick.y}
              className="stroke-current opacity-30"
              strokeDasharray="2 4"
            />
            <text
              x={CHART_PADDING.left - 6}
              y={tick.y + 3}
              textAnchor="end"
              className="fill-current text-[10px]"
            >
              {tick.score}
            </text>
          </g>
        ))}
        {geometry.path === "" ? null : (
          <path
            d={geometry.path}
            fill="none"
            strokeWidth={2}
            strokeLinejoin="round"
            className="stroke-brand-600 dark:stroke-brand-500"
          />
        )}
        {geometry.dots.map((dot) => (
          <circle
            key={dot.scanId}
            cx={dot.x}
            cy={dot.y}
            r={geometry.dots.length > 60 ? 2 : 4}
            className="fill-white stroke-brand-600 dark:fill-slate-900 dark:stroke-brand-500"
            strokeWidth={2}
          >
            <title>
              {`${new Date(dot.createdAt).toLocaleString()}: ${String(dot.score)}/100, grade ${dot.grade}`}
            </title>
          </circle>
        ))}
        {first === undefined ? null : (
          <text x={first.x} y={HEIGHT - 6} textAnchor="start" className="fill-current text-[10px]">
            {shortDate(first.createdAt)}
          </text>
        )}
        {last === undefined || last === first ? null : (
          <text x={last.x} y={HEIGHT - 6} textAnchor="end" className="fill-current text-[10px]">
            {shortDate(last.createdAt)}
          </text>
        )}
      </svg>
      <table className="sr-only">
        <caption>Score per finished scan, oldest first</caption>
        <thead>
          <tr>
            <th scope="col">Date</th>
            <th scope="col">Grade</th>
            <th scope="col">Score</th>
          </tr>
        </thead>
        <tbody>
          {points.map((point) => (
            <tr key={point.scanId}>
              <td>{new Date(point.createdAt).toLocaleString()}</td>
              <td>{point.grade}</td>
              <td>{point.score}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </figure>
  );
}
