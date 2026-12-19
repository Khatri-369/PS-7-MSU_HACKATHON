export default function ThreatDistributionChart({ distribution = [], totalLabel = 'Total Scanned' }) {
  const rawTotal = distribution.reduce((sum, item) => sum + item.count, 0);
  const divisor = rawTotal || 1;
  const radius = 54;
  const circumference = 2 * Math.PI * radius;

  let cumulativePercent = 0;

  return (
    <div className="flex flex-col items-center gap-6 sm:flex-row">
      <div className="relative flex h-40 w-40 shrink-0 items-center justify-center">
        <svg className="h-40 w-40 -rotate-90" viewBox="0 0 140 140">
          <circle
            cx="70"
            cy="70"
            r={radius}
            fill="transparent"
            stroke="#1e293b"
            strokeWidth="16"
          />
          {rawTotal > 0 &&
            distribution.map((segment) => {
              const percent = segment.count / divisor;
              const strokeDasharray = `${percent * circumference} ${circumference}`;
              const strokeDashoffset = -cumulativePercent * circumference;
              cumulativePercent += percent;

              return (
                <circle
                  key={segment.label}
                  cx="70"
                  cy="70"
                  r={radius}
                  fill="transparent"
                  stroke={segment.color}
                  strokeWidth="16"
                  strokeDasharray={strokeDasharray}
                  strokeDashoffset={strokeDashoffset}
                  strokeLinecap="butt"
                />
              );
            })}
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
          <span className="text-xl font-bold text-white">{rawTotal}</span>
          <span className="text-[11px] text-slate-400">{totalLabel}</span>
        </div>
      </div>

      <div className="w-full flex-1 space-y-3">
        {distribution.map((item) => {
          const pct = rawTotal > 0 ? Math.round((item.count / rawTotal) * 100) : 0;
          return (
            <div key={item.label} className="space-y-1">
              <div className="flex items-center justify-between text-xs">
                <div className="flex items-center gap-2">
                  <span
                    className="h-2.5 w-2.5 rounded-full"
                    style={{ backgroundColor: item.color }}
                  />
                  <span className="font-medium text-slate-200">
                    {item.label}
                  </span>
                </div>
                <span className="text-slate-400">
                  {item.count} ({pct}%)
                </span>
              </div>
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                <div
                  className="h-full rounded-full transition-all"
                  style={{
                    width: `${pct}%`,
                    backgroundColor: item.color,
                  }}
                />
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
