export default function StatCard({
  title,
  value,
  subtitle,
  icon: Icon,
  accent = 'blue',
  badge,
}) {
  const accents = {
    blue: 'bg-blue-500/15 text-blue-400 ring-blue-500/30',
    purple: 'bg-purple-500/15 text-purple-400 ring-purple-500/30',
    danger: 'bg-red-500/15 text-red-400 ring-red-500/30',
    success: 'bg-emerald-500/15 text-emerald-400 ring-emerald-500/30',
    warning: 'bg-amber-500/15 text-amber-400 ring-amber-500/30',
  };

  return (
    <div className="rounded-xl border border-sentinel-border bg-sentinel-navy/90 p-5 shadow-lg shadow-black/25 transition-colors hover:border-slate-700">
      <div className="flex items-start justify-between gap-3">
        <div>
          <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
            {title}
          </p>
          <p className="mt-2 text-2xl font-bold tracking-tight text-white">
            {value}
          </p>
        </div>
        {Icon && (
          <div
            className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-lg ring-1 ${accents[accent] || accents.blue}`}
          >
            <Icon className="h-5 w-5" />
          </div>
        )}
      </div>
      {(subtitle || badge) && (
        <div className="mt-3 flex items-center justify-between gap-2 text-xs text-slate-400">
          <span>{subtitle}</span>
          {badge}
        </div>
      )}
    </div>
  );
}
