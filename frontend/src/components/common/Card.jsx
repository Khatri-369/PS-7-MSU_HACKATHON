export default function Card({
  title,
  subtitle,
  action,
  children,
  className = '',
}) {
  return (
    <section
      className={`rounded-xl border border-sentinel-border bg-sentinel-navy/90 p-5 shadow-xl shadow-black/30 backdrop-blur-sm ${className}`}
    >
      {(title || subtitle || action) && (
        <header className="mb-4 flex flex-wrap items-start justify-between gap-3 border-b border-sentinel-border/80 pb-3.5">
          <div>
            {title && (
              <h2 className="text-base font-semibold tracking-tight text-slate-100">
                {title}
              </h2>
            )}
            {subtitle && (
              <p className="mt-0.5 text-xs text-slate-400">{subtitle}</p>
            )}
          </div>
          {action && <div className="shrink-0">{action}</div>}
        </header>
      )}
      {children}
    </section>
  );
}
