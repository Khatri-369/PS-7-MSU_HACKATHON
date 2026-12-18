import Badge from './Badge.jsx';

export default function PageHeader({
  title,
  subtitle,
  badgeText,
  actions,
}) {
  return (
    <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
      <div>
        <div className="flex flex-wrap items-center gap-2.5">
          <h1 className="text-2xl font-bold tracking-tight text-white">
            {title}
          </h1>
          {badgeText && <Badge tone="purple">{badgeText}</Badge>}
        </div>
        {subtitle && (
          <p className="mt-1 text-sm text-slate-400">{subtitle}</p>
        )}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2.5">{actions}</div>}
    </div>
  );
}
