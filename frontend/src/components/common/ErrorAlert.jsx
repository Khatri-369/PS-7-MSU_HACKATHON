import { AlertTriangle, X } from 'lucide-react';

export default function ErrorAlert({
  title = 'Error',
  message,
  onDismiss,
  className = '',
}) {
  if (!message) return null;

  return (
    <div
      role="alert"
      className={`flex items-start justify-between gap-3 rounded-lg border border-red-500/40 bg-red-950/40 p-4 text-sm text-red-200 ${className}`}
    >
      <div className="flex items-start gap-3">
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
        <div>
          <p className="font-semibold text-red-300">{title}</p>
          <p className="mt-0.5 text-xs text-red-200/90">{message}</p>
        </div>
      </div>
      {onDismiss && (
        <button
          type="button"
          onClick={onDismiss}
          aria-label="Dismiss error"
          className="rounded p-1 text-red-300 hover:bg-red-900/50 hover:text-white"
        >
          <X className="h-4 w-4" />
        </button>
      )}
    </div>
  );
}
