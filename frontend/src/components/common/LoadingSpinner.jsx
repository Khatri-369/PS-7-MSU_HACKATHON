import { Loader2 } from 'lucide-react';

export default function LoadingSpinner({
  label = 'Loading...',
  size = 'md',
  className = '',
}) {
  const sizes = {
    sm: 'h-4 w-4',
    md: 'h-6 w-6',
    lg: 'h-8 w-8',
  };

  return (
    <div
      role="status"
      aria-live="polite"
      className={`flex items-center gap-2.5 text-sm text-slate-300 ${className}`}
    >
      <Loader2
        className={`animate-spin text-sky-400 ${sizes[size] || sizes.md}`}
      />
      {label && <span>{label}</span>}
    </div>
  );
}
