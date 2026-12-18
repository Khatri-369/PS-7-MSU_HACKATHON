export default function Button({
  children,
  variant = 'primary',
  size = 'md',
  type = 'button',
  disabled = false,
  className = '',
  onClick,
  ...props
}) {
  const base =
    'inline-flex items-center justify-center gap-2 rounded-lg font-medium transition-all focus:outline-none focus:ring-2 focus:ring-purple-500/50 disabled:cursor-not-allowed disabled:opacity-50';

  const variants = {
    primary:
      'bg-gradient-to-r from-blue-600 to-purple-600 text-white shadow-md shadow-purple-900/30 hover:from-blue-500 hover:to-purple-500',
    secondary:
      'border border-sentinel-border bg-sentinel-navy text-slate-200 hover:border-slate-600 hover:bg-sentinel-surfaceHover',
    danger: 'bg-red-600 text-white hover:bg-red-500',
    ghost: 'text-slate-300 hover:bg-slate-800/70 hover:text-white',
  };

  const sizes = {
    sm: 'px-3 py-1.5 text-xs',
    md: 'px-4 py-2 text-sm',
    lg: 'px-5 py-2.5 text-base',
  };

  return (
    <button
      type={type}
      disabled={disabled}
      onClick={onClick}
      className={`${base} ${variants[variant] || variants.primary} ${sizes[size] || sizes.md} ${className}`}
      {...props}
    >
      {children}
    </button>
  );
}
