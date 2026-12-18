import { Info } from 'lucide-react';

export default function SampleDataBanner({
  label = 'Sample Dataset',
  description = 'Displayed metrics and records are clearly labelled sample data for UI preview until live scanning & Supabase persistence are connected.',
}) {
  return (
    <div className="flex items-start gap-3 rounded-xl border border-purple-500/25 bg-purple-950/20 px-4 py-3 text-xs text-purple-200">
      <Info className="mt-0.5 h-4 w-4 shrink-0 text-purple-400" />
      <p>
        <span className="font-semibold text-purple-300">{label}: </span>
        {description}
      </p>
    </div>
  );
}
