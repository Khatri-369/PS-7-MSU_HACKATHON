import { ShieldCheck } from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import AuthSessionCard from '../components/common/AuthSessionCard.jsx';
import Card from '../components/common/Card.jsx';

export default function LoginPage() {
  const navigate = useNavigate();

  function handleAuthSuccess(user) {
    if (!user) return;
    if (user.role === 'authority') {
      navigate('/authority', { replace: true });
    } else if (user.role === 'analyst') {
      navigate('/officer', { replace: true });
    } else {
      navigate('/scanner', { replace: true });
    }
  }

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-sentinel-bg px-4 py-10">
      <div className="w-full max-w-xl space-y-6">
        <div className="flex flex-col items-center text-center">
          <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-2xl bg-gradient-to-br from-blue-600 to-purple-600 text-white shadow-lg shadow-purple-900/40">
            <ShieldCheck className="h-6 w-6" />
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            MailSentinel
          </h1>
          <p className="mt-1 text-xs text-slate-400">
            Sign in to access your Email Threat Forensics &amp; Portal Workflow
          </p>
        </div>

        <AuthSessionCard onAuthChange={handleAuthSuccess} />

        <Card
          title="Demo Role Accounts"
          subtitle="Password for all demo accounts: DemoPass@123"
        >
          <div className="grid gap-2 text-xs sm:grid-cols-3">
            <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/60 p-2.5">
              <p className="font-semibold text-blue-300">Reporter (User)</p>
              <p className="mt-0.5 break-all font-mono text-[11px] text-slate-300">
                reporter@mailsentinel.demo
              </p>
            </div>
            <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/60 p-2.5">
              <p className="font-semibold text-purple-300">Cyber Officer</p>
              <p className="mt-0.5 break-all font-mono text-[11px] text-slate-300">
                officer@mailsentinel.demo
              </p>
            </div>
            <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/60 p-2.5">
              <p className="font-semibold text-emerald-300">Senior Authority</p>
              <p className="mt-0.5 break-all font-mono text-[11px] text-slate-300">
                authority@mailsentinel.demo
              </p>
            </div>
          </div>
        </Card>
      </div>
    </div>
  );
}
