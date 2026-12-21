// Plain-language names for Grit's fixed categories and severities (shown to students and judges).
import { FileWarning, KeyRound, ShieldAlert, type LucideIcon } from 'lucide-react';

export const CATEGORY: Record<string, { label: string; hint: string; icon: LucideIcon }> = {
  ssh_password_guessing: { label: 'SSH password guessing', hint: 'Someone keeps trying passwords to log in remotely.', icon: KeyRound },
  sudo_misuse: { label: 'Sudo misuse', hint: 'A user keeps failing to get administrator rights.', icon: ShieldAlert },
  leaked_password: { label: 'Leaked password', hint: 'A secret was written into a log file.', icon: FileWarning },
};

export function categoryOf(id: string) {
  return CATEGORY[id] ?? { label: id, hint: '', icon: ShieldAlert };
}

// Text plus colour, so severity never depends on colour alone.
export const SEVERITY = [
  { label: 'Info', badge: 'border-border bg-muted text-muted-foreground', bar: 'bg-zinc-400 dark:bg-zinc-600' },
  { label: 'Warning', badge: 'border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300', bar: 'bg-amber-500' },
  { label: 'Critical', badge: 'border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-300', bar: 'bg-red-500' },
];

export const severityOf = (n: number) => SEVERITY[n] ?? SEVERITY[0];

export const clock = (s: number) => new Date(s * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
