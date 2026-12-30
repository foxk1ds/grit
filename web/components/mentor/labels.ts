// Plain-language names for Grit's fixed categories and severities (shown to students and judges).
import { FileWarning, KeyRound, ShieldAlert, type LucideIcon } from 'lucide-react';
import type { Incident } from '@/lib/mentor/db';

interface Category {
  label: string;
  hint: string;
  icon: LucideIcon;
  unit: string; // what `count` counts, singular
  userLabel: string;
}

const CATEGORY: Record<string, Category> = {
  ssh_password_guessing: { label: 'SSH password guessing', hint: 'Someone keeps trying passwords to log in remotely.', icon: KeyRound, unit: 'attempt', userLabel: 'Last user tried' },
  sudo_misuse: { label: 'Sudo misuse', hint: 'A user keeps failing to get administrator rights.', icon: ShieldAlert, unit: 'failure', userLabel: 'User' },
  leaked_password: { label: 'Leaked password', hint: 'A secret was written into a log file.', icon: FileWarning, unit: 'log line', userLabel: 'User' },
};

export function categoryOf(id: string): Category {
  return CATEGORY[id] ?? { label: id, hint: '', icon: ShieldAlert, unit: 'event', userLabel: 'User' };
}

// Text plus colour, so severity never depends on colour alone.
const SEVERITY = [
  { label: 'Info', text: 'text-muted-foreground', bar: 'bg-zinc-400 dark:bg-zinc-600' },
  { label: 'Warning', text: 'text-amber-700 dark:text-amber-300', bar: 'bg-amber-500' },
  { label: 'Critical', text: 'text-red-700 dark:text-red-300', bar: 'bg-red-500' },
];

export const severityOf = (n: number) => SEVERITY[n] ?? SEVERITY[0];

export const countOf = (inc: Incident) => `${inc.count} ${categoryOf(inc.category).unit}${inc.count === 1 ? '' : 's'}`;

// Grit writes "unknown" when the log line does not name an address or a user.
export const known = (value: string) => (value === 'unknown' ? null : value);

// 24-hour, like the log lines themselves.
export const clock = (s: number) => new Date(s * 1000).toLocaleTimeString('en-GB');
